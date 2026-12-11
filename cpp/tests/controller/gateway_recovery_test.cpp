#include "fixtures.hpp"
#include "watchdog/controller/controller.hpp"

#include <algorithm>
#include <doctest.h>

using namespace watchdog;
using namespace watchdog::controller;
using namespace watchdog::controller::test;
using namespace std::chrono_literals;

namespace {

constexpr std::int64_t NOW = 1'800'000'000'000;
constexpr std::int64_t CADENCE = 300'000;

core::HelperRun gateway_cycle(std::string_view status, std::string_view unit,
                              std::optional<std::uint16_t> health = std::nullopt) {
    auto facts = gateway(status);
    if (!unit.empty()) core::set(*facts.as_object(), "unitState", unit);
    if (health) core::set(*facts.as_object(), "health", *health);
    return cycle_run("ok", "connected", {}, {}, std::move(facts));
}

bool has_gateway_event(const CycleSummary& summary, std::string_view action, std::string_view result) {
    return std::ranges::any_of(summary.events, [&](const auto& event) {
        return event.action == action && event.result == result;
    });
}

class GatewayRuntime : public FakeRuntime {
public:
    explicit GatewayRuntime(const FakeState& store) : store_(store) {}

    RunResult run_helper(core::ExecutionTarget target, const core::HelperRequest& request,
                         std::chrono::milliseconds deadline) override {
        const auto verb = request.invocation().verb();
        if (verb == core::Verb::gateway_ensure || verb == core::Verb::gateway_restart) {
            REQUIRE(target.remote_host());
            CHECK(deadline == 120s);
            CHECK_FALSE(request.invocation().profile());
            CHECK_FALSE(request.stdin_bytes());
            const auto snapshot = store_.snapshot();
            const auto& host = snapshot.hosts.at(*target.remote_host());
            const auto reservation = verb == core::Verb::gateway_ensure
                ? host.gateway_ensure_attempt_ms : host.gateway_restart_attempt_ms;
            CHECK(reservation == expected_ms);
        }
        return FakeRuntime::run_helper(target, request, deadline);
    }

    std::int64_t expected_ms = NOW;

private:
    const FakeState& store_;
};

class ReservationFailure : public FakeState {
public:
    explicit ReservationFailure(state::WatchdogState initial) : FakeState(std::move(initial)) {}

    core::Result<void, state::StateError> save(const state::WatchdogState& value) const override {
        if (!rejected && (value.hosts.vps.gateway_ensure_attempt_ms || value.hosts.vps.gateway_restart_attempt_ms)) {
            rejected = true;
            return state::StateError{state::StateErrorKind::io};
        }
        return FakeState::save(value);
    }

    mutable bool rejected = false;
};

}  // namespace

TEST_CASE("gateway_start_reserves_after_grace_and_waits_for_explicit_health") {
    auto initial = state::fresh_state(NOW);
    initial.hosts.vps.gateway_unhealthy_cycles = 1;
    initial.hosts.vps.gateway_unit_state = "inactive";
    auto store = FakeState::with_cooldown(std::move(initial));
    GatewayRuntime runtime(store);
    FakeClock clock(NOW);
    const auto cycle = [&](std::int64_t now, core::HelperRun vps_cycle) {
        clock.set(now);
        runtime.expected_ms = now;
        runtime.push(vps, "cycle", std::move(vps_cycle));
        runtime.push(mac, "cycle", gateway_cycle("ok", "active", 200));
        return run_cycle(store, runtime, clock);
    };

    const auto grace = cycle(NOW, gateway_cycle("unavailable", "inactive"));
    REQUIRE(grace);
    CHECK(has_gateway_event(*grace, "gateway-outage", "grace"));
    CHECK(has_gateway_event(*grace, "gateway-ensure", "running"));
    CHECK_FALSE(store.snapshot().hosts.vps.gateway_ensure_attempt_ms);
    CHECK(runtime.helper_calls("gateway-ensure").empty());
    CHECK(runtime.helper_calls("gateway-restart").empty());

    runtime.push(vps, "gateway-ensure", envelope_run("gateway-ensure", true, core::JsonObject{
        {"host", "vps"}, {"result", "started"}, {"action", "start"}, {"activeState", "active"},
    }));
    const auto start = cycle(NOW + CADENCE, gateway_cycle("unavailable", "inactive"));
    REQUIRE(start);
    CHECK(has_gateway_event(*start, "gateway-ensure", "started"));
    CHECK(store.snapshot().hosts.vps.gateway_ensure_pending == "started");
    CHECK(start->notifications_sent == 0);

    const auto unknown = cycle(NOW + 2 * CADENCE, gateway_cycle("ok", "active"));
    REQUIRE(unknown);
    CHECK(has_gateway_event(*unknown, "gateway-ensure-alert", "health-unknown"));
    CHECK(store.snapshot().hosts.vps.gateway_ensure_pending == "started");
    CHECK(unknown->notifications_sent == 0);

    const auto verified = cycle(NOW + 3 * CADENCE, gateway_cycle("ok", "active", 200));
    REQUIRE(verified);
    CHECK(has_gateway_event(*verified, "gateway-ensure-alert", "sent"));
    CHECK(verified->notifications_sent == 1);
    CHECK_FALSE(store.snapshot().hosts.vps.gateway_ensure_pending);
    CHECK_FALSE(store.snapshot().hosts.vps.gateway_outage_since_ms);
    CHECK(store.snapshot().hosts.vps.gateway_ensure_attempt_ms == NOW + CADENCE);

    const auto fresh_down = cycle(NOW + 4 * CADENCE, gateway_cycle("unavailable", "inactive"));
    REQUIRE(fresh_down);
    const auto cooldown = cycle(NOW + 5 * CADENCE, gateway_cycle("unavailable", "inactive"));
    REQUIRE(cooldown);
    CHECK(cooldown->notifications_sent == 1);
    REQUIRE(runtime.notify_requests.size() == 2);
    CHECK(runtime.notify_requests.front().issue_key == "fault:vps:gateway-ensure");
    CHECK(runtime.notify_requests.back().issue_key == "fault:vps:gateway");
    REQUIRE(runtime.helper_calls("gateway-ensure").size() == 1);
    CHECK(runtime.helper_calls("gateway-ensure").front().target == vps);
    CHECK(runtime.helper_calls("gateway-restart").empty());
    CHECK(runtime.network_calls("system-one") == 0);
}

TEST_CASE("gateway_recovery_requires_current_evidence_and_a_supporting_helper") {
    auto initial = state::fresh_state(NOW);
    initial.hosts.vps.gateway_unit_state = "active";
    initial.hosts.vps.gateway_unhealthy_cycles = 3;
    initial.hosts.vps.gateway_outage_since_ms = NOW - CADENCE;
    auto store = FakeState::with_cooldown(std::move(initial));
    GatewayRuntime runtime(store);
    const auto cycle = [&](std::int64_t now, core::HelperRun vps_cycle) {
        runtime.push(vps, "cycle", std::move(vps_cycle));
        runtime.push(mac, "cycle", gateway_cycle("ok", "active", 200));
        return run_cycle(store, runtime, FakeClock(now));
    };

    // An older cycle's active state cannot authorize a restart.
    REQUIRE(cycle(NOW, gateway_cycle("unavailable", "")));
    CHECK(store.snapshot().hosts.vps.gateway_unit_state == "unknown");
    CHECK(store.snapshot().hosts.vps.gateway_unhealthy_cycles == 0);
    REQUIRE(cycle(NOW + CADENCE, gateway_cycle("unknown", "active", 503)));
    CHECK(store.snapshot().hosts.vps.gateway_unhealthy_cycles == 0);
    REQUIRE(cycle(NOW + 2 * CADENCE, gateway_cycle("ok", "active", 503)));
    CHECK(store.snapshot().hosts.vps.gateway_unhealthy_cycles == 1);
    REQUIRE(cycle(NOW + 3 * CADENCE, cycle_run("ok", "connected")));
    CHECK(store.snapshot().hosts.vps.gateway_unhealthy_cycles == 0);

    auto old_helper = gateway_cycle("unavailable", "inactive");
    core::set(old_helper.envelope->fields, "verbs", core::JsonArray{"cycle"});
    REQUIRE(cycle(NOW + 4 * CADENCE, old_helper));
    const auto fallback = cycle(NOW + 5 * CADENCE, std::move(old_helper));
    REQUIRE(fallback);
    CHECK(has_gateway_event(*fallback, "helper-capability", "stale_helper"));
    CHECK_FALSE(store.snapshot().hosts.vps.gateway_ensure_attempt_ms);
    CHECK_FALSE(store.snapshot().hosts.vps.gateway_restart_attempt_ms);
    CHECK(runtime.helper_calls("gateway-ensure").empty());
    CHECK(runtime.helper_calls("gateway-restart").empty());
    REQUIRE(runtime.notify_requests.size() == 1);
    CHECK(runtime.notify_requests.front().issue_key == "fault:vps:gateway");
    CHECK(runtime.network_calls("system-one") == 0);
}

TEST_CASE("older gateway cycle evidence cannot reserve a service operation") {
    auto initial = state::fresh_state(NOW);
    initial.hosts.vps.gateway_unit_state = "inactive";
    initial.hosts.vps.gateway_unhealthy_cycles = 3;
    initial.hosts.vps.gateway_outage_since_ms = NOW - CADENCE;
    for (const bool responds : {false, true}) {
        CAPTURE(responds);
        auto store = FakeState::with_cooldown(initial);
        GatewayRuntime runtime(store);
        auto observation = gateway_cycle("unavailable", "inactive", responds ? 200 : 503);
        if (!responds) {
            auto& fields = observation.envelope->fields;
            REQUIRE(std::erase_if(fields, [](const auto& entry) { return entry.first == "verbs"; }) == 1);
        }
        runtime.push(vps, "cycle", std::move(observation));
        runtime.push(mac, "cycle", healthy_cycle());
        const auto cycle = run_cycle(store, runtime, FakeClock(NOW));
        REQUIRE(cycle);
        CHECK(runtime.helper_calls("gateway-ensure").empty());
        CHECK(runtime.helper_calls("gateway-restart").empty());
        CHECK_FALSE(store.snapshot().hosts.vps.gateway_ensure_attempt_ms);
        CHECK(runtime.notify_requests.size() == (responds ? 0U : 1U));
    }
}

TEST_CASE("gateway_recovery_does_not_act_on_report_only_mac_observations") {
    for (const auto status : {"not_applicable", "unknown", "loopback_only", "auth_mismatch",
                              "unsafe_plist", "stale_definition"}) {
        CAPTURE(status);
        auto initial = state::fresh_state(NOW);
        initial.hosts.mac.gateway_unit_state = "active";
        initial.hosts.mac.gateway_unhealthy_cycles = 3;
        initial.hosts.mac.gateway_outage_since_ms = NOW - CADENCE;
        FakeState store(std::move(initial));
        GatewayRuntime runtime(store);
        runtime.push(vps, "cycle", gateway_cycle("ok", "active", 200));
        runtime.push(mac, "cycle", gateway_cycle(status, "active", 503));
        REQUIRE(run_cycle(store, runtime, FakeClock(NOW)));
        CHECK(store.snapshot().hosts.mac.gateway_unhealthy_cycles == 0);
        CHECK_FALSE(store.snapshot().hosts.mac.gateway_restart_attempt_ms);
        CHECK(runtime.helper_calls("gateway-ensure").empty());
        CHECK(runtime.helper_calls("gateway-restart").empty());
        CHECK(runtime.helper_calls("gateway-reload").empty());
    }
}

TEST_CASE("gateway_recovery_defers_both_verbs_when_reservations_fail") {
    for (const auto unit : {"inactive", "active"}) {
        CAPTURE(unit);
        auto initial = state::fresh_state(NOW);
        initial.hosts.vps.gateway_outage_since_ms = NOW - CADENCE;
        initial.hosts.vps.gateway_unhealthy_cycles = 2;
        initial.hosts.vps.gateway_unit_state = unit;
        ReservationFailure store(std::move(initial));
        GatewayRuntime runtime(store);
        runtime.push(vps, "cycle", gateway_cycle("unavailable", unit));
        runtime.push(mac, "cycle", gateway_cycle("ok", "active", 200));
        const auto summary = run_cycle(store, runtime, FakeClock(NOW));
        REQUIRE(summary);
        CHECK(store.rejected);
        CHECK(has_gateway_event(*summary, unit == std::string_view("active") ? "gateway-restart" : "gateway-ensure",
                                "deferred"));
        CHECK(runtime.helper_calls("gateway-ensure").empty());
        CHECK(runtime.helper_calls("gateway-restart").empty());
    }
}

TEST_CASE("gateway recovery accepts only a consistent reply for the requested verb and host") {
    auto initial = state::fresh_state(NOW);
    initial.hosts.vps.gateway_outage_since_ms = NOW - CADENCE;
    initial.hosts.vps.gateway_unhealthy_cycles = 1;
    initial.hosts.vps.gateway_unit_state = "inactive";
    for (const auto& [field, invalid] : {std::pair{"host", "mac"}, {"result", "unexpected"},
                                        {"action", "restart"}, {"activeState", "inactive"}}) {
        CAPTURE(field);
        auto store = FakeState::with_cooldown(initial);
        GatewayRuntime runtime(store);
        runtime.push(vps, "cycle", gateway_cycle("unavailable", "inactive"));
        runtime.push(mac, "cycle", gateway_cycle("ok", "active", 200));
        auto reply = envelope_run("gateway-ensure", true, core::JsonObject{
            {"host", "vps"}, {"result", "started"}, {"action", "start"}, {"activeState", "active"},
        });
        core::set(reply.envelope->fields, field, invalid);
        runtime.push(vps, "gateway-ensure", std::move(reply));
        const auto summary = run_cycle(store, runtime, FakeClock(NOW));
        REQUIRE(summary);
        CHECK(has_gateway_event(*summary, "gateway-ensure", "helper-error"));
        CHECK_FALSE(store.snapshot().hosts.vps.gateway_ensure_pending);
        CHECK(store.snapshot().hosts.vps.gateway_ensure_attempt_ms == NOW);
        REQUIRE(runtime.notify_requests.size() == 1);
        CHECK(runtime.notify_requests.front().issue_key == "fault:vps:gateway");
    }
}

TEST_CASE("gateway start failure details stay bounded through the next cycle") {
    auto initial = state::fresh_state(NOW);
    initial.hosts.vps.gateway_outage_since_ms = NOW - CADENCE;
    initial.hosts.vps.gateway_unhealthy_cycles = 1;
    initial.hosts.vps.gateway_unit_state = "inactive";
    auto store = FakeState::with_cooldown(std::move(initial));
    GatewayRuntime runtime(store);
    auto failure = envelope_run("gateway-ensure", false, core::JsonObject{
        {"host", "vps"}, {"result", "start-failed"}, {"action", "start"}, {"activeState", "inactive"},
    });
    failure.envelope->detail = "\r\n" + std::string(300, 'x');
    runtime.push(vps, "gateway-ensure", std::move(failure));
    for (const auto now : {NOW, NOW + CADENCE}) {
        runtime.push(vps, "cycle", gateway_cycle("unavailable", "inactive"));
        runtime.push(mac, "cycle", healthy_cycle());
        REQUIRE(run_cycle(store, runtime, FakeClock(now)));
        if (now == NOW) {
            CHECK(store.snapshot().hosts.vps.gateway_ensure_detail == std::string(180, 'x'));
            CHECK(runtime.notify_requests.empty());
        }
    }
    REQUIRE(runtime.notify_requests.size() == 1);
    CHECK(runtime.notify_requests.front().message == "gateway-ensure start failed: " + std::string(180, 'x') + ".");
}

TEST_CASE("another host's cycle cannot authorize or verify gateway recovery") {
    auto initial = state::fresh_state(NOW);
    initial.hosts.vps.gateway_outage_since_ms = NOW - CADENCE;
    initial.hosts.vps.gateway_unhealthy_cycles = 3;
    initial.hosts.vps.gateway_unit_state = "active";
    for (const bool pending : {false, true}) {
        CAPTURE(pending);
        if (pending) initial.hosts.vps.gateway_ensure_pending = "started";
        auto store = FakeState::with_cooldown(initial);
        GatewayRuntime runtime(store);
        auto wrong_host = gateway_cycle(pending ? "ok" : "unavailable", "active", pending ? 200 : 503);
        core::set(wrong_host.envelope->fields, "host", "mac");
        runtime.push(vps, "cycle", std::move(wrong_host));
        runtime.push(mac, "cycle", healthy_cycle());
        REQUIRE(run_cycle(store, runtime, FakeClock(NOW)));
        const auto state = store.snapshot();
        CHECK(state.hosts.vps.gateway_unhealthy_cycles == 0);
        CHECK(state.hosts.vps.gateway_ensure_pending == initial.hosts.vps.gateway_ensure_pending);
        CHECK_FALSE(state.hosts.vps.gateway_restart_attempt_ms);
        CHECK(runtime.helper_calls("gateway-restart").empty());
        CHECK(runtime.helper_calls("gateway-ensure").empty());
        CHECK(runtime.notify_requests.empty());
    }
}
