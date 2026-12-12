#include "fixtures.hpp"
#include "watchdog/controller/controller.hpp"
#include "watchdog/core/helper_call.hpp"

#include <algorithm>
#include <doctest.h>

using namespace watchdog;
using namespace watchdog::controller;
using namespace watchdog::controller::test;
using namespace std::chrono_literals;

namespace {

constexpr std::int64_t NOW = 1'800'000'000'000;
constexpr std::int64_t CADENCE = 300'000;
constexpr auto ENSURE_COOLDOWN_MS = std::chrono::milliseconds(1h).count();
constexpr auto RESTART_COOLDOWN_MS = std::chrono::milliseconds(6h).count();

core::HelperRun gateway_cycle(std::string_view status, std::string_view unit,
                              std::optional<std::uint16_t> health = std::nullopt) {
    auto facts = gateway(status);
    if (!unit.empty()) core::set(*facts.as_object(), "unitState", unit);
    if (health) core::set(*facts.as_object(), "health", *health);
    return cycle_run("ok", "connected", {}, {}, std::move(facts));
}

core::HelperRun gateway_reply(core::ExecutionTarget target, std::string_view verb, bool ok,
                              std::string_view result, std::string_view action, std::string_view unit) {
    return envelope_run(verb, ok, core::JsonObject{
        {"host", core::as_str(target)}, {"result", result}, {"action", action}, {"activeState", unit},
    });
}

const CycleEvent* gateway_event(const CycleSummary& summary, std::string_view action, std::string_view result,
                                core::ExecutionTarget target = vps) {
    const auto found = std::ranges::find_if(summary.events, [&](const auto& event) {
        return event.action == action && event.result == result && event.host == core::as_str(target);
    });
    return found == summary.events.end() ? nullptr : &*found;
}

class GatewayRuntime : public FakeRuntime {
public:
    explicit GatewayRuntime(const FakeState& store) : store_(store) {}

    auto cycle(std::int64_t now, core::HelperRun vps_cycle, core::HelperRun mac_cycle = healthy_cycle()) {
        expected_ms_ = now;
        push(vps, "cycle", std::move(vps_cycle));
        push(mac, "cycle", std::move(mac_cycle));
        return run_cycle(store_, *this, FakeClock(now));
    }

    RunResult run_helper(core::ExecutionTarget target, const core::HelperRequest& request,
                         std::chrono::milliseconds deadline) override {
        const auto verb = request.invocation().verb();
        if (core::is_gateway_service_verb(verb)) {
            REQUIRE(target.remote_host());
            CHECK(deadline == 120s);
            CHECK(request.invocation().remote_args() == std::vector<std::string>{std::string(core::as_str(verb))});
            CHECK_FALSE(request.invocation().profile());
            CHECK_FALSE(request.stdin_bytes());
            const auto snapshot = store_.snapshot();
            const auto& host = snapshot.hosts.at(*target.remote_host());
            const auto reservation = verb == core::Verb::gateway_ensure
                ? host.gateway_ensure_attempt_ms : host.gateway_restart_attempt_ms;
            REQUIRE(reservation == expected_ms_);
        }
        return FakeRuntime::run_helper(target, request, deadline);
    }

    core::Result<core::ProcessOutput, core::RuntimeError> fixed_operation(const core::FixedOperation& operation) override {
        fixed_operations.push_back(operation);
        return FakeRuntime::fixed_operation(operation);
    }

    std::vector<core::FixedOperation> fixed_operations;

private:
    const FakeState& store_;
    std::int64_t expected_ms_ = NOW;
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

TEST_CASE("healthy_gateway_needs_nothing and runs only read operations") {
    auto initial = state::fresh_state(NOW);
    initial.hosts.vps.gateway_unit_state = "active";
    initial.hosts.mac.gateway_unit_state = "inactive";
    for (const auto host : core::HOST_ORDER) {
        initial.hosts.at(host).gateway_unhealthy_cycles = 3;
        initial.hosts.at(host).gateway_outage_since_ms = NOW - CADENCE;
    }
    auto store = FakeState::with_cooldown(std::move(initial));
    GatewayRuntime runtime(store);
    const auto summary = runtime.cycle(NOW, gateway_cycle("ok", "active", 200),
                                      gateway_cycle("ok", "", 200));
    REQUIRE(summary);
    CHECK(summary->overall_status == "ok");
    const auto* running = gateway_event(*summary, "gateway-ensure", "running");
    REQUIRE(running);
    CHECK(running->fields == std::map<std::string, std::string>{{"action", "none"}, {"activeState", "active"}});
    const auto* unknown = gateway_event(*summary, "gateway-ensure", "state-unknown", mac);
    REQUIRE(unknown);
    CHECK(unknown->fields == std::map<std::string, std::string>{{"action", "none"}, {"activeState", "unknown"}});
    const auto state = store.snapshot();
    CHECK(state.hosts.vps.gateway_unit_state == "active");
    CHECK(state.hosts.mac.gateway_unit_state == "unknown");
    for (const auto host : core::HOST_ORDER) {
        CHECK_FALSE(state.hosts.at(host).gateway_ensure_attempt_ms);
        CHECK_FALSE(state.hosts.at(host).gateway_restart_attempt_ms);
    }
    REQUIRE(runtime.calls.size() == 3);
    CHECK(runtime.calls[0].target == vps);
    CHECK(runtime.calls[0].verb == "cycle");
    CHECK(runtime.calls[1].target == mac);
    CHECK(runtime.calls[1].verb == "cycle");
    CHECK(runtime.calls[2].target == pi);
    CHECK(runtime.calls[2].verb == "inspect");
    CHECK(runtime.fixed_operations == std::vector<core::FixedOperation>{core::fixed::VersionRead{core::VersionReadKind::cli}});
    CHECK(runtime.network_labels == std::vector<std::string>{"release"});
    CHECK(runtime.notify_requests.empty());
}

TEST_CASE("gateway_start_reserves_after_grace_and_verifies_health_on_a_later_cycle") {
    auto initial = state::fresh_state(NOW);
    initial.hosts.vps.gateway_unhealthy_cycles = 1;
    initial.hosts.vps.gateway_unit_state = "inactive";
    auto store = FakeState::with_cooldown(std::move(initial));
    GatewayRuntime runtime(store);
    const auto cycle = [&](std::int64_t now, core::HelperRun vps_cycle) {
        return runtime.cycle(now, std::move(vps_cycle), gateway_cycle("ok", "active", 200));
    };

    const auto grace = cycle(NOW, gateway_cycle("unavailable", "inactive"));
    REQUIRE(grace);
    CHECK(gateway_event(*grace, "gateway-outage", "grace"));
    CHECK(gateway_event(*grace, "gateway-ensure", "running", mac));
    CHECK_FALSE(store.snapshot().hosts.vps.gateway_ensure_attempt_ms);
    CHECK(runtime.helper_calls("gateway-ensure").empty());
    CHECK(runtime.helper_calls("gateway-restart").empty());

    runtime.push(vps, "gateway-ensure", gateway_reply(vps, "gateway-ensure", true, "started", "start", "active"));
    const auto start = cycle(NOW + CADENCE, gateway_cycle("unavailable", "inactive"));
    REQUIRE(start);
    CHECK(gateway_event(*start, "gateway-ensure", "started"));
    CHECK(store.snapshot().hosts.vps.gateway_ensure_pending == "started");
    CHECK(start->notifications_sent == 0);

    const auto after_start = store.snapshot().hosts.vps;
    const auto unknown = cycle(NOW + 2 * CADENCE, gateway_cycle("ok", "unknown"));
    REQUIRE(unknown);
    CHECK(gateway_event(*unknown, "gateway-ensure-alert", "health-unknown"));
    CHECK(store.snapshot().hosts.vps.gateway_ensure_pending == "started");
    CHECK(store.snapshot().hosts.vps.gateway_unit_state == after_start.gateway_unit_state);
    CHECK(store.snapshot().hosts.vps.gateway_unhealthy_cycles == after_start.gateway_unhealthy_cycles);
    CHECK(unknown->notifications_sent == 0);

    const auto verified = cycle(NOW + 3 * CADENCE, gateway_cycle("ok", "inactive", 200));
    REQUIRE(verified);
    CHECK(gateway_event(*verified, "gateway-ensure-alert", "sent"));
    CHECK(verified->notifications_sent == 1);
    CHECK_FALSE(store.snapshot().hosts.vps.gateway_ensure_pending);
    CHECK_FALSE(store.snapshot().hosts.vps.gateway_outage_since_ms);
    CHECK(store.snapshot().hosts.vps.gateway_unit_state == "active");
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

TEST_CASE("unknown_unit_uses_ensure_to_learn_the_state") {
    auto store = FakeState::with_cooldown(state::fresh_state(NOW));
    GatewayRuntime runtime(store);
    const auto healthy = runtime.cycle(NOW, gateway_cycle("ok", "", 200));
    REQUIRE(healthy);
    CHECK(gateway_event(*healthy, "gateway-ensure", "state-unknown"));
    CHECK(store.snapshot().hosts.vps.gateway_unit_state == "unknown");
    CHECK(runtime.helper_calls("gateway-ensure").empty());

    const auto first = runtime.cycle(NOW + CADENCE, gateway_cycle("unavailable", ""));
    REQUIRE(first);
    CHECK(first->overall_status == "degraded");
    CHECK(gateway_event(*first, "gateway-outage", "grace"));
    CHECK(store.snapshot().hosts.vps.gateway_unhealthy_cycles == 1);
    CHECK_FALSE(store.snapshot().hosts.vps.gateway_ensure_attempt_ms);

    auto refusal = gateway_reply(vps, "gateway-ensure", false, "state-unknown", "none", "unknown");
    refusal.envelope->detail = "gateway unit state backend unavailable";
    runtime.push(vps, "gateway-ensure", std::move(refusal));
    const auto second = runtime.cycle(NOW + 2 * CADENCE, gateway_cycle("unavailable", ""));
    REQUIRE(second);
    const auto* refused = gateway_event(*second, "gateway-ensure", "state-unknown");
    REQUIRE(refused);
    CHECK(refused->fields == std::map<std::string, std::string>{{"action", "none"}, {"activeState", "unknown"}});
    const auto attempted = store.snapshot();
    CHECK(attempted.hosts.vps.gateway_unhealthy_cycles == 2);
    CHECK(attempted.hosts.vps.gateway_ensure_pending == "state-unknown");
    CHECK(attempted.hosts.vps.gateway_ensure_attempt_ms == NOW + 2 * CADENCE);
    CHECK_FALSE(attempted.hosts.vps.gateway_restart_attempt_ms);
    CHECK(runtime.notify_requests.empty());

    const auto next = runtime.cycle(NOW + 3 * CADENCE, gateway_cycle("unavailable", ""));
    REQUIRE(next);
    CHECK(gateway_event(*next, "gateway-ensure-alert", "delivered"));
    CHECK_FALSE(store.snapshot().hosts.vps.gateway_ensure_pending);
    CHECK_FALSE(store.snapshot().hosts.vps.gateway_ensure_detail);
    REQUIRE(runtime.notify_requests.size() == 1);
    CHECK(runtime.notify_requests.front().issue_key == "fault:vps:gateway-ensure");
    CHECK(runtime.notify_requests.front().message == "gateway-ensure start failed: gateway unit state backend unavailable.");
    CHECK(runtime.helper_calls("gateway-ensure").size() == 1);
    CHECK(runtime.helper_calls("gateway-restart").empty());
    CHECK(runtime.network_calls("system-one") == 0);
}

TEST_CASE("down cycles select the cached unit and learn a state change from the helper reply") {
    auto initial = state::fresh_state(NOW);
    initial.hosts.vps.gateway_unit_state = "active";
    initial.hosts.vps.gateway_unhealthy_cycles = 2;
    initial.hosts.vps.gateway_outage_since_ms = NOW - CADENCE;
    auto store = FakeState::with_cooldown(std::move(initial));
    GatewayRuntime runtime(store);

    auto stopped = gateway_reply(vps, "gateway-restart", false, "not-active", "none", "inactive");
    stopped.envelope->detail = "gateway unit is not active";
    runtime.push(vps, "gateway-restart", std::move(stopped));
    const auto restart = runtime.cycle(NOW, gateway_cycle("unavailable", "inactive"));
    REQUIRE(restart);
    const auto* refused = gateway_event(*restart, "gateway-restart", "not-active");
    REQUIRE(refused);
    CHECK(refused->fields == std::map<std::string, std::string>{{"action", "none"}, {"activeState", "inactive"}});
    CHECK(store.snapshot().hosts.vps.gateway_unhealthy_cycles == 3);
    CHECK(store.snapshot().hosts.vps.gateway_unit_state == "inactive");
    CHECK(store.snapshot().hosts.vps.gateway_restart_attempt_ms == NOW);
    REQUIRE(runtime.notify_requests.size() == 1);
    CHECK(runtime.notify_requests.front().issue_key == "fault:vps:gateway-restart");
    CHECK(runtime.notify_requests.front().message == "gateway-restart failed: gateway unit is not active.");

    runtime.push(vps, "gateway-ensure", gateway_reply(vps, "gateway-ensure", true, "running", "none", "active"));
    const auto ensure = runtime.cycle(NOW + CADENCE, gateway_cycle("unavailable", ""));
    REQUIRE(ensure);
    CHECK(gateway_event(*ensure, "gateway-ensure", "running"));
    CHECK(store.snapshot().hosts.vps.gateway_unhealthy_cycles == 4);
    CHECK(store.snapshot().hosts.vps.gateway_unit_state == "active");
    CHECK(store.snapshot().hosts.vps.gateway_ensure_attempt_ms == NOW + CADENCE);
    CHECK_FALSE(store.snapshot().hosts.vps.gateway_ensure_pending);
    CHECK(runtime.notify_requests.size() == 1);
    CHECK(runtime.helper_calls("gateway-ensure").size() == 1);
    CHECK(runtime.helper_calls("gateway-restart").size() == 1);
    CHECK(runtime.network_calls("system-one") == 0);
}

TEST_CASE("VPS legacy HTTP 200 with an absent listener stays read only") {
    auto initial = state::fresh_state(NOW);
    initial.hosts.vps.gateway_unit_state = "inactive";
    initial.hosts.vps.gateway_unhealthy_cycles = 3;
    initial.hosts.vps.gateway_outage_since_ms = NOW - CADENCE;
    auto store = FakeState::with_cooldown(std::move(initial));
    GatewayRuntime runtime(store);
    const auto cycle = runtime.cycle(NOW, gateway_cycle("unavailable", "inactive", 200));
    REQUIRE(cycle);
    CHECK(cycle->overall_status == "ok");
    CHECK(gateway_event(*cycle, "gateway-ensure", "inactive"));
    CHECK(gateway_event(*cycle, "gateway-outage", "recovered"));
    CHECK(runtime.helper_calls("gateway-ensure").empty());
    CHECK(runtime.helper_calls("gateway-restart").empty());
    CHECK_FALSE(store.snapshot().hosts.vps.gateway_ensure_attempt_ms);
    CHECK(runtime.notify_requests.empty());
}

TEST_CASE("unadvertised gateway ensure is attempted once even when the old helper refuses it") {
    for (const std::string_view unit : {"inactive", "unknown"}) {
        CAPTURE(unit);
        auto initial = state::fresh_state(NOW);
        initial.hosts.vps.gateway_unit_state = unit;
        auto store = FakeState::with_cooldown(std::move(initial));
        GatewayRuntime runtime(store);

        auto observation = gateway_cycle("unavailable", "", 503);
        auto& fields = observation.envelope->fields;
        if (unit == "inactive") {
            core::set(fields, "verbs", core::JsonArray{"cycle"});
        } else {
            REQUIRE(std::erase_if(fields, [](const auto& entry) { return entry.first == "verbs"; }) == 1);
        }
        const auto first = runtime.cycle(NOW, observation);
        REQUIRE(first);
        CHECK(gateway_event(*first, "gateway-outage", "grace"));
        const bool stale_helper = gateway_event(*first, "helper-capability", "stale_helper") != nullptr;
        CHECK(stale_helper == (unit == "inactive"));
        CHECK(runtime.helper_calls("gateway-ensure").empty());
        CHECK(runtime.notify_requests.empty());

        runtime.push(vps, "gateway-ensure", core::HelperRun{process_output(64, {}), std::nullopt});
        const auto attempt = runtime.cycle(NOW + CADENCE, observation);
        REQUIRE(attempt);
        const auto* failed = gateway_event(*attempt, "gateway-ensure", "helper-error");
        REQUIRE(failed);
        CHECK(failed->fields == std::map<std::string, std::string>{{"action", "none"}, {"activeState", "unknown"}});
        CHECK(gateway_event(*attempt, "gateway-outage-alert", "delivered"));
        CHECK(store.snapshot().hosts.vps.gateway_ensure_attempt_ms == NOW + CADENCE);
        CHECK(store.snapshot().hosts.vps.gateway_unit_state == "unknown");
        CHECK_FALSE(store.snapshot().hosts.vps.gateway_ensure_pending);

        const auto retry = runtime.cycle(NOW + 2 * CADENCE, std::move(observation));
        REQUIRE(retry);
        CHECK(store.snapshot().hosts.vps.gateway_ensure_attempt_ms == NOW + CADENCE);
        REQUIRE(runtime.helper_calls("gateway-ensure").size() == 1);
        CHECK(runtime.helper_calls("gateway-ensure").front().target == vps);
        CHECK(runtime.helper_calls("gateway-restart").empty());
        REQUIRE(runtime.notify_requests.size() == 1);
        CHECK(runtime.notify_requests.front().issue_key == "fault:vps:gateway");
        CHECK(runtime.network_calls("system-one") == 0);
    }
}

TEST_CASE("an old helper refusing restart consumes the six-hour reservation and alerts immediately") {
    auto initial = state::fresh_state(NOW);
    initial.hosts.vps.gateway_unit_state = "active";
    initial.hosts.vps.gateway_unhealthy_cycles = 2;
    initial.hosts.vps.gateway_outage_since_ms = NOW - 2 * CADENCE;
    auto store = FakeState::with_cooldown(std::move(initial));
    GatewayRuntime runtime(store);
    auto observation = gateway_cycle("unavailable", "active");
    core::set(observation.envelope->fields, "verbs", core::JsonArray{"cycle"});
    runtime.push(vps, "gateway-restart", core::HelperRun::from_process(process_output(64, {})));

    const auto cycle = runtime.cycle(NOW, std::move(observation));
    REQUIRE(cycle);
    CHECK(gateway_event(*cycle, "gateway-restart", "helper-error"));
    CHECK(gateway_event(*cycle, "gateway-restart-alert", "sent"));
    const auto host = store.snapshot().hosts.vps;
    CHECK(host.gateway_restart_attempt_ms == NOW);
    CHECK(host.gateway_unit_state == "unknown");
    CHECK(host.gateway_outage_alerted == true);
    CHECK_FALSE(host.gateway_ensure_pending);
    REQUIRE(runtime.notify_requests.size() == 1);
    CHECK(runtime.notify_requests.front().issue_key == "fault:vps:gateway-restart");
    CHECK(runtime.notify_requests.front().message == "gateway-restart failed: unknown.");
}

TEST_CASE("the helper call decoder admits only fixed gateway verbs and refuses command, unit and URL fields") {
    for (const auto verb : {core::Verb::gateway_ensure, core::Verb::gateway_restart}) {
        CAPTURE(core::as_str(verb));
        const auto invocation = core::HelperInvocation::make(verb);
        REQUIRE(invocation);
        const auto request = core::HelperRequest::make(*invocation);
        REQUIRE(request);
        const auto frame = core::to_json(core::HelperCall{1, vps, *request, 120'000});
        const auto decoded = core::helper_call_from_json(frame);
        REQUIRE(decoded);
        CHECK(decoded->request.invocation() == *invocation);
        for (const auto field : {"command", "unit", "url"}) {
            auto extended = frame;
            core::set(*extended.as_object(), field, "fixture");
            CHECK_FALSE(core::helper_call_from_json(extended));
        }
        auto unknown = frame;
        core::set(*unknown.as_object(), "args", core::JsonArray{"gateway-unknown"});
        const auto refused = core::helper_call_from_json(unknown);
        REQUIRE_FALSE(refused);
        CHECK(refused.error().kind == core::ProtocolErrorKind::invalid_field);
    }
    const auto unknown = core::HelperInvocation::parse(std::vector<std::string>{"gateway-unknown"});
    REQUIRE_FALSE(unknown);
    CHECK(unknown.error().kind == core::InvocationErrorKind::unsupported_verb);
}

TEST_CASE("Mac report-only gateway statuses without a failed HTTP response never dispatch service verbs") {
    for (const std::string_view status : {"not_applicable", "unknown", "loopback_only", "auth_mismatch",
                                         "unsafe_plist", "stale_definition"}) {
        CAPTURE(status);
        auto initial = state::fresh_state(NOW);
        initial.hosts.mac.gateway_unit_state = "active";
        initial.hosts.mac.gateway_unhealthy_cycles = 3;
        initial.hosts.mac.gateway_outage_since_ms = NOW - CADENCE;
        FakeState store(std::move(initial));
        GatewayRuntime runtime(store);
        const auto cycle = runtime.cycle(NOW, gateway_cycle("ok", "active", 200), gateway_cycle(status, "active"));
        REQUIRE(cycle);
        const auto mac_state = store.snapshot().hosts.mac;
        const bool resets_streak = status == "not_applicable" || status == "unknown" || status == "auth_mismatch";
        CHECK(mac_state.gateway_unhealthy_cycles == (resets_streak ? 0U : 3U));
        if (status == "not_applicable") {
            CHECK_FALSE(mac_state.gateway_unit_state);
        } else {
            CHECK(mac_state.gateway_unit_state == "active");
        }
        CHECK_FALSE(mac_state.gateway_ensure_attempt_ms);
        CHECK_FALSE(mac_state.gateway_restart_attempt_ms);
        CHECK(runtime.helper_calls("gateway-ensure").empty());
        CHECK(runtime.helper_calls("gateway-restart").empty());
        CHECK(runtime.helper_calls("gateway-reload").empty());
    }
}

TEST_CASE("an HTTP 503 qualifies a degraded gateway and an unreadable job refuses restart") {
    for (const std::string_view status : {"ok", "unknown", "loopback_only", "auth_mismatch", "unsafe_plist",
                                         "stale_definition", "job_unknown", "unavailable"}) {
        CAPTURE(status);
        auto initial = state::fresh_state(NOW);
        initial.hosts.mac.gateway_unit_state = "active";
        initial.hosts.mac.gateway_unhealthy_cycles = 2;
        initial.hosts.mac.gateway_outage_since_ms = NOW - 2 * CADENCE;
        auto store = FakeState::with_cooldown(std::move(initial));
        GatewayRuntime runtime(store);
        auto observation = gateway_cycle(status, "unknown", 503);
        if (status == "loopback_only") {
            auto* facts = core::find(observation.envelope->fields, "gateway")->as_object();
            core::set(*facts, "listener", "loopback_only");
        }
        auto unreadable = gateway_reply(mac, "gateway-restart", false, "state-unknown", "none", "unknown");
        unreadable.envelope->detail = "gateway job state is not readable";
        runtime.push(mac, "gateway-restart", std::move(unreadable));

        const auto cycle = runtime.cycle(NOW, gateway_cycle("ok", "active", 200), std::move(observation));
        REQUIRE(cycle);
        CHECK(cycle->overall_status == "degraded");
        const auto* declined = gateway_event(*cycle, "gateway-restart", "state-unknown", mac);
        REQUIRE(declined);
        CHECK(declined->fields == std::map<std::string, std::string>{{"action", "none"}, {"activeState", "unknown"}});
        CHECK(gateway_event(*cycle, "gateway-restart-alert", "sent", mac));
        const auto mac_state = store.snapshot().hosts.mac;
        CHECK(mac_state.gateway_unhealthy_cycles == 3);
        CHECK(mac_state.gateway_unit_state == "unknown");
        CHECK(mac_state.gateway_restart_attempt_ms == NOW);
        CHECK_FALSE(mac_state.gateway_ensure_attempt_ms);
        CHECK_FALSE(mac_state.gateway_ensure_pending);
        CHECK(runtime.helper_calls("gateway-ensure").empty());
        CHECK(runtime.helper_calls("gateway-reload").empty());
        REQUIRE(runtime.helper_calls("gateway-restart").size() == 1);
        CHECK(runtime.helper_calls("gateway-restart").front().target == mac);
        REQUIRE_FALSE(runtime.notify_requests.empty());
        CHECK(runtime.notify_requests.back().issue_key == "fault:mac:gateway-restart");
        CHECK(runtime.notify_requests.back().message == "gateway-restart failed: gateway job state is not readable.");
        CHECK(runtime.network_calls("system-one") == 0);
    }
}

TEST_CASE("a degraded gateway verifies a pending ensure before selecting another service operation") {
    for (const std::string_view status : {"unsafe_plist", "auth_mismatch"}) {
        CAPTURE(status);
        auto initial = state::fresh_state(NOW);
        initial.hosts.mac.gateway_outage_since_ms = NOW - CADENCE;
        initial.hosts.mac.gateway_unhealthy_cycles = 3;
        initial.hosts.mac.gateway_unit_state = "active";
        initial.hosts.mac.gateway_ensure_attempt_ms = NOW - CADENCE;
        initial.hosts.mac.gateway_ensure_pending = "started";
        auto store = FakeState::with_cooldown(std::move(initial));
        GatewayRuntime runtime(store);

        const auto cycle = runtime.cycle(NOW, gateway_cycle("ok", "active", 200), gateway_cycle(status, ""));
        REQUIRE(cycle);
        const auto mac_state = store.snapshot().hosts.mac;
        CHECK(mac_state.gateway_unhealthy_cycles == (status == "auth_mismatch" ? 0U : 3U));
        CHECK(mac_state.gateway_unit_state == "active");
        CHECK(mac_state.gateway_ensure_attempt_ms == NOW - CADENCE);
        CHECK_FALSE(mac_state.gateway_ensure_pending);
        CHECK_FALSE(mac_state.gateway_ensure_detail);
        CHECK(runtime.helper_calls("gateway-ensure").empty());
        CHECK(runtime.helper_calls("gateway-restart").empty());
        CHECK(gateway_event(*cycle, "gateway-ensure-alert", "sent", mac));
        REQUIRE_FALSE(runtime.notify_requests.empty());
        CHECK(runtime.notify_requests.back().issue_key == "fault:mac:gateway-ensure");
        if (status == "auth_mismatch") {
            CHECK(runtime.notify_requests.back().title == "codex watchdog: mac gateway started");
            CHECK(runtime.notify_requests.back().message ==
                "The mac gateway was down; gateway-ensure started it. The listener answers, "
                "but gateway authorization still needs attention.");
        } else {
            CHECK(runtime.notify_requests.back().title == "codex watchdog: mac gateway still down");
            CHECK(runtime.notify_requests.back().message ==
                "The mac gateway was down; gateway-ensure started it but the next cycle still reports "
                "the listener absent or /health failing.");
        }
    }
}

TEST_CASE("an inapplicable gateway cannot authorize an effect and cancels any pending verification") {
    for (const bool pending : {false, true}) {
        CAPTURE(pending);
        auto initial = state::fresh_state(NOW);
        initial.hosts.vps.gateway_outage_since_ms = NOW - 2 * CADENCE;
        initial.hosts.vps.gateway_outage_alerted = true;
        initial.hosts.vps.gateway_unhealthy_cycles = 3;
        initial.hosts.vps.gateway_unit_state = "active";
        initial.hosts.vps.gateway_ensure_attempt_ms = NOW - ENSURE_COOLDOWN_MS;
        initial.hosts.vps.gateway_restart_attempt_ms = NOW - RESTART_COOLDOWN_MS;
        if (pending) {
            initial.hosts.vps.gateway_ensure_pending = "started";
            initial.hosts.vps.gateway_ensure_detail = "synthetic start readback";
        }

        for (const std::string_view status : {"not_applicable", "unavailable"}) {
            CAPTURE(status);
            auto store = FakeState::with_cooldown(initial);
            GatewayRuntime runtime(store);

            auto observation = gateway_cycle(status, "active", 503);
            if (status == "unavailable") {
                auto* facts = core::find(observation.envelope->fields, "gateway")->as_object();
                core::set(*facts, "applicable", false);
            }
            REQUIRE(runtime.cycle(NOW, std::move(observation)));
            const auto host = store.snapshot().hosts.vps;
            CHECK(host.gateway_unhealthy_cycles == 0);
            CHECK_FALSE(host.gateway_unit_state);
            CHECK_FALSE(host.gateway_outage_since_ms);
            CHECK_FALSE(host.gateway_outage_alerted);
            CHECK_FALSE(host.gateway_ensure_pending);
            CHECK_FALSE(host.gateway_ensure_detail);
            CHECK(host.gateway_ensure_attempt_ms == NOW - ENSURE_COOLDOWN_MS);
            CHECK(host.gateway_restart_attempt_ms == NOW - RESTART_COOLDOWN_MS);
            REQUIRE(runtime.cycle(NOW + CADENCE, gateway_cycle("ok", "active", 200)));
            CHECK(runtime.helper_calls("gateway-ensure").empty());
            CHECK(runtime.helper_calls("gateway-restart").empty());
            CHECK(runtime.notify_requests.empty());
        }
    }
}

TEST_CASE("gateway ensure and restart observe the exact one-hour and six-hour reservation windows") {
    for (const auto verb : {core::Verb::gateway_ensure, core::Verb::gateway_restart}) {
        const bool ensure = verb == core::Verb::gateway_ensure;
        const auto name = core::as_str(verb);
        const auto window = ensure ? ENSURE_COOLDOWN_MS : RESTART_COOLDOWN_MS;
        const auto unit = ensure ? "inactive" : "active";
        for (const auto offset : {1, 0}) {
            CAPTURE(name);
            CAPTURE(offset);
            const auto previous = NOW - window + offset;
            auto initial = state::fresh_state(NOW);
            initial.hosts.vps.gateway_outage_since_ms = NOW - CADENCE;
            initial.hosts.vps.gateway_outage_alerted = true;
            initial.hosts.vps.gateway_unhealthy_cycles = 2;
            initial.hosts.vps.gateway_unit_state = unit;
            if (ensure) {
                initial.hosts.vps.gateway_ensure_attempt_ms = previous;
            } else {
                initial.hosts.vps.gateway_restart_attempt_ms = previous;
            }
            auto store = FakeState::with_cooldown(std::move(initial));
            GatewayRuntime runtime(store);
            const auto result = ensure ? "start-failed" : "restart-failed";
            runtime.push(vps, name, gateway_reply(vps, name, false, result, ensure ? "start" : "restart", unit));
            auto observation = gateway_cycle("unavailable", unit);
            core::set(observation.envelope->fields, "verbs", core::JsonArray{"cycle"});
            const auto cycle = runtime.cycle(NOW, std::move(observation));
            REQUIRE(cycle);
            const auto host = store.snapshot().hosts.vps;
            const auto reservation = ensure ? host.gateway_ensure_attempt_ms : host.gateway_restart_attempt_ms;
            const bool due = offset == 0;
            CHECK((gateway_event(*cycle, name, result) != nullptr) == due);
            CHECK(reservation == (due ? NOW : previous));
            CHECK(runtime.helper_calls(name).size() == (due ? 1U : 0U));
            CHECK(runtime.helper_calls(ensure ? "gateway-restart" : "gateway-ensure").empty());
        }
    }
}

TEST_CASE("gateway ensure and restart require a persisted reservation before dispatch") {
    for (const auto unit : {"inactive", "active"}) {
        CAPTURE(unit);
        auto initial = state::fresh_state(NOW);
        initial.hosts.vps.gateway_outage_since_ms = NOW - CADENCE;
        initial.hosts.vps.gateway_unhealthy_cycles = 2;
        initial.hosts.vps.gateway_unit_state = unit;
        ReservationFailure store(std::move(initial));
        GatewayRuntime runtime(store);
        const auto summary = runtime.cycle(NOW, gateway_cycle("unavailable", unit));
        REQUIRE(summary);
        CHECK(store.rejected);
        const bool restart = unit == std::string_view("active");
        const auto* deferred = gateway_event(*summary, restart ? "gateway-restart" : "gateway-ensure", "deferred");
        REQUIRE(deferred);
        CHECK(deferred->fields.at("action") == (restart ? "restart" : "start"));
        CHECK(deferred->detail == "reservation could not be persisted before the effect");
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
        CHECK(gateway_event(*summary, "gateway-ensure", "helper-error"));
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

TEST_CASE("absent and wrong-host gateway evidence cannot authorize or verify a repair") {
    for (const bool wrong_host : {false, true}) {
        for (const bool pending : {false, true}) {
            CAPTURE(wrong_host);
            CAPTURE(pending);
            auto initial = state::fresh_state(NOW);
            auto& before = initial.hosts.vps;
            before.gateway_outage_since_ms = NOW - CADENCE;
            before.gateway_outage_alerted = false;
            before.gateway_unhealthy_cycles = 3;
            before.gateway_unit_state = "active";
            before.gateway_ensure_attempt_ms = NOW - ENSURE_COOLDOWN_MS;
            before.gateway_restart_attempt_ms = NOW - RESTART_COOLDOWN_MS;
            if (pending) {
                before.gateway_ensure_pending = "started";
                before.gateway_ensure_detail = "synthetic start readback";
            }
            auto store = FakeState::with_cooldown(initial);
            GatewayRuntime runtime(store);
            auto observation = cycle_run("ok", "connected");
            if (wrong_host) {
                observation = gateway_cycle(pending ? "ok" : "unavailable", "active", pending ? 200 : 503);
                core::set(observation.envelope->fields, "host", "mac");
            }
            REQUIRE(runtime.cycle(NOW, std::move(observation)));
            const auto after = store.snapshot().hosts.vps;
            CHECK(after.gateway_unhealthy_cycles == before.gateway_unhealthy_cycles);
            CHECK(after.gateway_unit_state == before.gateway_unit_state);
            CHECK(after.gateway_outage_since_ms == before.gateway_outage_since_ms);
            CHECK(after.gateway_outage_alerted == before.gateway_outage_alerted);
            CHECK(after.gateway_ensure_pending == before.gateway_ensure_pending);
            CHECK(after.gateway_ensure_detail == before.gateway_ensure_detail);
            CHECK(after.gateway_ensure_attempt_ms == before.gateway_ensure_attempt_ms);
            CHECK(after.gateway_restart_attempt_ms == before.gateway_restart_attempt_ms);
            CHECK(runtime.helper_calls("gateway-restart").empty());
            CHECK(runtime.helper_calls("gateway-ensure").empty());
            CHECK(runtime.notify_requests.empty());
        }
    }
}
