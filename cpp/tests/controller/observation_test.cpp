#include "doctest.h"
#include "fixtures.hpp"

#include <algorithm>

namespace watchdog::controller::test {
namespace {

using namespace std::string_view_literals;
constexpr std::int64_t now = 1'800'000'000'000;

const CycleEvent* vps_event(const CycleSummary& summary, std::string_view action) {
    const auto found = std::ranges::find_if(summary.events, [action](const CycleEvent& event) {
        return event.action == action && event.host == "vps";
    });
    return found == summary.events.end() ? nullptr : &*found;
}

CycleSummary observe(core::HelperRun run, FakeRuntime& runtime, FakeState& state) {
    runtime.push(vps, "cycle", std::move(run));
    runtime.push(mac, "cycle", healthy_cycle());
    auto result = run_cycle(state, runtime, FakeClock(now));
    REQUIRE(result);
    return std::move(*result);
}

TEST_CASE("real_unhealthy_cycle_preserves_daemon_pool_profiles_and_policy") {
    struct Case { std::string_view name, status, pool; };
    for (const auto& row : {Case{"daemon-down", "daemon_down", "ok"}, Case{"expired", "ok", "dead_slot"},
                            Case{"usage-unauthorized", "ok", "ok"}, Case{"usage-unavailable", "ok", "ok"}}) {
        CAPTURE(row.name);
        auto run = helper_fixture(row.name);
        auto envelope = envelope_of(run);
        REQUIRE(envelope);
        CHECK(envelope->ok == false);
        CHECK(*core::find(envelope->fields, "credentialPolicy") == core::Json("host-local"));
        auto state = FakeState::with_cooldown(state::fresh_state(now));
        FakeRuntime runtime;
        auto summary = observe(std::move(run), runtime, state);
        CHECK(state.saved.hosts.vps.last_status == row.status);
        const auto* event = vps_event(summary, "host");
        REQUIRE(event);
        CHECK(event->fields.at("pool") == row.pool);
        const auto on_vps = [](const RecordedCall& call) { return call.target == vps; };
        CHECK(std::ranges::any_of(runtime.helper_calls("validate"), on_vps));
        if (row.status == "daemon_down") CHECK(std::ranges::any_of(runtime.helper_calls("recover"), on_vps));
        CHECK(runtime.network_calls("system-one") == 0);
    }
}

TEST_CASE("incomplete_or_untrusted_real_cycle_discards_all_observations") {
    const auto base = helper_fixture("healthy");
    for (const std::string_view kind : {"malformed", "missing-report", "truncated", "timed-out",
             "wrong-operation", "missing-operation", "missing-ok", "wrong-protocol", "malformed-protocol",
             "exit-failure", "unknown-exit", "unreachable"}) {
        CAPTURE(kind);
        auto run = base;
        if (kind == "malformed") run.process.stdout_bytes = bytes("{broken");
        else if (kind == "truncated") run.process.stdout_truncated = true;
        else if (kind == "timed-out") run.process.timed_out = true;
        else if (kind == "exit-failure") run.process.code = 65;
        else if (kind == "unknown-exit") run.process.code.reset();
        else if (kind == "unreachable") run.process.code = 255;
        else {
            auto value = last_json_value(run.process.stdout_bytes);
            REQUIRE(value);
            auto& object = *value->as_object();
            if (kind == "missing-report") core::set(object, "report", nullptr);
            if (kind == "wrong-operation") core::set(object, "op", "probe");
            if (kind == "missing-operation" || kind == "missing-ok") {
                const auto key = kind == "missing-operation" ? "op"sv : "ok"sv;
                REQUIRE(core::find(object, key));
                std::erase_if(object, [key](const auto& field) { return field.first == key; });
            }
            if (kind == "wrong-protocol") core::set(object, "protocolVersion", 999);
            if (kind == "malformed-protocol") core::set(object, "protocolVersion", "invalid");
            run.process.stdout_bytes = bytes(core::serialize_json(*value));
        }
        auto state = FakeState::with_cooldown(state::fresh_state(now));
        FakeRuntime runtime;
        observe(std::move(run), runtime, state);
        CHECK(state.saved.hosts.vps.last_status == (kind == "unreachable" ? "unreachable" : "helper_error"));
        CHECK(runtime.helper_calls("validate").empty());
        CHECK(runtime.helper_calls("recover").empty());
        CHECK(runtime.helper_calls("restart-daemon").empty());
    }
}

TEST_CASE("real_probe_readback_reaches_only_stable_selected_package_reload") {
    struct Case { std::string_view cycle, readback; std::size_t restarts; };
    for (const auto& row : {Case{"managed-updated", "probe-stale", 1},
             Case{"managed-updated", "probe-updated", 0}, Case{"managed-updated", "probe-no-managed", 0},
             Case{"managed-updated", "probe-prerelease", 0}, Case{"managed-updated", "managed-updated", 0},
             Case{"healthy", "probe-current", 0}}) {
        CAPTURE(row.cycle);
        CAPTURE(row.readback);
        FakeRuntime runtime;
        FakeState state(state::fresh_state(now));
        runtime.push(vps, "probe", helper_fixture(row.readback));
        observe(helper_fixture(row.cycle), runtime, state);
        CHECK(runtime.helper_calls("restart-daemon").size() == row.restarts);
        CHECK(runtime.network_calls("system-one") == 0);
    }
}

TEST_CASE("real_gateway_health_joins_only_valid_same_account_native_logins") {
    struct Case { std::string_view name, validation_class, expected, drift; };
    for (const auto& row : {Case{"usage-unauthorized", "valid", "auth_drift", "1"},
             Case{"independent", "valid", "ok", ""}, Case{"independent-unauthorized", "valid", "auth_failed", ""},
             Case{"bound-unauthorized", "valid", "auth_failed", ""}, Case{"unknown-owner", "valid", "auth_failed", ""},
             Case{"external-unauthorized", "valid", "auth_failed", ""}, Case{"usage-unauthorized", "unknown", "auth_failed", ""},
             Case{"usage-unauthorized", "invalid", "auth_failed", ""}, Case{"usage-unavailable", "valid", "unknown", ""},
             Case{"stale-unauthorized", "valid", "unknown", ""}}) {
        CAPTURE(row.name);
        CAPTURE(row.validation_class);
        auto run = helper_fixture(row.name);
        auto profiles = inspect_profiles(run);
        REQUIRE_FALSE(profiles.empty());
        REQUIRE(profiles.front().sha256);
        auto verified = validation("primary", row.validation_class, std::nullopt);
        core::set(*verified.as_object(), "validatedSha256", *profiles.front().sha256);
        auto state = FakeState::with_cooldown(state::fresh_state(now));
        FakeRuntime runtime;
        runtime.push(vps, "validate", envelope_run("validate", true, core::JsonObject{{"result", std::move(verified)}}));
        const auto summary = observe(std::move(run), runtime, state);
        const auto* event = vps_event(summary, "gateway-auth");
        REQUIRE(event);
        CHECK(event->result == row.expected);
        CHECK(event->fields.at("driftSlots") == row.drift);
        CHECK(runtime.helper_calls("restart-daemon").empty());
        CHECK(runtime.network_calls("system-one") == 0);
    }
}

TEST_CASE("unreachable_vps_alerts_a_person_while_an_unreachable_mac_stays_quiet") {
    auto unreachable = helper_fixture("healthy");
    unreachable.process.code = 255;
    auto state = FakeState::with_cooldown(state::fresh_state(now));
    FakeRuntime runtime;
    const auto first = observe(unreachable, runtime, state);
    CHECK(first.notifications_sent == 0);
    const auto* pending = vps_event(first, "host-unobservable-alert");
    REQUIRE(pending);
    CHECK(pending->result == "pending");

    runtime.push(vps, "cycle", unreachable);
    runtime.push(mac, "cycle", healthy_cycle());
    auto second = run_cycle(state, runtime, FakeClock(now + 300'000));
    REQUIRE(second);
    CHECK(second->notifications_sent == 1);
    REQUIRE(runtime.notify_requests.size() == 1);
    CHECK(runtime.notify_requests[0].issue_key == "unobservable:vps");
    CHECK(runtime.notify_requests[0].message.find("Probe result: unreachable") != std::string::npos);
    const auto* sent = vps_event(*second, "host-unobservable-alert");
    REQUIRE(sent);
    CHECK(sent->result == "sent");

    auto mac_state = FakeState::with_cooldown(state::fresh_state(now));
    FakeRuntime mac_runtime;
    mac_runtime.push(vps, "cycle", healthy_cycle());
    mac_runtime.push(mac, "cycle", unreachable);
    const auto absent = run_cycle(mac_state, mac_runtime, FakeClock(now));
    REQUIRE(absent);
    CHECK(mac_state.saved.hosts.mac.last_status == "unreachable");
    CHECK(std::ranges::none_of(mac_runtime.notify_requests, [](const auto& request) {
        return request.issue_key.starts_with("unobservable:");
    }));
    CHECK(std::ranges::none_of(absent->events, [](const auto& e) { return e.action == "host-unobservable-alert"; }));
}

TEST_CASE("round1_real_unhealthy_helper_retains_facts_and_aggregate_health") {
    for (const std::string_view kind : {"empty", "expired", "unknown", "healthy"}) {
        CAPTURE(kind);
        auto run = helper_fixture(kind);
        auto env = envelope_of(run);
        REQUIRE(env);
        CHECK(env->ok == (kind == "healthy"));
        const auto* report = core::find(env->fields, "report");
        REQUIRE(report);
        REQUIRE(report->get("status"));
        CHECK(*report->get("status") == core::Json("ok"));
        auto initial = state::fresh_state(now);
        initial.hosts.mac.next_due_ms = now + 10'000'000;
        FakeState state(initial);
        FakeRuntime runtime;
        runtime.push(vps, "cycle", std::move(run));
        const auto result = run_cycle(state, runtime, FakeClock(now));
        REQUIRE(result);
        CHECK(result->overall_status == (kind == "healthy" ? "ok" : "degraded"));
        const auto* host = vps_event(*result, "host");
        REQUIRE(host);
        CHECK(host->result == "ok");
        CHECK(host->fields.at("codexVersion") == "0.163.0");
    }
}

}  // namespace
}  // namespace watchdog::controller::test
