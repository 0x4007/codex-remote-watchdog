#include "fixtures.hpp"

#include <doctest.h>

#include <algorithm>
#include <array>
#include <string>
#include <string_view>

namespace watchdog::controller::test {
namespace {

using core::HostId;
using core::HttpReply;
using core::RuntimeError;
using state::FixedRepairFault;
using state::REPAIR_ATTEMPT_COOLDOWN_MS;
using state::fresh_state;
using state::repair_attempt_key;

constexpr std::int64_t NOW = 1'800'000'000'000;
constexpr std::string_view PROVIDER_CANARY = "private-provider-body-canary";

CycleSummary run_checked_cycle(const state::StateStorePort& state, core::RuntimePort& runtime,
                               const core::Clock& clock) {
    auto summary = run_cycle(state, runtime, clock);
    REQUIRE(summary);
    return std::move(*summary);
}

std::optional<std::string_view> event_field(const CycleEvent& event, std::string_view name) {
    const auto item = event.fields.find(std::string(name));
    if (item == event.fields.end()) {
        return std::nullopt;
    }
    return item->second;
}

bool has_consecutive_event(const CycleSummary& summary, std::string_view action,
                           std::string_view result, std::string_view consecutive) {
    return std::ranges::any_of(summary.events, [&](const CycleEvent& event) {
        return event.action == action && event.result == result
            && event_field(event, "consecutive") == consecutive;
    });
}

state::RepairAttemptState repair_attempt(const FakeState& state, const std::string& key) {
    const auto snapshot = state.snapshot();
    REQUIRE(snapshot.repair_attempts);
    const auto attempt = snapshot.repair_attempts->find(key);
    REQUIRE(attempt != snapshot.repair_attempts->end());
    return attempt->second;
}

bool has_attempt(const FakeState& state, const std::string& key) {
    const auto snapshot = state.snapshot();
    return snapshot.repair_attempts && snapshot.repair_attempts->contains(key);
}

auto host_cycles(const FakeRuntime& runtime, core::ExecutionTarget target) {
    return std::ranges::count(runtime.helper_calls("cycle"), target, &RecordedCall::target);
}

core::Json dead_slot_pool() {
    return json(R"({"state":"dead_slot","source":"kv","accountCount":2,"deadSlots":[1],"slots":[]})");
}

HttpReply recover_decision() {
    return HttpReply{
        200, bytes(R"({"answers":{"repair_action":{"choice":"host_recover","confidence":0.9}}})"),
        {}, false,
    };
}

TEST_CASE("failed_gateway_decision_attempts_alert_only_on_second_consecutive_failure") {
    struct Failure {
        std::string_view kind;
        HttpResult reply;
        std::optional<std::string_view> status;
        bool truncated;
    };
    const std::array failures{
        Failure{"missing_key", RuntimeError::missing_api_key, std::nullopt, false},
        Failure{"permission_denied", RuntimeError::denied, std::nullopt, false},
        Failure{"timeout", RuntimeError::deadline, std::nullopt, false},
        Failure{"transport_error", RuntimeError::transport, std::nullopt, false},
        Failure{"http_error", HttpReply{402, bytes(PROVIDER_CANARY), {}, true}, "402", true},
        Failure{"truncated_response", HttpReply{200, bytes(PROVIDER_CANARY), {}, true}, "200", true},
        Failure{"invalid_response", HttpReply{200, bytes(PROVIDER_CANARY), {}, false}, "200", false},
    };
    for (const auto& [kind, reply, status, truncated] : failures) {
        CAPTURE(kind);
        FakeClock clock(NOW);
        auto initial = fresh_state(NOW);
        initial.hosts.mac.next_due_ms = NOW + 10'000'000;
        initial.hosts.vps.consecutive_relay_errored = 1;
        const auto state = FakeState::with_cooldown(std::move(initial));
        FakeRuntime runtime;
        runtime.push_system_one(reply);
        runtime.push(vps, "cycle", errored_relay_cycle());

        const auto first = run_checked_cycle(state, runtime, clock);
        const auto event = std::ranges::find(first.events, "gateway-decision", &CycleEvent::action);
        REQUIRE(event != first.events.end());
        CHECK(event_field(*event, "failure") == kind);
        CHECK(event_field(*event, "http_status") == status);
        CHECK(event_field(*event, "truncated") == (truncated ? "true" : "false"));
        CHECK(first.repairs_deferred == 1);
        CHECK(first.notifications_sent == 0);
        CHECK(runtime.network_calls("notify") == 0);
        CHECK(has_consecutive_event(first, "gateway-decision-alert", "pending", "1"));

        const auto second_now = NOW + REPAIR_ATTEMPT_COOLDOWN_MS;
        clock.set(second_now);
        runtime.push_system_one(reply);
        runtime.push(vps, "cycle", errored_relay_cycle());
        const auto second = run_checked_cycle(state, runtime, clock);
        CHECK(second.repairs_deferred == 1);
        CHECK(second.notifications_sent == 1);
        const auto request = std::ranges::find_if(runtime.notify_requests, [](const auto& notify) {
            return notify.issue_key.starts_with("gateway-decision:");
        });
        REQUIRE(request != runtime.notify_requests.end());
        CHECK(request->issue_key == "gateway-decision:vps:" + std::to_string(second_now));
        CHECK(request->message.find(kind) != std::string::npos);
        CHECK(request->message.find("~liquid/d1-ultra-latest") != std::string::npos);
        CHECK(request->message.find("no repair verb executed") != std::string::npos);
        CHECK(request->message.find(PROVIDER_CANARY) == std::string::npos);
        CHECK(core::serialize_json(to_json(*event)).find(PROVIDER_CANARY) == std::string::npos);
        CHECK(runtime.helper_calls("recover").empty());
        CHECK(runtime.helper_calls("restart-daemon").empty());
        CHECK(runtime.helper_calls("adopt").empty());

        clock.set(second_now + REPAIR_ATTEMPT_COOLDOWN_MS);
        runtime.push_system_one(reply);
        runtime.push(vps, "cycle", errored_relay_cycle());
        const auto third = run_checked_cycle(state, runtime, clock);
        CHECK(third.notifications_sent == 0);
        CHECK(runtime.network_calls("notify") == 1);
        CHECK(has_consecutive_event(third, "gateway-decision-alert", "already-alerted", "3"));
    }
}

TEST_CASE("decision_failure_run_survives_unobserved_and_graceful_skip_cycles") {
    FakeClock clock(NOW);
    auto initial = fresh_state(NOW);
    initial.hosts.vps.next_due_ms = NOW + 60'000;
    initial.hosts.mac.consecutive_relay_errored = 1;
    const auto state = FakeState::with_cooldown(std::move(initial));
    FakeRuntime runtime;

    runtime.push_system_one(RuntimeError::deadline);
    runtime.push(mac, "cycle", errored_relay_cycle());
    const auto first = run_checked_cycle(state, runtime, clock);
    CHECK(first.notifications_sent == 0);
    const auto key = repair_attempt_key(HostId::mac, FixedRepairFault::relay_errored);
    auto attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 1);
    CHECK_FALSE(attempt.decision_failure_alerted);

    const auto mac_cycles = host_cycles(runtime, mac);
    clock.set(NOW + 60'000);
    runtime.push(vps, "cycle", healthy_cycle());
    const auto unobserved = run_checked_cycle(state, runtime, clock);
    CHECK(unobserved.notifications_sent == 0);
    CHECK_MESSAGE(host_cycles(runtime, mac) == mac_cycles,
                  "Mac must not be observed by the VPS-only cycle");
    attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 1);

    clock.set(NOW + 300'000);
    runtime.push(mac, "cycle", cycle_run("daemon_down", "errored", {}, {}, gateway("ok")));
    runtime.push(vps, "cycle", healthy_cycle());
    const auto skipped = run_checked_cycle(state, runtime, clock);
    CHECK(skipped.notifications_sent == 0);
    CHECK(runtime.network_calls("system-one") == 1);
    attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 1);

    const auto second_at = NOW + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(second_at);
    runtime.push_system_one(RuntimeError::deadline);
    runtime.push(mac, "cycle", errored_relay_cycle());
    runtime.push(vps, "cycle", healthy_cycle());
    const auto second = run_checked_cycle(state, runtime, clock);
    CHECK(second.notifications_sent == 1);
    CHECK(runtime.network_calls("notify") == 1);
    const auto request = std::ranges::find_if(runtime.notify_requests, [](const auto& notify) {
        return notify.issue_key.starts_with("gateway-decision:");
    });
    REQUIRE(request != runtime.notify_requests.end());
    CHECK(request->issue_key == "gateway-decision:mac:" + std::to_string(second_at));
    attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 2);
    CHECK(attempt.decision_failure_alerted);

    clock.set(second_at + REPAIR_ATTEMPT_COOLDOWN_MS);
    runtime.push_system_one(RuntimeError::deadline);
    runtime.push(mac, "cycle", errored_relay_cycle());
    runtime.push(vps, "cycle", healthy_cycle());
    const auto third = run_checked_cycle(state, runtime, clock);
    CHECK(third.notifications_sent == 0);
    CHECK(runtime.network_calls("notify") == 1);
    attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 3);
    CHECK(attempt.decision_failure_alerted);
    CHECK(has_consecutive_event(third, "gateway-decision-alert", "already-alerted", "3"));
}

TEST_CASE("helper_error_observation_does_not_clear_decision_failure_run") {
    FakeClock clock(NOW);
    auto initial = fresh_state(NOW);
    initial.hosts.vps.next_due_ms = NOW + 10'000'000;
    initial.hosts.mac.consecutive_relay_errored = 1;
    const auto state = FakeState::with_cooldown(std::move(initial));
    FakeRuntime runtime;

    runtime.push_system_one(RuntimeError::deadline);
    runtime.push(mac, "cycle", errored_relay_cycle());
    const auto first = run_checked_cycle(state, runtime, clock);
    CHECK(first.notifications_sent == 0);
    const auto key = repair_attempt_key(HostId::mac, FixedRepairFault::relay_errored);
    auto attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 1);

    clock.set(NOW + 300'000);
    runtime.push_err(mac, "cycle", RuntimeError::protocol);
    const auto untrusted = run_checked_cycle(state, runtime, clock);
    CHECK(untrusted.notifications_sent == 0);
    CHECK(std::ranges::any_of(untrusted.events, [](const CycleEvent& event) {
        return event.action == "host" && event.host == "mac" && event.result == "helper_error";
    }));
    attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 1);
    CHECK_FALSE(attempt.decision_failure_alerted);
}

TEST_CASE("pool_dead_slot_does_not_clear_masked_relay_decision_failure") {
    FakeClock clock(NOW);
    auto initial = fresh_state(NOW);
    initial.hosts.vps.next_due_ms = NOW + 100'000'000;
    initial.hosts.mac.consecutive_relay_errored = 1;
    const auto state = FakeState::with_cooldown(std::move(initial));
    FakeRuntime runtime;
    const auto key = repair_attempt_key(HostId::mac, FixedRepairFault::relay_errored);

    runtime.push_system_one(RuntimeError::deadline);
    runtime.push(mac, "cycle", errored_relay_cycle());
    const auto first = run_checked_cycle(state, runtime, clock);
    CHECK(first.notifications_sent == 0);
    auto attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 1);
    CHECK_FALSE(attempt.decision_failure_alerted);

    clock.set(NOW + 300'000);
    runtime.push(mac, "cycle", cycle_run("ok", "errored", {}, {}, gateway("ok"), dead_slot_pool()));
    const auto masked = run_checked_cycle(state, runtime, clock);
    CHECK(masked.repairs_attempted == 1);
    CHECK_MESSAGE(runtime.network_calls("system-one") == 1,
                  "the pool fault must continue before the errored relay requests a decision");
    attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 1);
    CHECK_FALSE(attempt.decision_failure_alerted);
}

TEST_CASE("recovered_relay_resets_alerted_run_while_catalog_need_persists") {
    FakeClock clock(NOW);
    auto initial = fresh_state(NOW);
    initial.hosts.vps.next_due_ms = NOW + 100'000'000;
    initial.hosts.mac.consecutive_relay_errored = 1;
    const auto state = FakeState::with_cooldown(std::move(initial));
    FakeRuntime runtime;
    const auto key = repair_attempt_key(HostId::mac, FixedRepairFault::relay_errored);

    runtime.push_system_one(RuntimeError::deadline);
    runtime.push(mac, "cycle", errored_relay_cycle());
    const auto first = run_checked_cycle(state, runtime, clock);
    CHECK(first.notifications_sent == 0);
    auto attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 1);
    CHECK_FALSE(attempt.decision_failure_alerted);

    const auto alerted_at = NOW + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(alerted_at);
    runtime.push_system_one(RuntimeError::deadline);
    runtime.push(mac, "cycle", errored_relay_cycle());
    const auto alerted = run_checked_cycle(state, runtime, clock);
    CHECK(alerted.notifications_sent == 1);
    attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 2);
    CHECK(attempt.decision_failure_alerted);

    const auto recovered_at = alerted_at + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(recovered_at);
    runtime.push(mac, "cycle", catalog_missing_model_cycle("connected"));
    const auto recovered = run_checked_cycle(state, runtime, clock);
    CHECK(recovered.notifications_sent == 0);
    CHECK(recovered.repairs_attempted == 1);
    attempt = repair_attempt(state, key);
    CHECK_MESSAGE(attempt.consecutive_decision_failures == 0,
                  "recovered relay must clear its stale run even with a catalog need");
    CHECK_FALSE(attempt.decision_failure_alerted);

    const auto failure_at = recovered_at + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(failure_at);
    runtime.push_system_one(RuntimeError::deadline);
    runtime.push(mac, "cycle", catalog_missing_model_cycle("errored"));
    const auto new_first = run_checked_cycle(state, runtime, clock);
    CHECK(new_first.notifications_sent == 0);
    attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 1);
    CHECK_FALSE(attempt.decision_failure_alerted);

    const auto second_failure_at = failure_at + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(second_failure_at);
    runtime.push_system_one(RuntimeError::deadline);
    runtime.push(mac, "cycle", catalog_missing_model_cycle("errored"));
    const auto new_second = run_checked_cycle(state, runtime, clock);
    CHECK(new_second.notifications_sent == 1);
    const auto request = std::ranges::find(
        runtime.notify_requests, "gateway-decision:mac:" + std::to_string(second_failure_at),
        &core::NotifyRequest::issue_key);
    REQUIRE_MESSAGE(request != runtime.notify_requests.end(), "the new relay failure run must alert again");
    CHECK(request->message.find("no repair verb executed") != std::string::npos);
    attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 2);
    CHECK(attempt.decision_failure_alerted);
}

TEST_CASE("unreachable_observation_keeps_alerted_decision_failure_run") {
    const FakeClock clock(NOW);
    auto initial = fresh_state(NOW);
    initial.hosts.vps.next_due_ms = NOW + 100'000'000;
    const auto key = repair_attempt_key(HostId::mac, FixedRepairFault::relay_errored);
    seed_alerted_repair_attempt(initial, HostId::mac, FixedRepairFault::relay_errored, NOW);
    const auto state = FakeState::with_cooldown(std::move(initial));
    FakeRuntime runtime;

    runtime.push_err(mac, "cycle", RuntimeError::transport);
    const auto unreachable = run_checked_cycle(state, runtime, clock);
    CHECK(unreachable.notifications_sent == 0);
    const auto attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 2);
    CHECK(attempt.decision_failure_alerted);
}

TEST_CASE("catalog_and_pool_needs_do_not_mask_relay_key_own_fault") {
    FakeClock clock(NOW);
    auto initial = fresh_state(NOW);
    initial.hosts.vps.next_due_ms = NOW + 100'000'000;
    initial.hosts.mac.consecutive_relay_errored = 2;
    const auto key = repair_attempt_key(HostId::mac, FixedRepairFault::relay_errored);
    seed_alerted_repair_attempt(initial, HostId::mac, FixedRepairFault::relay_errored, NOW);
    const auto state = FakeState::with_cooldown(std::move(initial));
    FakeRuntime runtime;

    runtime.push(mac, "cycle", catalog_missing_model_cycle("errored"));
    const auto catalog = run_checked_cycle(state, runtime, clock);
    CHECK(catalog.repairs_attempted == 1);
    auto attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 2);
    CHECK(attempt.decision_failure_alerted);

    clock.set(NOW + REPAIR_ATTEMPT_COOLDOWN_MS);
    runtime.push(mac, "cycle", cycle_run("ok", "connected", {}, {}, gateway("ok"), dead_slot_pool()));
    const auto pool = run_checked_cycle(state, runtime, clock);
    CHECK(pool.repairs_attempted == 1);
    attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 0);
    CHECK_FALSE(attempt.decision_failure_alerted);
}

TEST_CASE("healthy_report_resets_decision_failure_and_allows_new_alert") {
    FakeClock clock(NOW);
    auto initial = fresh_state(NOW);
    initial.hosts.vps.next_due_ms = NOW + 100'000'000;
    initial.hosts.mac.consecutive_relay_errored = 1;
    const auto state = FakeState::with_cooldown(std::move(initial));
    FakeRuntime runtime;
    const auto key = repair_attempt_key(HostId::mac, FixedRepairFault::relay_errored);

    runtime.push_system_one(RuntimeError::deadline);
    runtime.push(mac, "cycle", errored_relay_cycle());
    const auto first = run_checked_cycle(state, runtime, clock);
    CHECK(first.notifications_sent == 0);

    const auto alerted_at = NOW + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(alerted_at);
    runtime.push_system_one(RuntimeError::deadline);
    runtime.push(mac, "cycle", errored_relay_cycle());
    const auto alerted = run_checked_cycle(state, runtime, clock);
    CHECK(alerted.notifications_sent == 1);
    auto attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 2);
    CHECK(attempt.decision_failure_alerted);

    const auto healthy_at = alerted_at + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(healthy_at);
    runtime.push(mac, "cycle", healthy_cycle());
    const auto healthy = run_checked_cycle(state, runtime, clock);
    CHECK(healthy.notifications_sent == 0);
    attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 0);
    CHECK_FALSE(attempt.decision_failure_alerted);

    const auto new_failure_at = healthy_at + 300'000;
    clock.set(new_failure_at);
    runtime.push(mac, "cycle", errored_relay_cycle());
    const auto new_first = run_checked_cycle(state, runtime, clock);
    CHECK(new_first.notifications_sent == 0);
    CHECK(runtime.network_calls("system-one") == 2);
    attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 0);
    CHECK_FALSE(attempt.decision_failure_alerted);

    const auto new_decision_at = new_failure_at + 300'000;
    clock.set(new_decision_at);
    runtime.push_system_one(RuntimeError::deadline);
    runtime.push(mac, "cycle", errored_relay_cycle());
    const auto new_decision = run_checked_cycle(state, runtime, clock);
    CHECK(new_decision.notifications_sent == 0);
    attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 1);
    CHECK_FALSE(attempt.decision_failure_alerted);

    const auto new_alert_at = new_decision_at + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(new_alert_at);
    runtime.push_system_one(RuntimeError::deadline);
    runtime.push(mac, "cycle", errored_relay_cycle());
    const auto new_second = run_checked_cycle(state, runtime, clock);
    CHECK(new_second.notifications_sent == 1);
    CHECK(runtime.network_calls("notify") == 2);
    const auto request = std::ranges::find(
        runtime.notify_requests, "gateway-decision:mac:" + std::to_string(new_alert_at),
        &core::NotifyRequest::issue_key);
    REQUIRE(request != runtime.notify_requests.end());
    CHECK(request->message.find("no repair verb executed") != std::string::npos);
    attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 2);
    CHECK(attempt.decision_failure_alerted);
}

TEST_CASE("successful_decision_resets_the_consecutive_failure_run") {
    FakeClock clock(NOW);
    auto initial = fresh_state(NOW);
    initial.hosts.mac.next_due_ms = NOW + 10'000'000;
    initial.hosts.vps.consecutive_relay_errored = 1;
    const auto state = FakeState::with_cooldown(std::move(initial));
    FakeRuntime runtime;
    runtime.push_system_one(RuntimeError::deadline);
    runtime.push(vps, "cycle", errored_relay_cycle());
    const auto first = run_checked_cycle(state, runtime, clock);
    CHECK(first.notifications_sent == 0);
    const auto key = repair_attempt_key(HostId::vps, FixedRepairFault::relay_errored);
    auto attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 1);

    const auto recovery_now = NOW + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(recovery_now);
    runtime.push_system_one(recover_decision());
    runtime.push(vps, "cycle", errored_relay_cycle());
    const auto recovered = run_checked_cycle(state, runtime, clock);
    CHECK(recovered.repairs_attempted == 1);
    CHECK(std::ranges::any_of(recovered.events, [](const CycleEvent& event) {
        return event.action == "repair" && event.result == "applied"
            && event_field(event, "source") == "model";
    }));
    attempt = repair_attempt(state, key);
    CHECK(attempt.consecutive_decision_failures == 0);
    CHECK_FALSE(attempt.decision_failure_alerted);

    clock.set(recovery_now + REPAIR_ATTEMPT_COOLDOWN_MS);
    runtime.push_system_one(RuntimeError::deadline);
    runtime.push(vps, "cycle", errored_relay_cycle());
    const auto failed_again = run_checked_cycle(state, runtime, clock);
    CHECK(failed_again.notifications_sent == 0);
    CHECK(runtime.network_calls("notify") == 0);
    CHECK(has_consecutive_event(failed_again, "gateway-decision-alert", "pending", "1"));
}

TEST_CASE("vps_unobservable_alerts_after_two_consecutive_failed_probes_and_ok_resets") {
    for (const auto error : {RuntimeError::deadline, RuntimeError::transport}) {
        FakeClock clock(NOW);
        auto initial = fresh_state(NOW);
        initial.hosts.mac.next_due_ms = NOW + 10'000'000;
        const auto state = FakeState::with_cooldown(std::move(initial));
        FakeRuntime runtime;

        runtime.push_err(vps, "cycle", error);
        const auto first = run_checked_cycle(state, runtime, clock);
        CHECK(first.notifications_sent == 0);
        CHECK(runtime.network_calls("notify") == 0);
        CHECK(state.snapshot().hosts.vps.consecutive_unobservable_failures == 1);
        CHECK(has_consecutive_event(first, "host-unobservable-alert", "pending", "1"));

        clock.set(NOW + 300'000);
        runtime.push_err(vps, "cycle", error);
        const auto second = run_checked_cycle(state, runtime, clock);
        CHECK(second.notifications_sent == 1);
        CHECK(state.snapshot().hosts.vps.consecutive_unobservable_failures == 2);
        CHECK(std::ranges::count(runtime.notify_requests, "unobservable:vps",
                                 &core::NotifyRequest::issue_key) == 1);

        clock.set(NOW + 600'000);
        runtime.push(vps, "cycle", healthy_cycle());
        const auto recovered = run_checked_cycle(state, runtime, clock);
        CHECK(recovered.notifications_sent == 0);
        CHECK(state.snapshot().hosts.vps.consecutive_unobservable_failures == 0);

        clock.set(NOW + 900'000);
        runtime.push_err(vps, "cycle", error);
        const auto reappeared = run_checked_cycle(state, runtime, clock);
        CHECK(reappeared.notifications_sent == 0);
        CHECK(state.snapshot().hosts.vps.consecutive_unobservable_failures == 1);
        CHECK(runtime.notify_requests.size() == 1);
        CHECK(has_consecutive_event(reappeared, "host-unobservable-alert", "pending", "1"));
    }
}

TEST_CASE("relay_errored_first_cycle_is_log_only_and_second_cycle_requests_decision") {
    FakeClock clock(NOW);
    auto initial = fresh_state(NOW);
    initial.hosts.mac.next_due_ms = NOW + 10'000'000;
    const auto state = FakeState::with_cooldown(std::move(initial));
    FakeRuntime runtime;
    const auto key = repair_attempt_key(HostId::vps, FixedRepairFault::relay_errored);

    runtime.push(vps, "cycle", errored_relay_cycle());
    const auto first = run_checked_cycle(state, runtime, clock);
    CHECK(first.repairs_attempted == 0);
    CHECK(runtime.network_calls("system-one") == 0);
    CHECK(state.snapshot().hosts.vps.consecutive_relay_errored == 1);
    CHECK_FALSE(has_attempt(state, key));
    CHECK(has_consecutive_event(first, "repair", "awaiting-confirmation", "1"));

    clock.set(NOW + 300'000);
    runtime.push_system_one(recover_decision());
    runtime.push(vps, "cycle", errored_relay_cycle());
    const auto second = run_checked_cycle(state, runtime, clock);
    CHECK(second.repairs_attempted == 1);
    CHECK(runtime.network_calls("system-one") == 1);
    CHECK(state.snapshot().hosts.vps.consecutive_relay_errored == 2);
    CHECK(has_attempt(state, key));

    clock.set(NOW + 600'000);
    runtime.push(vps, "cycle", healthy_cycle());
    static_cast<void>(run_checked_cycle(state, runtime, clock));
    CHECK(state.snapshot().hosts.vps.consecutive_relay_errored == 0);

    clock.set(NOW + 900'000);
    runtime.push(vps, "cycle", errored_relay_cycle());
    const auto reappeared = run_checked_cycle(state, runtime, clock);
    CHECK(reappeared.repairs_attempted == 0);
    CHECK(runtime.network_calls("system-one") == 1);
    CHECK(state.snapshot().hosts.vps.consecutive_relay_errored == 1);
    CHECK(has_consecutive_event(reappeared, "repair", "awaiting-confirmation", "1"));
}

TEST_CASE("gateway_auth_drift_is_degraded_and_alerted_without_a_restart") {
    const FakeClock clock(NOW);
    const auto state = FakeState::with_cooldown(fresh_state(NOW));
    FakeRuntime runtime;
    runtime.push(vps, "cycle", cycle_run("ok", "connected", {}, {}, gateway("ok"), std::nullopt,
        json(R"({
            "state": "auth_drift",
            "failedSlots": [1],
            "driftSlots": [1],
            "detail": "gateway account returned HTTP 401 despite a valid same-account host-local native login"
        })")));
    runtime.push(mac, "cycle", healthy_cycle());
    runtime.push_notify(HttpReply{200, {}, {}, false});

    const auto summary = run_checked_cycle(state, runtime, clock);
    CHECK(summary.overall_status == "degraded");
    CHECK(summary.notifications_sent == 1);
    CHECK(std::ranges::any_of(summary.events, [](const CycleEvent& event) {
        return event.action == "gateway-auth-alert" && event.result == "sent";
    }));
    CHECK(runtime.helper_calls("restart-daemon").empty());
}

TEST_CASE("healthy_independent_gateway_account_stays_ok_and_silent") {
    const FakeClock clock(NOW);
    const auto state = FakeState::with_cooldown(fresh_state(NOW));
    FakeRuntime runtime;
    const auto pool = json(R"({
        "state": "ok",
        "source": "kv",
        "accountCount": 1,
        "deadSlots": [],
        "slots": [{"slot": 1, "expired": false, "refreshRecommended": false,
                   "refreshSha256": null, "nativeOwnerCodexHome": null}],
        "empty": false,
        "detail": null,
        "authHealth": {
            "state": "ok",
            "slots": [{"slot": 1, "accountIdHash": "2222222222222222",
                       "state": "available", "nativeOwnerKnown": true,
                       "nativeOwnerCodexHome": null}],
            "detail": null
        }
    })");
    runtime.push(vps, "cycle", cycle_run("ok", "connected", {}, {}, gateway("ok"), pool));
    runtime.push(mac, "cycle", healthy_cycle());
    const auto summary = run_checked_cycle(state, runtime, clock);
    CHECK(summary.overall_status == "ok");
    CHECK(summary.notifications_sent == 0);
    CHECK(runtime.network_calls("notify") == 0);
}

class DeniedRuntime final : public core::RuntimePort {
public:
    RunResult run_helper(core::ExecutionTarget, const core::HelperRequest& request,
                         std::chrono::milliseconds) override {
        verbs.push_back(request.invocation().verb());
        return RuntimeError::denied;
    }

    HttpResult network(const core::NetworkRequest&) override { return RuntimeError::denied; }

    core::Result<std::unique_ptr<core::RpcPort>, RuntimeError> rpc(const core::ProfileId&) override {
        return RuntimeError::denied;
    }

    core::Result<bool, RuntimeError> socket_state(const core::ProfileId&) override { return false; }

    core::Result<core::ProcessOutput, RuntimeError> fixed_operation(
        const core::FixedOperation& operation) override {
        operations.push_back(operation);
        return RuntimeError::denied;
    }

    std::vector<core::Verb> verbs;
    std::vector<core::FixedOperation> operations;
};

class StartupClock final : public core::Clock {
public:
    std::int64_t wall_ms() const override { return 1000; }
    std::uint64_t monotonic_ms() const override { return 0; }
};

TEST_CASE("real_engines_return_documented_degraded_evidence_without_mutations") {
    // The controller half of native/src/platform/tests.rs.
    const TempDir fixture;
    const state::FileStateStore state(state::watchdog_paths(fixture.path() / "controller-home"));
    DeniedRuntime runtime;
    const auto summary = run_checked_cycle(state, runtime, StartupClock{});
    CHECK(summary.overall_status == "degraded");
    CHECK(summary.shares_applied == 0);
    CHECK(summary.repairs_attempted == 0);
    CHECK(summary.notifications_sent == 0);
    CHECK_FALSE(std::ranges::any_of(runtime.verbs, [](core::Verb verb) {
        return verb == core::Verb::export_profile || verb == core::Verb::import_profile
            || verb == core::Verb::adopt || verb == core::Verb::gateway_pool_repair;
    }));
    CHECK_FALSE(std::ranges::any_of(runtime.operations, [](const core::FixedOperation& operation) {
        using namespace core::fixed;
        return std::holds_alternative<NativeOwnerDaemonStart>(operation)
            || std::holds_alternative<NativeOwnerDaemonStop>(operation)
            || std::holds_alternative<PublishBoundSocket>(operation)
            || std::holds_alternative<CodexUpdate>(operation)
            || std::holds_alternative<DaemonLauncher>(operation)
            || std::holds_alternative<MacGatewayDefinitionReload>(operation)
            || std::holds_alternative<ExternalOnlyGatewayPoolRepair>(operation);
    }));
}

}  // namespace
}  // namespace watchdog::controller::test
