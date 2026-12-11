#include "doctest.h"
#include "fixtures.hpp"

#include <algorithm>

namespace watchdog::controller::test {
namespace {

constexpr std::int64_t now = 1'800'000'000'000;

TEST_CASE("healthy_due_cycle_is_silent_and_persists_independent_host_progress") {
    FakeClock clock(now);
    FakeState state(state::fresh_state(now));
    FakeRuntime runtime;
    runtime.push(vps, "cycle", healthy_cycle());
    runtime.push(mac, "cycle", healthy_cycle());
    auto result = run_cycle(state, runtime, clock);
    REQUIRE(result);
    CHECK(result->hosts_checked == std::vector{core::HostId::vps, core::HostId::mac});
    CHECK(result->overall_status == "ok");
    CHECK(result->notifications_sent == 0);
    CHECK(runtime.network_calls("system-one") == 0);
    CHECK(runtime.helper_calls("restart-daemon").empty());
    CHECK(runtime.helper_calls("gateway-reload").empty());
    const auto saved = state.snapshot();
    CHECK(saved.hosts.vps.consecutive_failures == 0);
    CHECK(saved.hosts.mac.consecutive_failures == 0);
    CHECK(saved.hosts.vps.next_due_ms > now);
    CHECK(saved.hosts.mac.next_due_ms > now);
    CHECK(state.saves() >= 1);
}

TEST_CASE("helper_failure_envelope_cannot_be_read_as_a_successful_probe") {
    FakeState state(state::fresh_state(now));
    FakeRuntime runtime;
    auto failed = healthy_cycle();
    failed.envelope->ok = false;
    std::erase_if(failed.envelope->fields, [](const auto& field) { return field.first == "report"; });
    runtime.push(vps, "cycle", failed);
    runtime.push(mac, "cycle", healthy_cycle());
    const auto result = run_cycle(state, runtime, FakeClock(now));
    REQUIRE(result);
    CHECK(result->overall_status == "degraded");
    CHECK(state.saved.hosts.vps.last_status == "helper_error");
    CHECK(state.saved.hosts.vps.consecutive_failures == 1);
}

// This fixture goes through the five-method integration port. The contender
// opens the same permanent cycle.lock from inside the admitted cycle.
class RecordingServices final : public ControllerServices {
public:
    RecordingServices(const state::StateStorePort& store, const core::Clock& clock)
        : store_(store), clock_(clock) {}

    RunResult helper(core::ExecutionTarget target, const core::HelperRequest& request,
                     std::chrono::milliseconds deadline) override {
        if (!checked_contention) {
            checked_contention = true;
            auto nested = run_cycle(store_, waiting, clock_);
            REQUIRE(nested);
            CHECK(nested->overall_status == "skipped");
            REQUIRE(nested->events.size() == 1);
            CHECK(nested->events.front().result == "lock-held");
        }
        return recording.run_helper(target, request, deadline);
    }
    HttpResult latest_stable_release() override {
        return recording.network(core::network::LatestStableRelease{});
    }
    HttpResult repair_decision(const core::SystemOneRequest& request) override {
        auto durable = store_.load(clock_.wall_ms());
        REQUIRE(durable);
        REQUIRE(durable->repair_attempts);
        const auto key = state::repair_attempt_key(request.facts.host, state::FixedRepairFault::relay_errored);
        REQUIRE(durable->repair_attempts->contains(key));
        CHECK(durable->repair_attempts->at(key).outcome == "requested");
        CHECK(request.facts.reason == "relay=errored");
        return recording.network(core::network::SystemOne{request});
    }
    HttpResult notify(const core::NotifyRequest& request) override {
        return recording.network(core::network::Notify{request});
    }
    core::Result<core::ProcessOutput, core::RuntimeError> local_cli_version() override {
        return recording.fixed_operation(core::fixed::VersionRead{core::VersionReadKind::cli});
    }
    FakeRuntime recording;
    FakeRuntime waiting;
    bool checked_contention = false;
private:
    const state::StateStorePort& store_;
    const core::Clock& clock_;
};

TEST_CASE("cycle admission keeps the file lock across effects and an idle cycle releases it") {
    TempDir directory;
    state::FileStateStore store(state::watchdog_paths(directory.path()));
    FakeClock clock(now);
    RecordingServices services(store, clock);
    services.recording.push(vps, "cycle", healthy_cycle());
    services.recording.push(mac, "cycle", healthy_cycle());
    auto run = run_cycle(store, services, clock);
    REQUIRE(run);
    CHECK(run->overall_status == "ok");
    CHECK(services.checked_contention);
    CHECK(services.waiting.calls.empty());
    CHECK(services.waiting.network_labels.empty());
    const auto idle = run_cycle(store, services.waiting, clock);
    REQUIRE(idle);
    CHECK(idle->overall_status == "idle");
    REQUIRE(idle->events.size() == 1);
    CHECK(idle->events.front().result == "no-due-host");
    CHECK(services.waiting.calls.empty());
    CHECK(services.waiting.network_labels.empty());
    auto reacquired = store.acquire_lock(now);
    REQUIRE(reacquired);
    CHECK(reacquired->status() == state::WatchdogLockStatus::held);
}

TEST_CASE("the controller services adapter routes a reserved decision and records its delivery") {
    TempDir directory;
    state::FileStateStore store(state::watchdog_paths(directory.path()));
    auto initial = state::fresh_state(now);
    initial.hosts.vps.consecutive_relay_errored = 1;
    initial.hosts.mac.next_due_ms = now + 300'000;
    REQUIRE(store.save(initial));

    FakeClock clock(now);
    RecordingServices services(store, clock);
    services.recording.push(vps, "cycle", errored_relay_cycle());
    services.recording.push_system_one(core::HttpReply{200, bytes(
        R"({"answers":{"repair_action":{"choice":"host_recover","confidence":0.59}}})"), {}, false});
    auto run = run_cycle(store, services, clock);
    REQUIRE(run);
    CHECK(run->repairs_attempted == 1);
    CHECK(run->repairs_deferred == 1);
    CHECK(run->notifications_sent == 1);
    CHECK(services.recording.network_labels == std::vector<std::string>{"release", "system-one", "notify"});
    CHECK(services.recording.helper_calls("recover").empty());
    const auto fleet = std::ranges::find_if(run->events, [](const CycleEvent& event) {
        return event.action == "release" && event.result == "fleet";
    });
    REQUIRE(fleet != run->events.end());
    CHECK(fleet->fields.at("pi") == "0.163.0");
    REQUIRE(services.recording.notify_requests.size() == 1);
    CHECK(services.recording.notify_requests.front().issue_key == "fault:vps:relay");

    const auto ledger = store.notification_cooldown();
    REQUIRE(ledger);
    bool sent_again = false;
    const auto next = ledger->deliver_with_cooldown("fault:vps:relay", now + 1, [&] {
        sent_again = true;
        return core::Result<void, core::RuntimeError>{};
    });
    REQUIRE(next);
    CHECK(next->status == state::NotificationResult::cooldown);
    CHECK_FALSE(sent_again);
}

}  // namespace
}  // namespace watchdog::controller::test
