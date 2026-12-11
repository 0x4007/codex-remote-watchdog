#include "fixtures.hpp"
#include "maintenance_detail.hpp"
#include "watchdog/controller/maintenance.hpp"

#include <doctest.h>

#include <algorithm>
#include <array>
#include <fstream>
#include <iterator>
#include <limits>
#include <tuple>

namespace watchdog::controller::test {
namespace {

constexpr std::int64_t NOW = 1'800'000'000'000;
constexpr std::int64_t DAY = 86'400'000;
constexpr std::string_view SHA = "1111111111111111111111111111111111111111111111111111111111111111";
constexpr std::string_view ACCOUNT = "aaaaaaaaaaaaaaaa";

const CycleEvent* find_event(const CycleSummary& summary, std::string_view action,
                             std::optional<std::string_view> result = std::nullopt) {
    const auto found = std::ranges::find_if(summary.events, [&](const auto& event) {
        return event.action == action && (!result || event.result == *result);
    });
    return found == summary.events.end() ? nullptr : &*found;
}

core::HttpReply http_reply(std::uint16_t status, const core::Json& value) {
    return {status, bytes(core::serialize_json(core::sorted_json(value))), {}, false};
}

core::HttpReply decision_reply(double confidence, std::string_view choice = "host_recover") {
    return http_reply(200, core::JsonObject{
        {"answers", core::JsonObject{
            {"repair_action", core::JsonObject{{"choice", choice}, {"confidence", confidence}}},
        }},
    });
}

core::Json read_receipts(const FakeState& store) {
    const auto ledger = store.cooldown_path();
    REQUIRE(ledger);
    std::ifstream file(*ledger, std::ios::binary);
    REQUIRE(file.good());
    const std::string text(std::istreambuf_iterator<char>{file}, {});
    const auto document = json(text);
    const auto* receipts = document.get("deliveredAt");
    REQUIRE(receipts);
    return *receipts;
}

class DurableState : public state::StateStorePort {
    TempDir directory_;
    std::size_t fail_at_;
    mutable std::size_t saves_ = 0;
public:
    DurableState(const state::WatchdogState& initial, std::size_t fail_at)
        : fail_at_(fail_at), disk(state::watchdog_paths(directory_.path())) {
        REQUIRE(disk.save(initial));
    }

    core::Result<state::WatchdogState, state::StateError> load(std::int64_t now) const override {
        return disk.load(now);
    }

    core::Result<void, state::StateError> save(const state::WatchdogState& watchdog) const override {
        if (++saves_ == fail_at_) {
            failed_state = watchdog;
            return state::StateError{state::StateErrorKind::io};
        }
        return disk.save(watchdog);
    }

    core::Result<state::WatchdogLock, state::StateError> acquire_lock(std::int64_t now) const override {
        return disk.acquire_lock(now);
    }

    const state::FileStateStore disk;
    mutable std::optional<state::WatchdogState> failed_state;
};

// These synchronous ports model cycle interruption by unwinding at the effect
// boundary, after reading the same reservation that the Rust future sees.
struct InterruptedCycle {};

state::WatchdogState maintenance_initial() {
    auto initial = state::fresh_state(NOW);
    initial.hosts.mac.next_due_ms = NOW + 10 * DAY;
    initial.release = state::ReleaseCheckState{NOW, "0.163.0", {}};
    initial.pins.emplace("primary", ACCOUNT);
    return initial;
}

class DurableMaintenance : public DurableState {
public:
    explicit DurableMaintenance(std::size_t fail_at) : DurableState(maintenance_initial(), fail_at) {}

    core::Result<state::ValidationCache, state::StateError> load_validation_cache() const override {
        return state::ValidationCache{{std::string(SHA), {
            std::string(SHA), core::ValidationClass::valid, 200, std::nullopt, cache_now,
        }}};
    }

    std::int64_t cache_now = NOW;
};

std::optional<std::int64_t> reservation(const state::WatchdogState& watchdog, std::string_view verb) {
    if (verb == "update") {
        return watchdog.hosts.vps.last_update_ms;
    }
    const auto attempt = watchdog.refresh_attempts.find("vps:primary");
    return attempt != watchdog.refresh_attempts.end() ? std::optional(attempt->second) : std::nullopt;
}

class AuditMaintenanceRuntime : public FakeRuntime {
public:
    AuditMaintenanceRuntime(const DurableMaintenance& store, std::string_view verb)
        : disk_(store.disk), verb_(verb) {}

    RunResult run_helper(core::ExecutionTarget target, const core::HelperRequest& request,
                         std::chrono::milliseconds deadline) override {
        if (core::as_str(request.invocation().verb()) == verb_) {
            ++effects;
            if (audit) {
                const auto saved = disk_.load(NOW);
                REQUIRE(saved);
                CHECK(reservation(*saved, verb_) == expected_ms);
                CHECK(saved->pins.at("primary") == ACCOUNT);
            }
            if (interrupt) {
                throw InterruptedCycle{};
            }
        }
        return FakeRuntime::run_helper(target, request, deadline);
    }

    bool audit = true;
    bool interrupt = false;
    std::size_t effects = 0;
    std::int64_t expected_ms = NOW;
private:
    const state::FileStateStore& disk_;
    std::string_view verb_;
};

void queue_maintenance(FakeRuntime& runtime, std::string_view verb) {
    auto cycle = healthy_cycle();
    REQUIRE(cycle.envelope);
    if (verb == "update") {
        auto* report = core::find(cycle.envelope->fields, "report");
        REQUIRE(report);
        REQUIRE(report->get("codexVersion"));
        *report->get("codexVersion") = "0.162.0";
    } else {
        core::set(cycle.envelope->fields, "profiles", core::JsonArray{
            profile("primary", true, "chatgpt", SHA, ACCOUNT, "bbbbbbbbbbbbbbbb", std::nullopt,
                    NOW + 3 * DAY, NOW - 2 * DAY),
        });
    }
    runtime.push(vps, "cycle", std::move(cycle));
}

state::WatchdogState repair_initial(std::int64_t now) {
    auto initial = state::fresh_state(now);
    initial.hosts.mac.next_due_ms = now + 10'000'000;
    initial.hosts.vps.consecutive_relay_errored = 1;
    return initial;
}

const state::RepairAttemptState& relay_attempt(const state::WatchdogState& watchdog,
                                               core::HostId host = core::HostId::vps) {
    REQUIRE(watchdog.repair_attempts);
    const auto key = state::repair_attempt_key(host, state::FixedRepairFault::relay_errored);
    REQUIRE(watchdog.repair_attempts->contains(key));
    return watchdog.repair_attempts->at(key);
}

class AuditRoutingRuntime : public FakeRuntime {
public:
    explicit AuditRoutingRuntime(const DurableState& store) : disk_(store.disk) {}

    HttpResult network(const core::NetworkRequest& request) override {
        const bool routing = std::holds_alternative<core::network::SystemOne>(request);
        if (routing) {
            const auto saved = disk_.load(0);
            REQUIRE(saved);
            CHECK(relay_attempt(*saved).outcome == "requested");
        }
        auto reply = FakeRuntime::network(request);
        if (routing && interrupt) {
            throw InterruptedCycle{};
        }
        return reply;
    }

    bool interrupt = false;
private:
    const state::FileStateStore& disk_;
};

HostUpdateFacts facts(std::optional<std::string_view> latest, std::optional<std::string_view> cli,
                     std::optional<std::string_view> managed, std::optional<std::string_view> app,
                     std::optional<std::int64_t> last) {
    return {true, latest, cli, app, managed, last, 0, 1'000'000};
}

TEST_CASE("update_plan_keeps_current_hosts_quiet_and_combines_both_faults") {
    CHECK(plan_host_update(facts("0.163.0", "0.163.0", std::nullopt, "0.163.0", std::nullopt)).kind ==
          HostUpdateKind::none);
    CHECK((plan_host_update(facts("0.164.0", "0.163.0", std::nullopt, "0.163.0", std::nullopt)) ==
           HostUpdateAction{HostUpdateKind::update, "behind"}));
    CHECK((plan_host_update(facts("0.163.0", "0.163.0", "0.164.0", "0.163.0", std::nullopt)) ==
           HostUpdateAction{HostUpdateKind::reload, "serving-older-release"}));
    CHECK((plan_host_update(facts("0.164.0", "0.163.0", "0.164.0", "0.163.0", std::nullopt)) ==
           HostUpdateAction{HostUpdateKind::update_reload, "behind-and-serving-older"}));
    CHECK(plan_host_update(facts("0.164.0", "0.163.0", std::nullopt, "0.163.0", 999'000)).reason == "cooldown");
}

TEST_CASE("release_location_and_stable_version_guards_match_the_deployed_contract") {
    CHECK(stable_version_from_release_location("https://github.com/openai/codex/releases/tag/0.163.0") == "0.163.0");
    CHECK_FALSE(stable_version_from_release_location("https://github.com/openai/codex/releases/tag/0.164.0-alpha.1"));
    CHECK_FALSE(stable_version_from_release_location("https://example.test/"));
    CHECK(serves_stale_version("0.164.0", "0.163.0"));
    CHECK_FALSE(serves_stale_version("0.164.0-alpha.1", "0.163.0"));
    CHECK_FALSE(serves_stale_version(std::nullopt, "0.163.0"));
}

TEST_CASE("failed_updates_back_off_and_only_count_when_the_cli_reaches_the_release") {
    CHECK(update_retry_delay_ms(0) == core::UPDATE_COOLDOWN_MS);
    CHECK(update_retry_delay_ms(1) == 5 * 60'000);
    CHECK(update_retry_delay_ms(2) == 10 * 60'000);
    CHECK(update_retry_delay_ms(3) == 20 * 60'000);
    CHECK(update_retry_delay_ms(4) == 40 * 60'000);
    CHECK(update_retry_delay_ms(5) == core::UPDATE_COOLDOWN_MS);
    CHECK(update_retry_delay_ms(std::numeric_limits<std::uint32_t>::max()) == core::UPDATE_COOLDOWN_MS);

    auto failed = facts("0.164.0", "0.163.0", std::nullopt, "0.163.0", 1'000'000 - 5 * 60'000 + 1);
    failed.update_failures = 1;
    CHECK(plan_host_update(failed).reason == "retry-backoff");
    failed.last_update_ms = 1'000'000 - 5 * 60'000;
    CHECK(plan_host_update(failed).kind == HostUpdateKind::update);

    CHECK(installed_reaches_release("0.164.0", "0.164.0"));
    CHECK(installed_reaches_release("0.165.0", "0.164.0"));
    CHECK_FALSE(installed_reaches_release("0.163.0", "0.164.0"));
    CHECK_FALSE(installed_reaches_release(std::nullopt, "0.164.0"));
}

TEST_CASE("catalog_missing_model_is_a_fixed_config_repair") {
    core::CatalogReport catalog;
    catalog.status = core::CatalogStatus::catalog_missing_model;
    catalog.active_provider = "uos";
    catalog.configured_model = "fixture";
    catalog.configured_model_present = false;
    catalog.model_count = 1;
    catalog.provider_catalog_url_set = false;
    catalog.api_key_model_discovery = false;
    catalog.detail = "fixture";
    core::ProbeReport report;
    report.status = core::ProbeStatus::ok;
    report.socket_present = true;
    report.codex_path = "/fixture/codex";
    report.codex_version = "0.163.0";
    report.app_server_version = "0.163.0";
    report.initialize_ms = 1;
    report.catalog = std::optional(std::move(catalog));
    Observation observation;
    observation.target = vps;
    observation.status = core::ProbeStatus::ok;
    observation.report = std::move(report);
    CycleLog log;
    const auto needs = maintenance_detail::collect_repair_needs(state::fresh_state(0), {{vps, observation}}, log);
    REQUIRE(needs.size() == 1);
    CHECK(needs[0].fault == state::FixedRepairFault::config_missing_catalog);
    CHECK(needs[0].reason == "catalog_missing_model");
    CHECK(state::rule_action(needs[0].reason) == state::RepairAction::host_ensure_config);
    CHECK(maintenance_detail::repair_verb(state::RepairAction::host_ensure_config) == core::Verb::config_ensure);
}

FakeState update_state(std::int64_t now) {
    auto initial = state::fresh_state(now);
    initial.hosts.vps.next_due_ms = now;
    initial.hosts.mac.next_due_ms = now + DAY;
    initial.release = state::ReleaseCheckState{now, "0.164.0", {}};
    return FakeState::with_cooldown(std::move(initial));
}

core::HelperRun update_cycle() {
    auto cycle = healthy_cycle();
    REQUIRE(cycle.envelope);
    auto* report = core::find(cycle.envelope->fields, "report");
    REQUIRE(report);
    REQUIRE(report->get("codexVersion"));
    REQUIRE(report->get("appServerVersion"));
    *report->get("codexVersion") = "0.163.0";
    *report->get("appServerVersion") = "0.163.0";
    return cycle;
}

core::HelperRun update_result(bool ok, std::string_view after, bool changed, std::int64_t exit_code) {
    auto run = envelope_run("update", ok, core::JsonObject{
        {"after", after}, {"changed", changed}, {"exitCode", exit_code}, {"timedOut", false},
    });
    REQUIRE(run.envelope);
    run.envelope->detail = "access_token must never reach an alert";
    return run;
}

TEST_CASE("zero_exit_without_advance_alerts_then_retries_and_resets_after_real_success") {
    constexpr std::int64_t now = 1'800'100'000'000;
    const auto store = update_state(now);
    FakeClock clock(now);
    FakeRuntime first_runtime;
    first_runtime.push(vps, "cycle", update_cycle());
    first_runtime.push(vps, "update", update_result(true, "0.163.0", false, 0));
    const auto first = run_cycle(store, first_runtime, clock);
    REQUIRE(first);
    CHECK(first_runtime.helper_calls("update").size() == 1);
    CHECK(first->notifications_sent == 1);
    REQUIRE(first_runtime.notify_requests.size() == 1);
    const auto& alert = first_runtime.notify_requests.front();
    CHECK(alert.issue_key == "update:vps");
    CHECK(alert.message.find("installed version remained behind") != std::string::npos);
    CHECK(alert.message.find("about 5 minute(s)") != std::string::npos);
    CHECK(alert.message.find("access_token") == std::string::npos);
    const auto* failure = find_event(*first, "host-update", "update-failed");
    REQUIRE(failure);
    CHECK(failure->host == "vps");
    const auto first_state = store.snapshot();
    CHECK(first_state.hosts.vps.update_failures == 1);
    CHECK(first_state.hosts.vps.last_update_ms == now);

    clock.set(now + 5 * 60'000);
    FakeRuntime second_runtime;
    second_runtime.push(vps, "cycle", update_cycle());
    second_runtime.push(vps, "update", update_result(true, "0.164.0", true, 0));
    const auto second = run_cycle(store, second_runtime, clock);
    REQUIRE(second);
    CHECK(second_runtime.helper_calls("update").size() == 1);
    CHECK(second->notifications_sent == 0);
    CHECK(second_runtime.notify_requests.empty());
    const auto* updated = find_event(*second, "host-update", "updated");
    REQUIRE(updated);
    CHECK(updated->host == "vps");
    const auto second_state = store.snapshot();
    CHECK(second_state.hosts.vps.update_failures == 0);
    CHECK(second_state.hosts.vps.last_update_ms == now + 5 * 60'000);
}

TEST_CASE("failed_updater_alert_reports_the_child_exit_not_the_helper_wrapper_exit") {
    constexpr std::int64_t now = 1'800'200'000'000;
    const auto store = update_state(now);
    FakeRuntime runtime;
    runtime.push(vps, "cycle", update_cycle());
    runtime.push(vps, "update", update_result(false, "0.163.0", false, 7));
    const auto summary = run_cycle(store, runtime, FakeClock(now));
    REQUIRE(summary);
    CHECK(summary->notifications_sent == 1);
    REQUIRE_FALSE(runtime.notify_requests.empty());
    CHECK(runtime.notify_requests[0].message.find("Exit code: 7") != std::string::npos);
    CHECK(runtime.notify_requests[0].message.find("the updater exited unsuccessfully") != std::string::npos);
}

TEST_CASE("round1_reservation_failure_prevents_update_and_refresh_effects") {
    for (const auto verb : {"update", "refresh-profile"}) {
        CAPTURE(verb);
        const DurableMaintenance store(1);
        AuditMaintenanceRuntime runtime(store, verb);
        runtime.audit = false;
        queue_maintenance(runtime, verb);
        const auto result = run_cycle(store, runtime, FakeClock(NOW));
        REQUIRE_FALSE(result);
        CHECK(result.error() == ControllerError::persistence);
        CHECK(runtime.effects == 0);
    }
}

TEST_CASE("round1_reservations_survive_cancellation_and_reload") {
    for (const auto verb : {"update", "refresh-profile"}) {
        CAPTURE(verb);
        const DurableMaintenance store(std::numeric_limits<std::size_t>::max());
        AuditMaintenanceRuntime runtime(store, verb);
        runtime.interrupt = true;
        queue_maintenance(runtime, verb);
        CHECK_THROWS_AS(static_cast<void>(run_cycle(store, runtime, FakeClock(NOW))), InterruptedCycle);
        const auto saved = store.disk.load(NOW);
        REQUIRE(saved);
        CHECK(reservation(*saved, verb) == NOW);
        AuditMaintenanceRuntime next(store, verb);
        queue_maintenance(next, verb);
        REQUIRE(run_cycle(store, next, FakeClock(NOW + 299'999)));
        CHECK(next.effects == 0);
    }
}

TEST_CASE("round1_reservations_survive_failed_effect_and_final_save") {
    for (const auto verb : {"update", "refresh-profile"}) {
        CAPTURE(verb);
        const DurableMaintenance store(2);
        AuditMaintenanceRuntime runtime(store, verb);
        queue_maintenance(runtime, verb);
        runtime.push(vps, verb, envelope_run(verb, false, json(R"({"result":"failed","changed":false})")));
        const auto result = run_cycle(store, runtime, FakeClock(NOW));
        REQUIRE_FALSE(result);
        CHECK(result.error() == ControllerError::persistence);
        CHECK(runtime.effects == 1);
        AuditMaintenanceRuntime next(store, verb);
        queue_maintenance(next, verb);
        REQUIRE(run_cycle(store, next, FakeClock(NOW + 299'999)));
        CHECK(next.effects == 0);
    }
}

TEST_CASE("round1_successful_update_and_daily_windows_have_exact_reentry_boundaries") {
    DurableMaintenance update_store(std::numeric_limits<std::size_t>::max());
    constexpr auto update_window = core::UPDATE_COOLDOWN_MS;
    for (const auto& [now, expected] : std::array{
             std::pair{NOW, 1U}, std::pair{NOW + update_window - 1, 0U}, std::pair{NOW + update_window, 1U},
         }) {
        CAPTURE(now);
        update_store.cache_now = now;
        AuditMaintenanceRuntime runtime(update_store, "update");
        runtime.expected_ms = now;
        queue_maintenance(runtime, "update");
        runtime.push(vps, "update", envelope_run("update", true,
            json(R"({"after":"0.163.0","changed":true,"exitCode":0,"timedOut":false})")));
        REQUIRE(run_cycle(update_store, runtime, FakeClock(now)));
        CHECK(runtime.effects == expected);
    }

    DurableMaintenance refresh_store(std::numeric_limits<std::size_t>::max());
    constexpr auto refresh_window = core::REFRESH_ATTEMPT_INTERVAL_MS;
    for (const auto& [now, expected] : std::array{
             std::pair{NOW, 1U}, std::pair{NOW + refresh_window - 1, 0U}, std::pair{NOW + refresh_window, 1U},
         }) {
        CAPTURE(now);
        refresh_store.cache_now = now;
        AuditMaintenanceRuntime runtime(refresh_store, "refresh-profile");
        runtime.expected_ms = now;
        queue_maintenance(runtime, "refresh-profile");
        REQUIRE(run_cycle(refresh_store, runtime, FakeClock(now)));
        CHECK(runtime.effects == expected);
    }
}

TEST_CASE("gateway_outage_uses_persisted_grace_failed_send_retries_then_recovery_is_silent") {
    FakeClock clock(NOW);
    const auto store = FakeState::with_cooldown(state::fresh_state(NOW));
    FakeRuntime runtime;
    for (const auto offset : {0, 300'000, 600'000, 900'000, 1'200'000}) {
        CAPTURE(offset);
        clock.set(NOW + offset);
        const auto status = offset >= 1'200'000 ? "ok" : "unavailable";
        runtime.push(vps, "cycle", cycle_run("ok", "connected", {}, {}, gateway(status)));
        runtime.push(mac, "cycle", healthy_cycle());
        if (offset == 300'000) {
            runtime.push_notify(core::RuntimeError::deadline);
        } else if (offset == 600'000) {
            runtime.push_notify(core::HttpReply{200, {}, {}, false});
        }
        const auto summary = run_cycle(store, runtime, clock);
        REQUIRE(summary);
        const auto saved = store.snapshot();
        switch (offset) {
            case 0:
                CHECK(summary->overall_status == "degraded");
                CHECK(summary->notifications_sent == 0);
                CHECK(saved.hosts.vps.gateway_outage_since_ms == NOW);
                break;
            case 300'000:
                CHECK(summary->notifications_sent == 0);
                CHECK(std::ranges::count_if(summary->events, [](const auto& event) {
                    return event.action == "gateway-outage-alert";
                }) == 1);
                CHECK(read_receipts(store).get("fault:vps:gateway") == nullptr);
                CHECK(saved.hosts.vps.gateway_outage_alerted == false);
                break;
            case 600'000: {
                CHECK(summary->notifications_sent == 1);
                const auto receipts = read_receipts(store);
                const auto* delivered = receipts.get("fault:vps:gateway");
                REQUIRE(delivered);
                CHECK(delivered->as_i64() == NOW + 600'000);
                CHECK(saved.hosts.vps.gateway_outage_alerted == true);
                break;
            }
            case 900'000:
                CHECK(summary->notifications_sent == 0);
                break;
            case 1'200'000:
                CHECK(summary->overall_status == "ok");
                CHECK_FALSE(saved.hosts.vps.gateway_outage_since_ms);
                CHECK(summary->notifications_sent == 0);
                break;
        }
        CHECK(runtime.helper_calls("restart-daemon").empty());
        CHECK(runtime.helper_calls("gateway-reload").empty());
    }
}

TEST_CASE("gateway_recurrence_stays_pending_until_delivery_succeeds") {
    constexpr auto window = state::NOTIFICATION_COOLDOWN_MS;
    FakeClock clock(NOW);
    const auto store = FakeState::with_cooldown(state::fresh_state(NOW));
    const auto path = store.cooldown_path();
    REQUIRE(path);
    const state::NotificationCooldown ledger(*path);
    REQUIRE(ledger.deliver_with_cooldown("fault:vps:gateway", NOW, [] {
        return core::Result<void, core::RuntimeError>{};
    }));
    FakeRuntime runtime;
    for (const auto offset : {std::int64_t{600'000}, std::int64_t{900'000}, window - 300'000,
                              window, window + 300'000, window + 600'000}) {
        CAPTURE(offset);
        clock.set(NOW + offset);
        runtime.push(vps, "cycle", cycle_run("ok", "connected", {}, {}, gateway("unavailable")));
        runtime.push(mac, "cycle", healthy_cycle());
        if (offset == window) {
            runtime.push_notify(core::RuntimeError::deadline);
        } else if (offset == window + 300'000) {
            runtime.push_notify(core::HttpReply{200, {}, {}, false});
        }
        const auto summary = run_cycle(store, runtime, clock);
        REQUIRE(summary);
        const bool delivered = offset >= window + 300'000;
        CHECK(store.snapshot().hosts.vps.gateway_outage_alerted == delivered);
        const auto receipts = read_receipts(store);
        const auto* receipt = receipts.get("fault:vps:gateway");
        REQUIRE(receipt);
        CHECK(receipt->as_i64() == (delivered ? NOW + window + 300'000 : NOW));
        if (offset == 900'000 || offset == window - 300'000) {
            CHECK(summary->notifications_suppressed == 1);
            CHECK(find_event(*summary, "gateway-outage-alert", "cooldown") != nullptr);
        }
    }
    CHECK(runtime.network_calls("notify") == 2);
    CHECK(runtime.network_calls("system-one") == 0);
    CHECK(runtime.helper_calls("restart-daemon").empty());
    CHECK(runtime.helper_calls("gateway-reload").empty());
}

TEST_CASE("repair_cooldowns_are_isolated_per_host_and_fault") {
    FakeClock clock(NOW);
    auto initial = state::fresh_state(NOW);
    initial.hosts.vps.consecutive_relay_errored = 1;
    initial.hosts.mac.consecutive_relay_errored = 1;
    const FakeState store(std::move(initial));
    FakeRuntime runtime;
    for (const auto host : {vps, mac}) {
        runtime.push_system_one(decision_reply(0.9));
        runtime.push(host, "cycle", errored_relay_cycle());
    }
    const auto first = run_cycle(store, runtime, clock);
    REQUIRE(first);
    CHECK(first->repairs_attempted == 2);
    CHECK(runtime.network_calls("system-one") == 2);
    const auto saved = store.snapshot();
    REQUIRE(saved.repair_attempts);
    CHECK(saved.repair_attempts->contains(state::repair_attempt_key(core::HostId::vps, state::FixedRepairFault::relay_errored)));
    CHECK(saved.repair_attempts->contains(state::repair_attempt_key(core::HostId::mac, state::FixedRepairFault::relay_errored)));

    clock.set(NOW + 300'000);
    for (const auto host : {vps, mac}) {
        runtime.push(host, "cycle", errored_relay_cycle());
    }
    const auto second = run_cycle(store, runtime, clock);
    REQUIRE(second);
    CHECK(second->repairs_attempted == 0);
    CHECK(runtime.network_calls("system-one") == 2);
}

TEST_CASE("repair_model_events_identify_d1_and_preserve_deferral_and_cooldown") {
    const auto response = [](double confidence) {
        return http_reply(200, core::JsonObject{
            {"model", "~liquid/d1-ultra-latest"},
            {"answers", core::JsonObject{{"repair_action", core::JsonObject{
                {"type", "choice"}, {"choice", "host_recover"}, {"confidence", confidence},
                {"probabilities", core::JsonObject{{"host_recover", confidence}}},
            }}}},
        });
    };
    struct Case {
        std::string_view result;
        HttpResult reply;
        std::optional<std::string_view> confidence;
    };
    for (const auto& [result, reply, confidence] : std::array{
             Case{"routed", response(0.93), "0.93"},
             Case{"routed", response(0.60), "0.60"},
             Case{"low-confidence", response(0.5999), "0.60"},
             Case{"low-confidence", response(0.59), "0.59"},
             Case{"unparsed", core::HttpReply{200, bytes("{malformed-private-body-canary}"), {}, false}, std::nullopt},
             Case{"http-error", core::HttpReply{422, bytes("private-error-body-canary"), {}, false}, std::nullopt},
             Case{"error", core::RuntimeError::transport, std::nullopt},
         }) {
        CAPTURE(result);
        FakeClock clock(NOW);
        const FakeState store(repair_initial(NOW));
        FakeRuntime runtime;
        runtime.push_system_one(reply);
        runtime.push(vps, "cycle", errored_relay_cycle());
        const auto summary = run_cycle(store, runtime, clock);
        REQUIRE(summary);
        const auto* event = find_event(*summary, "elephant");
        REQUIRE(event);
        CHECK(event->result == result);
        REQUIRE(event->fields.contains("model"));
        CHECK(event->fields.at("model") == "~liquid/d1-ultra-latest");
        const auto field = event->fields.find("confidence");
        const auto recorded = field == event->fields.end() ? std::nullopt : std::optional<std::string_view>(field->second);
        CHECK(recorded == confidence);
        CHECK(runtime.network_calls("system-one") == 1);
        if (result == "routed") {
            CHECK(summary->repairs_deferred == 0);
            const auto recoveries = runtime.helper_calls("recover");
            REQUIRE(recoveries.size() == 1);
            CHECK(recoveries.front().target == vps);
        } else {
            CHECK(summary->repairs_deferred == 1);
            CHECK(runtime.helper_calls("recover").empty());
            CHECK(runtime.helper_calls("restart-daemon").empty());
            CHECK(runtime.helper_calls("adopt").empty());
        }
        const auto text = core::serialize_json(to_json(*event));
        CHECK(text.find("private-body-canary") == std::string::npos);
        CHECK(text.find("private-error-body-canary") == std::string::npos);
        clock.set(NOW + 300'000);
        runtime.push(vps, "cycle", errored_relay_cycle());
        const auto next = run_cycle(store, runtime, clock);
        REQUIRE(next);
        CHECK(next->repairs_attempted == 0);
        CHECK(runtime.network_calls("system-one") == 1);
    }
}

TEST_CASE("deterministic_repair_reason_never_calls_the_model") {
    auto initial = state::fresh_state(NOW);
    initial.hosts.vps.consecutive_failures = 2;
    const auto store = FakeState::with_cooldown(std::move(initial));
    FakeRuntime runtime;
    runtime.push(vps, "cycle", cycle_run("helper_error", "connected"));
    runtime.push(mac, "cycle", healthy_cycle());
    runtime.push_notify(core::HttpReply{200, {}, {}, false});
    const auto summary = run_cycle(store, runtime, FakeClock(NOW));
    REQUIRE(summary);
    CHECK(runtime.network_calls("system-one") == 0);
    CHECK(summary->repairs_attempted == 1);
    CHECK(summary->repairs_deferred == 1);
    const auto* event = find_event(*summary, "repair", "deferred");
    REQUIRE(event);
    REQUIRE(event->fields.contains("reason"));
    CHECK(event->fields.at("reason").find("consecutiveFailures=3") != std::string::npos);
}

TEST_CASE("repair_reservation_save_failure_prevents_model_and_helper_effects") {
    const DurableState store(repair_initial(NOW), 1);
    FakeRuntime runtime;
    runtime.push(vps, "cycle", errored_relay_cycle());
    const auto result = run_cycle(store, runtime, FakeClock(NOW));
    REQUIRE_FALSE(result);
    CHECK(result.error() == ControllerError::persistence);
    CHECK(runtime.network_calls("system-one") == 0);
    CHECK(runtime.helper_calls("recover").empty());
    CHECK(runtime.helper_calls("restart-daemon").empty());
    const auto saved = store.disk.load(NOW);
    REQUIRE(saved);
    CHECK(state::repair_attempt_due(*saved, core::HostId::vps, state::FixedRepairFault::relay_errored, NOW));
}

TEST_CASE("repair_reserved_on_disk_survives_cancelled_routing") {
    const DurableState store(repair_initial(NOW), std::numeric_limits<std::size_t>::max());
    AuditRoutingRuntime runtime(store);
    runtime.interrupt = true;
    runtime.push(vps, "cycle", errored_relay_cycle());
    CHECK_THROWS_AS(static_cast<void>(run_cycle(store, runtime, FakeClock(NOW))), InterruptedCycle);
    const auto saved = store.disk.load(NOW);
    REQUIRE(saved);
    const auto& attempt = relay_attempt(*saved);
    CHECK(attempt.last_ms == NOW);
    CHECK(attempt.outcome == "requested");
    FakeRuntime next;
    next.push(vps, "cycle", errored_relay_cycle());
    REQUIRE(run_cycle(store, next, FakeClock(NOW + 300'000)));
    CHECK(next.network_calls("system-one") == 0);
    CHECK(next.helper_calls("recover").empty());
}

TEST_CASE("repair_reserved_cooldown_survives_failed_final_save_for_every_outcome") {
    for (const auto& [outcome, confidence, helper_ok] : std::array{
             std::tuple{"applied", 0.95, true}, std::tuple{"failed", 0.95, false},
             std::tuple{"deferred", 0.1, false},
         }) {
        CAPTURE(outcome);
        const DurableState store(repair_initial(NOW), 2);
        AuditRoutingRuntime runtime(store);
        runtime.push_system_one(decision_reply(confidence));
        runtime.push(vps, "recover", envelope_run("recover", helper_ok, core::JsonObject{}));
        runtime.push(vps, "cycle", errored_relay_cycle());
        const auto result = run_cycle(store, runtime, FakeClock(NOW));
        REQUIRE_FALSE(result);
        CHECK(result.error() == ControllerError::persistence);
        REQUIRE(store.failed_state);
        CHECK(relay_attempt(*store.failed_state).outcome == outcome);
        const auto saved = store.disk.load(NOW);
        REQUIRE(saved);
        CHECK(relay_attempt(*saved).outcome == "requested");
        FakeRuntime next;
        next.push(vps, "cycle", errored_relay_cycle());
        REQUIRE(run_cycle(store, next, FakeClock(NOW + 300'000)));
        CHECK(next.network_calls("system-one") == 0);
        CHECK(next.helper_calls("recover").empty());
    }
}

TEST_CASE("routed_restart_requires_stale_credential_proof_and_remains_host_local") {
    for (const auto proof : {std::optional<bool>{}, std::optional{false}, std::optional{true}}) {
        const auto expected = proof.value_or(false) ? "host-local authentication requires operator authorization" :
            proof.has_value() ? "daemonCredentialStale=false" : "daemonCredentialStale=unknown";
        auto cycle = errored_relay_cycle();
        REQUIRE(cycle.envelope);
        auto* report = core::find(cycle.envelope->fields, "report");
        REQUIRE(report);
        if (proof.has_value()) {
            auto* credential = report->get("daemonCredential");
            REQUIRE(credential);
            *credential = core::to_json(core::DaemonCredentialReport{NOW - 2, NOW - 1, *proof});
        }
        const auto store = FakeState::with_cooldown(repair_initial(NOW));
        FakeRuntime runtime;
        runtime.push_system_one(decision_reply(0.9, "host_restart_daemon"));
        runtime.push(vps, "cycle", std::move(cycle));
        const auto summary = run_cycle(store, runtime, FakeClock(NOW));
        REQUIRE(summary);
        CHECK(summary->repairs_attempted == 1);
        CHECK(summary->repairs_deferred == 1);
        CHECK(runtime.network_calls("system-one") == 1);
        CHECK(runtime.helper_calls("restart-daemon").empty());
        const auto* deferred = find_event(*summary, "repair", "deferred");
        REQUIRE(deferred);
        REQUIRE(deferred->detail);
        CHECK(deferred->detail->find(expected) != std::string::npos);
        REQUIRE(runtime.notify_requests.size() == 1);
        CHECK(runtime.notify_requests.front().message.find(expected) != std::string::npos);
    }
}

}  // namespace
}  // namespace watchdog::controller::test
