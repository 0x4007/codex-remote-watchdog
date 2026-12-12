#include "fixtures.hpp"
#include "watchdog/controller/sharing.hpp"

#include <algorithm>
#include <array>
#include <doctest.h>
#include <fstream>
#include <iterator>

namespace watchdog::controller::test {
namespace {

using core::Json;
using core::JsonArray;
using core::JsonObject;
using core::ValidationClass;

constexpr std::int64_t now = 1'800'000'000'000;
constexpr std::int64_t day = core::REFRESH_ATTEMPT_INTERVAL_MS;
constexpr std::string_view sha = "1111111111111111111111111111111111111111111111111111111111111111";
constexpr std::string_view sibling_sha =
    "2222222222222222222222222222222222222222222222222222222222222222";
constexpr std::string_view account = "aaaaaaaaaaaaaaaa";
constexpr std::string_view user_hash = "bbbbbbbbbbbbbbbb";
constexpr std::string_view dormant =
    "dormant owner refresh deferred: generation-bound shutdown unavailable";
constexpr std::string_view quiet_outcome = "refresh_unverified_not_actionable";

state::WatchdogState only_vps_due(std::int64_t later) {
    auto state = state::fresh_state(now);
    state.hosts.mac.next_due_ms = now + later;
    return state;
}

state::ValidationCacheEntry cache_entry(std::string_view generation, ValidationClass classification) {
    const std::uint16_t status = classification == ValidationClass::valid ? 200 : 401;
    return {std::string{generation}, classification, status, std::nullopt, now};
}

core::HelperRun vps_owner_cycle(std::string_view auth_mode = "chatgpt") {
    return cycle_run("ok", "connected", {profile("primary", true, auth_mode, sha, account, user_hash,
                                                 {}, now + 3 * day, now - 2 * day)},
                     {}, gateway("ok"));
}

FakeState pi_refresh_state(ValidationClass classification) {
    FakeState store{only_vps_due(10 * day), true};
    store.cache.emplace(sha, cache_entry(sha, classification));
    return store;
}

core::HelperRun refresh_result(std::string_view op, std::string_view result, std::string_view detail) {
    auto reply = envelope_run(op, false, JsonObject{
        {"profile", "primary"}, {"result", result}, {"mode", nullptr},
    });
    if (!detail.empty()) {
        reply.envelope->detail = detail;
    }
    return reply;
}

FakeRuntime pi_refresh_runtime(ValidationClass classification, core::HelperRun refresh,
                               core::HelperRun vps_cycle = healthy_cycle()) {
    FakeRuntime runtime;
    runtime.push(vps, "cycle", std::move(vps_cycle));
    const auto expires = classification == ValidationClass::valid ? now + 3 * day : now - 1'000;
    runtime.push(pi, "inspect", envelope_run("inspect", true, JsonObject{{"profiles", JsonArray{
        profile("primary", true, "chatgpt", sha, account, user_hash, {}, expires, now - 2 * day),
    }}}));
    runtime.push(pi, "refresh-profile", std::move(refresh));
    return runtime;
}

bool is_quiet_refresh(const CycleEvent& event) {
    const auto outcome = event.fields.find("outcome");
    return outcome != event.fields.end() && outcome->second == quiet_outcome;
}

std::optional<std::int64_t> read_delivery(const std::filesystem::path& path, std::string_view issue) {
    std::ifstream stream(path, std::ios::binary);
    REQUIRE(stream.good());
    const std::string wire{std::istreambuf_iterator<char>{stream}, std::istreambuf_iterator<char>{}};
    const auto receipt = json(wire);
    const auto* deliveries = receipt.get("deliveredAt");
    REQUIRE(deliveries);
    const auto* delivered = deliveries->get(issue);
    return delivered ? delivered->as_i64() : std::nullopt;
}

}  // namespace

TEST_CASE("round1_refresh_deferral_with_valid_access_is_log_only") {
    FakeState store{only_vps_due(10'000'000), true};
    store.cache.emplace(sha, cache_entry(sha, ValidationClass::valid));
    FakeRuntime runtime;
    runtime.push(vps, "cycle", vps_owner_cycle());
    auto deferred = helper_fixture("deferred-refresh");
    const auto envelope = envelope_of(deferred);
    REQUIRE(envelope);
    const auto* result = core::find(envelope->fields, "result");
    REQUIRE(result);
    CHECK(*result == Json{"deferred"});
    CHECK(envelope->ok == false);
    runtime.push(vps, "refresh-profile", std::move(deferred));
    const auto summary = run_cycle(store, runtime, FakeClock{now});
    REQUIRE(summary);
    CHECK(summary->notifications_sent == 0);
    CHECK(runtime.notify_requests.empty());
    CHECK(std::ranges::any_of(summary->events, [](const CycleEvent& event) {
        return event.action == "refresh-profile" && event.result == "deferred" &&
               event.detail == dormant && is_quiet_refresh(event);
    }));
}

TEST_CASE("quiet_dormant_pi_refresh_preserves_actionable_and_invalid_access_alerts") {
    struct Case {
        ValidationClass classification;
        std::string_view result;
        std::string_view detail;
        std::optional<std::string_view> expected_notice;
    };
    const Case cases[]{
        {ValidationClass::valid, "deferred", dormant, std::nullopt},
        {ValidationClass::valid, "deferred", "control socket state unknown", "refresh not verified"},
        {ValidationClass::valid, "deferred", "external consumer never owns OAuth refresh",
         "refresh not verified"},
        {ValidationClass::valid, "failed", dormant, "sign in required"},
        {ValidationClass::invalid, "deferred", dormant, "sign in required"},
    };
    for (const auto& scenario : cases) {
        CAPTURE(scenario.result);
        CAPTURE(scenario.detail);
        auto store = pi_refresh_state(scenario.classification);
        auto runtime = pi_refresh_runtime(scenario.classification,
            refresh_result("refresh-profile", scenario.result, scenario.detail));
        const auto summary = run_cycle(store, runtime, FakeClock{now});
        REQUIRE(summary);
        REQUIRE(store.snapshot().refresh_attempts.contains("pi:primary"));
        CHECK(store.snapshot().refresh_attempts.at("pi:primary") == now);
        REQUIRE(runtime.notify_requests.size() == (scenario.expected_notice ? 1U : 0U));
        if (scenario.expected_notice) {
            CHECK(runtime.notify_requests.front().title.find(*scenario.expected_notice) != std::string::npos);
        } else {
            CHECK(summary->notifications_sent == 0);
            CHECK(std::ranges::any_of(summary->events, [](const CycleEvent& event) {
                return event.action == "refresh-profile" && event.host == "pi" &&
                       event.fields.at("profile") == "primary" && is_quiet_refresh(event);
            }));
        }
    }
}

TEST_CASE("quiet_dormant_refresh_requires_successful_helper_completion") {
    for (const auto failure : {std::string_view{"exit"}, std::string_view{"timeout"},
                               std::string_view{"truncated"}}) {
        CAPTURE(failure);
        auto store = pi_refresh_state(ValidationClass::valid);
        auto refresh = refresh_result("refresh-profile", "deferred", dormant);
        if (failure == "exit") {
            refresh.process.code = 7;
        } else if (failure == "timeout") {
            refresh.process.timed_out = true;
        } else {
            refresh.process.stdout_truncated = true;
        }
        auto runtime = pi_refresh_runtime(ValidationClass::valid, std::move(refresh));
        const auto summary = run_cycle(store, runtime, FakeClock{now});
        REQUIRE(summary);
        REQUIRE(runtime.notify_requests.size() == 1);
        CHECK(runtime.notify_requests.front().title.find("refresh not verified") != std::string::npos);
        CHECK_FALSE(std::ranges::any_of(summary->events, is_quiet_refresh));
    }
}

TEST_CASE("quiet_dormant_refresh_preserves_same_account_actionable_sibling") {
    auto store = pi_refresh_state(ValidationClass::valid);
    store.cache.emplace(sibling_sha, cache_entry(sibling_sha, ValidationClass::invalid));
    auto sibling = cycle_run("ok", "connected", {profile("primary", true, "chatgpt", sibling_sha,
                                                         account, user_hash, {}, {}, now - 2 * day)},
                             {validation("primary", "invalid", 401)}, gateway("ok"));
    auto runtime = pi_refresh_runtime(ValidationClass::valid,
        refresh_result("refresh-profile", "deferred", dormant), std::move(sibling));
    REQUIRE(run_cycle(store, runtime, FakeClock{now}));
    REQUIRE(runtime.notify_requests.size() == 1);
    CHECK(runtime.notify_requests.front().title.find("sign in required") != std::string::npos);
    CHECK(runtime.notify_requests.front().title.find("vps/primary") != std::string::npos);
}

TEST_CASE("quiet_dormant_refresh_preserves_delivery_receipts_and_failed_send_retry") {
    const auto issue = std::string{"credential:pi:"} + std::string{account};
    {
        auto store = pi_refresh_state(ValidationClass::valid);
        const auto ledger = store.cooldown_path();
        REQUIRE(ledger);
        const auto delivered = now - 1'000;
        REQUIRE(state::NotificationCooldown{*ledger, std::nullopt}.seed({{issue, delivered}}));
        auto runtime = pi_refresh_runtime(ValidationClass::valid,
            refresh_result("refresh-profile", "deferred", dormant));
        REQUIRE(run_cycle(store, runtime, FakeClock{now}));
        CHECK(read_delivery(*ledger, issue) == delivered);
        CHECK(runtime.notify_requests.empty());
    }

    auto store = pi_refresh_state(ValidationClass::valid);
    const auto ledger = store.cooldown_path();
    REQUIRE(ledger);
    for (int step = 0; step < 3; ++step) {
        const auto at = now + step * day;
        const bool quiet = step == 1;
        store.cache.at(std::string{sha}).checked_ms = at;
        auto runtime = pi_refresh_runtime(ValidationClass::valid,
            refresh_result("refresh-profile", "deferred",
                           quiet ? dormant : "control socket state unknown"));
        if (step == 0) {
            runtime.push_notify(core::RuntimeError::transport);
        }
        const auto summary = run_cycle(store, runtime, FakeClock{at});
        REQUIRE(summary);
        CHECK(runtime.notify_requests.size() == (quiet ? 0U : 1U));
        CHECK(summary->notifications_sent == (step == 2 ? 1U : 0U));
        const auto delivered_at = read_delivery(*ledger, issue);
        if (step < 2) {
            CHECK_FALSE(delivered_at);
        } else {
            CHECK(delivered_at == at);
        }
    }
}

TEST_CASE("round1_refresh_keeps_native_owner_pin_and_external_consumer_guards") {
    for (const auto external : {false, true}) {
        TempDir temporary;
        state::FileStateStore store{state::watchdog_paths(temporary.path())};
        auto initial = only_vps_due(10 * day);
        initial.release = state::ReleaseCheckState{now, "0.163.0", {}};
        initial.pins.emplace("primary", external ? account : "cccccccccccccccc");
        REQUIRE(store.save(initial));
        REQUIRE(store.save_validation_cache({{std::string{sha}, cache_entry(sha, ValidationClass::valid)}}));
        FakeRuntime runtime;
        runtime.push(vps, "cycle", vps_owner_cycle(external ? "chatgptAuthTokens" : "chatgpt"));
        REQUIRE(run_cycle(store, runtime, FakeClock{now}));
        CHECK(runtime.helper_calls("refresh-profile").empty());
        const auto saved = store.load(now);
        REQUIRE(saved);
        CHECK_FALSE(saved->refresh_attempts.contains("vps:primary"));
    }
}

TEST_CASE("round1_refresh_rejects_wrong_op_or_unknown_result_and_preserves_explicit_failure") {
    struct Case {
        std::string_view op;
        std::string_view result;
        std::string_view expected_event;
        std::string_view expected_title;
    };
    const Case cases[]{
        {"inspect", "deferred", "unknown", "refresh not verified"},
        {"refresh-profile", "unrecognized", "unknown", "refresh not verified"},
        {"refresh-profile", "failed", "failed", "sign in required"},
    };
    for (const auto& scenario : cases) {
        FakeState store{only_vps_due(10'000'000), true};
        store.cache.emplace(sha, cache_entry(sha, ValidationClass::valid));
        FakeRuntime runtime;
        runtime.push(vps, "cycle", vps_owner_cycle());
        runtime.push(vps, "refresh-profile", refresh_result(scenario.op, scenario.result, ""));
        const auto summary = run_cycle(store, runtime, FakeClock{now});
        REQUIRE(summary);
        REQUIRE(runtime.notify_requests.size() == 1);
        CHECK(runtime.notify_requests.front().title.find(scenario.expected_title) != std::string::npos);
        CHECK(std::ranges::any_of(summary->events, [&](const CycleEvent& event) {
            return event.action == "refresh-profile" && event.result == scenario.expected_event;
        }));
    }
}

TEST_CASE("expired_access_clears_only_after_the_same_generation_is_read_back") {
    for (const bool generation_stable : {true, false}) {
        auto store = pi_refresh_state(ValidationClass::invalid);
        auto refreshed = envelope_run("refresh-profile", true, JsonObject{
            {"profile", "primary"}, {"result", "rotated"}, {"mode", "daemon"},
        });
        auto runtime = pi_refresh_runtime(ValidationClass::invalid, std::move(refreshed));
        const auto readback = [&](std::string_view current_sha) {
            return envelope_run("inspect", true, JsonObject{{"profiles", JsonArray{
                profile("primary", true, "chatgpt", current_sha, account, user_hash, {},
                        now + 3 * day, now),
            }}});
        };
        constexpr std::string_view replacement_sha =
            "3333333333333333333333333333333333333333333333333333333333333333";
        runtime.push(pi, "inspect", readback(sibling_sha));
        runtime.push(pi, "validate", envelope_run("validate", true, JsonObject{{"result", JsonObject{
            {"profile", "primary"}, {"class", "valid"}, {"httpStatus", 200},
            {"validatedSha256", sibling_sha},
        }}}));
        runtime.push(pi, "inspect", readback(generation_stable ? sibling_sha : replacement_sha));
        const auto summary = run_cycle(store, runtime, FakeClock{now});
        REQUIRE(summary);
        CHECK(runtime.helper_calls("refresh-profile").size() == 1);
        CHECK(runtime.helper_calls("inspect").size() == 3);
        CHECK(runtime.helper_calls("validate").size() == 1);
        REQUIRE(runtime.notify_requests.size() == (generation_stable ? 0U : 1U));
        if (!generation_stable) {
            CHECK(runtime.notify_requests.front().title.find("sign in required") != std::string::npos);
        }
    }
}

TEST_CASE("successful_refresh_of_unexpired_access_reinspects_before_sharing") {
    for (const bool advanced : {false, true}) {
        const auto id = core::ProfileId::parse("primary").value();
        const auto profiles = [&](std::string_view generation, std::int64_t last) {
            return Json{JsonArray{profile("primary", true, "chatgpt", generation, account,
                user_hash, {}, now + day, last)}};
        };
        auto owner = failed_observation(pi, core::ProbeStatus::ok);
        const auto original = profiles(sha, now - 6 * day);
        owner.profiles = parse_profiles(&original);
        owner.credential_policy = "host-local";
        owner.validations.emplace(id, ValidationVerdict{ValidationClass::valid, 200, {}});
        Observations observations{{pi, std::move(owner)}};
        auto watchdog = pinned_state(now, account);
        FakeState store{watchdog};
        FakeRuntime runtime;
        runtime.push(pi, "refresh-profile", envelope_run("refresh-profile", true,
            JsonObject{{"result", advanced ? "rotated" : "fresh"}, {"mode", "daemon"}}));
        const auto readback = advanced ? profiles(sibling_sha, now) : original;
        runtime.push(pi, "inspect", envelope_run("inspect", true, JsonObject{{"profiles", readback}}));
        if (advanced) {
            runtime.push(pi, "validate", envelope_run("validate", true, JsonObject{
                {"result", validation("primary", "valid", 200)}}));
            runtime.push(pi, "inspect", envelope_run("inspect", true, JsonObject{{"profiles", readback}}));
        }

        CycleLog log;
        const auto failures = attempt_proactive_refresh(store, observations, watchdog, runtime, FakeClock{now}, log);
        REQUIRE(failures);
        CHECK(failures->empty());
        CHECK(store.snapshot().refresh_attempts.at("pi:primary") == now);
        CHECK(runtime.helper_calls("refresh-profile").size() == 1);
        CHECK(runtime.helper_calls("inspect").size() == (advanced ? 2U : 1U));
        CHECK(runtime.helper_calls("validate").size() == (advanced ? 1U : 0U));
        const auto* current = observations.at(pi).profile(id);
        REQUIRE(current);
        CHECK(current->sha256 == (advanced ? sibling_sha : sha));
        CHECK(current->last_refresh_ms == (advanced ? now : now - 6 * day));
    }
}

}  // namespace watchdog::controller::test
