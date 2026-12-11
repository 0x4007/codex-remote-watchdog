#include "doctest.h"
#include "fixtures.hpp"
#include "watchdog/controller/maintenance.hpp"
#include "watchdog/controller/sharing.hpp"

namespace watchdog::controller {
namespace {

TEST_CASE("cycle event wire order and nullable fields match the Rust serializer") {
    CycleEvent event("host");
    event.with_host("vps").with_result("ok").field("relay", "connected").field("activeThreads", "0");
    CHECK(core::serialize_json(to_json(event)) ==
          R"({"action":"host","host":"vps","result":"ok","detail":null,"fields":{"activeThreads":"0","relay":"connected"}})");
}

TEST_CASE("profile observations honor discovered silence and validate dynamic profile IDs") {
    const auto raw = core::parse_json(R"([{"profile":"team","silent":true},{"profile":"pavlovcik"},
        {"profile":"pavlovcik","silent":false},{"profile":"../../malformed"}])");
    REQUIRE(raw);
    auto parsed = parse_profiles(&*raw);
    REQUIRE(parsed.size() == 3);
    CHECK(parsed[0].profile.value() == "team");
    CHECK(parsed[0].silent);
    CHECK(parsed[1].silent);
    CHECK_FALSE(parsed[2].silent);
}

TEST_CASE("helper stdout accepts the last nonempty JSON line after a valid UTF-8 prefix") {
    const std::string input = "progress\n\xc2\xa0{\"answer\":true}\xe3\x80\x80\n\r\n";
    std::vector<std::uint8_t> bytes(input.begin(), input.end());
    auto parsed = last_json_value(bytes);
    REQUIRE(parsed);
    REQUIRE(parsed->get("answer"));
    CHECK(parsed->get("answer")->as_bool() == true);
    bytes[0] = 0xff;
    CHECK_FALSE(last_json_value(bytes));
}

}  // namespace
}  // namespace watchdog::controller

namespace watchdog::controller::test {

TEST_CASE("profile silence reaches refresh selection and credential alerts") {
    constexpr std::int64_t now = 1'800'000'000'000;
    const FakeClock clock(now);
    struct Case {
        std::string_view name;
        bool marked;
        bool silent;
    };
    for (const auto& scenario : {Case{"audit-team", true, true}, Case{"audit-team", false, false},
                                 Case{"pavlovcik", false, true}}) {
        CAPTURE(scenario.name);
        CAPTURE(scenario.marked);
        const auto id = *core::ProfileId::parse(scenario.name);
        auto account = profile(scenario.name, true, "chatgpt", std::string(64, 'a'),
                               "bbbbbbbbbbbbbbbb", {}, {}, now + 1'000, now - 1'000);
        if (scenario.marked) core::set(*account.as_object(), "silent", true);
        auto run = cycle_run("ok", "connected", {std::move(account)},
                             {validation(scenario.name, "valid", 200)});
        core::set(run.envelope->fields, "poolLineage", core::JsonArray{
            core::JsonObject{{"profile", scenario.name}, {"slot", 1}},
        });
        Observations observations{{vps, observation_for(vps, observe_host(run))}};
        CHECK(observations.at(vps).silent_profile(id) == scenario.silent);

        auto watchdog = state::fresh_state(now);
        FakeState store(watchdog);
        FakeRuntime refresh_runtime;
        CycleLog refresh_log;
        REQUIRE(attempt_proactive_refresh(store, observations, watchdog, refresh_runtime, clock, refresh_log));
        const auto refreshed = refresh_runtime.helper_calls("refresh-profile");
        REQUIRE(refreshed.size() == (scenario.silent ? 0U : 1U));
        if (!refreshed.empty()) CHECK(refreshed.front().profile == id);

        const auto check_alert = [&] {
            auto alert_state = state::fresh_state(now);
            const FakeState alert_store(alert_state, true);
            const auto cooldown = alert_store.notification_cooldown();
            REQUIRE(cooldown);
            FakeRuntime alert_runtime;
            CycleLog alert_log;
            std::uint32_t sent = 0;
            std::uint32_t suppressed = 0;
            report_host_local_credentials(alert_runtime, clock, alert_state, observations, {},
                                          &*cooldown, alert_log, sent, suppressed);
            CHECK(alert_runtime.notify_requests.size() == (scenario.silent ? 0U : 1U));
            CHECK(sent == (scenario.silent ? 0U : 1U));
        };
        REQUIRE(observations.at(vps).pool_lineage.size() == 1);
        check_alert();
        observations.at(vps).pool_lineage.clear();
        observations.at(vps).validations.insert_or_assign(id, ValidationVerdict::invalid("synthetic rejection"));
        check_alert();
    }
}

TEST_CASE("typed unhealthy Rust helper output retains aggregate health separately from trusted facts") {
    const auto run = helper_fixture("expired");
    auto parsed = observe_host(run);
    REQUIRE(parsed.aggregate_ok == false);
    CHECK(parsed.observation.status == core::ProbeStatus::ok);
    REQUIRE(parsed.observation.pool);
    CHECK(parsed.observation.pool->state == PoolState::dead_slot);
    REQUIRE(parsed.observation.credential_policy);
    CHECK(*parsed.observation.credential_policy == "host-local");
    CHECK_FALSE(parsed.observation.profiles.empty());
    auto timed_out = run;
    timed_out.process.timed_out = true;
    CHECK_FALSE(observe_host(timed_out).aggregate_ok.has_value());
    CHECK(observe_host(timed_out).observation.profiles.empty());
}

}  // namespace watchdog::controller::test
