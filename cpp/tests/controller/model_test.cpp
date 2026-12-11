#include "doctest.h"
#include "fixtures.hpp"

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
