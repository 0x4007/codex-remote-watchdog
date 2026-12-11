#include <doctest.h>

#include "watchdog/state/router.hpp"
#include "watchdog/state/state.hpp"

#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

namespace {
using namespace watchdog;

std::string golden(const char* name) {
    std::ifstream file(std::filesystem::path(WATCHDOG_STATE_FIXTURES) / name, std::ios::binary);
    REQUIRE(file.is_open());
    return {std::istreambuf_iterator<char>(file), {}};
}

TEST_CASE("schema 1 serialized bytes match the Rust state writer") {
    auto snapshot = state::fresh_state(1'800'000'000'000);
    snapshot.hosts.mac.installed_version = "1.2.3";
    snapshot.hosts.vps.gateway_outage_alerted = false;
    snapshot.hosts.vps.consecutive_unobservable_failures = 2;
    core::set(snapshot.hosts.mac.extra, "nextMetric", core::JsonObject{{"z", true}, {"a", nullptr}});
    snapshot.refresh_attempts["pi:primary"] = 42;
    core::set(snapshot.extra, "futureRoot", core::JsonArray{"fixture", true});
    state::record_repair_attempt(snapshot, core::HostId::vps, state::FixedRepairFault::relay_errored,
                                 1000, "vps", "deferred");
    CHECK(core::serialize_json(state::to_json(snapshot), core::JsonFormat::pretty)
          == golden("state-schema1.json"));
}

TEST_CASE("decision request and provider failure alert match the Rust payload bytes") {
    const core::RepairStateFacts facts{
        core::HostId::vps, "relay=errored", "errored", false, "1.2.3", "1.2.3", "fixture log", "ok", 1};
    CHECK(core::serialize_json(state::build_request(facts), core::JsonFormat::pretty)
          == golden("decision-request.json"));

    const state::GatewayDecisionFailure failure{state::GatewayDecisionFailureKind::http_error, 402, true};
    const auto alert = state::build_gateway_decision_failure_alert(core::HostId::mac, failure,
                                                                  1'800'000'000'000);
    CHECK(core::serialize_json(core::to_json(alert), core::JsonFormat::pretty)
          == golden("failed-decision-alert.json"));
}
}  // namespace
