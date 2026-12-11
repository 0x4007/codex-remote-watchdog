#include <doctest.h>

#include "watchdog/gateway/gateway.hpp"

#include <array>
#include <fstream>
#include <iterator>
#include <set>
#include <string>

using namespace watchdog::gateway;
using watchdog::core::Json;
using watchdog::core::JsonArray;
using watchdog::core::JsonObject;
using watchdog::core::parse_json;

namespace {

const Json& field(const Json& object, std::string_view key) {
    const auto* value = object.get(key);
    REQUIRE_MESSAGE(value, "missing field ", key);
    return *value;
}

const std::string& string_field(const Json& object, std::string_view key) {
    const auto* value = field(object, key).as_string();
    REQUIRE_MESSAGE(value, "expected string ", key);
    return *value;
}

GatewayAccountHealth joined_health(std::string_view source_state, Json failure_status,
                                  Json owner, std::string identity_account) {
    const std::string cohort(64, 'c');
    const Json upstream = JsonObject{{"auth", JsonObject{
        {"account_count", 1},
        {"accounts", JsonArray{JsonObject{{"slot", 1}, {"native_owner_codex_home", std::move(owner)}}}},
    }}};
    const Json capacity = JsonObject{{"cache_state", "live"}, {"sources", JsonArray{JsonObject{
        {"source", "codex"}, {"slot", 1}, {"state", source_state},
        {"failure_status", std::move(failure_status)}, {"account_cohort_id", cohort},
    }}}};
    const Json identities = JsonObject{{"data", JsonArray{JsonObject{
        {"slot", 1}, {"account_id_hash", std::move(identity_account)}, {"account_cohort_id", cohort},
    }}}};
    return read_gateway_account_health(to_json(parse_gateway_account_health(upstream, capacity, identities,
                                                                            1'800'000'000'000)));
}

}  // namespace

TEST_CASE("h_owned_baseline_cases_match_the_authoritative_typescript_values") {
    std::ifstream input(WATCHDOG_GATEWAY_BASELINE, std::ios::binary);
    REQUIRE(input.is_open());
    const std::string bytes{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    const auto corpus = parse_json(bytes);
    REQUIRE(corpus.has_value());
    const auto* cases = field(*corpus, "cases").as_array();
    REQUIRE(cases);
    std::set<std::string> checked;
    for (const auto& entry : *cases) {
        const auto& operation = string_field(entry, "operation");
        const auto& id = string_field(entry, "id");
        const auto& args = field(entry, "input");
        const auto& expected = field(entry, "expected");
        Json actual;
        if (operation == "parseGatewayPoolFacts") {
            actual = to_json(parse_gateway_pool_facts(field(args, "value")));
        } else if (operation == "parseGatewayAccountHealth+diagnoseGatewayAuth") {
            const auto now_ms = field(args, "nowMs").as_i64();
            REQUIRE(now_ms.has_value());
            const auto health = parse_gateway_account_health(
                field(args, "upstream"), field(args, "capacity"), field(args, "identities"), *now_ms);
            const auto* entries = field(args, "nativeAuth").as_array();
            REQUIRE(entries);
            std::vector<GatewayNativeAuth> native;
            for (const auto& item : *entries) {
                const auto* hash = field(item, "accountIdHash").as_string();
                const auto valid = field(item, "valid").as_bool();
                const auto is_native = field(item, "native").as_bool();
                REQUIRE(valid.has_value());
                REQUIRE(is_native.has_value());
                native.push_back({hash ? std::optional(*hash) : std::nullopt, *valid, *is_native});
            }
            actual = JsonObject{
                {"health", to_json(health)},
                {"diagnosis", to_json(diagnose_gateway_auth(&health, native))},
            };
        } else if (operation == "evaluateVpsGateway") {
            const auto listener = parse_gateway_listener_state(string_field(args, "listener"));
            actual = to_json(evaluate_vps_gateway(listener.value_or(GatewayListenerState::unknown), {}));
        } else {
            continue;
        }
        CHECK_MESSAGE(actual == expected, "case ", id);
        checked.insert(id);
    }
    for (const auto* required : {"pool.healthy", "pool.expired", "pool.empty", "pool.unknown",
            "gateway.native-drift", "gateway.independent", "gateway.stale",
            "gateway.cohort-mismatch", "gateway.unreachable"}) {
        CHECK_MESSAGE(checked.contains(required), "missing ", required);
    }
}

TEST_CASE("gateway_genuine_positive_joins_prove_drift_healthy_independent_and_bound_owner") {
    const std::string account(64, 'a');
    const std::array native{GatewayNativeAuth{account.substr(0, 16), true, true}};
    const auto drift_health = joined_health("unavailable", 401, nullptr, account);
    const auto drift = diagnose_gateway_auth(&drift_health, native);
    CHECK(drift.state == GatewayAuthDiagnosisState::auth_drift);
    CHECK(drift.failed_slots == std::vector<std::uint64_t>{1});
    CHECK(drift.drift_slots == std::vector<std::uint64_t>{1});

    const auto independent = joined_health("available", nullptr, nullptr, std::string(64, 'b'));
    CHECK(independent.state == GatewayAccountHealthState::ok);
    CHECK(diagnose_gateway_auth(&independent, native).state == GatewayAuthDiagnosisState::ok);

    const auto bound = joined_health("available", nullptr, "/home/codex/.codex", account);
    REQUIRE(bound.slots.size() == 1);
    CHECK(bound.slots[0].native_owner_codex_home == "/home/codex/.codex");
    CHECK(diagnose_gateway_auth(&bound, {}).state == GatewayAuthDiagnosisState::ok);
}

TEST_CASE("persisted_capacity_is_fresh_only_with_matching_source_observation") {
    const std::string cohort(64, 'c');
    const std::string account(64, 'a');
    const Json upstream = JsonObject{{"auth", JsonObject{
        {"account_count", 1},
        {"accounts", JsonArray{JsonObject{{"slot", 1}, {"native_owner_codex_home", nullptr}}}},
    }}};
    const Json identities = JsonObject{{"data", JsonArray{JsonObject{
        {"slot", 1}, {"account_id_hash", account}, {"account_cohort_id", cohort},
    }}}};
    const auto observed = [&](Json source_observed) {
        const Json capacity = JsonObject{
            {"cache_state", "persisted"}, {"snapshot_at_ms", 1'999'000}, {"stale_after_ms", 1'800'000},
            {"sources", JsonArray{JsonObject{{"source", "codex"}, {"slot", 1}, {"state", "available"},
                {"failure_status", nullptr}, {"account_cohort_id", cohort}, {"snapshot_at_ms", 1'999'000},
                {"source_observed_at_ms", std::move(source_observed)}}}},
        };
        return parse_gateway_account_health(upstream, capacity, identities, 2'000'000).state;
    };
    CHECK(observed(1'999'000) == GatewayAccountHealthState::ok);
    CHECK(observed(nullptr) == GatewayAccountHealthState::unknown);
}
