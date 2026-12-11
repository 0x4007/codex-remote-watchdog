#include "fixtures.hpp"
#include "watchdog/state/router.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

using namespace watchdog;
using namespace watchdog::state;
using namespace watchdog::state::tests;
using watchdog::core::HostId;
using watchdog::core::Json;
using watchdog::core::JsonObject;

namespace {

constexpr std::array live_actions{
    RepairAction::host_restart_daemon,
    RepairAction::host_adopt_credential,
    RepairAction::host_recover,
    RepairAction::needs_human,
};

RepairStateFacts facts(std::string reason) {
    return {HostId::vps, std::move(reason), "errored", false, "1.2.3", "1.2.3", "fixture log", "ok", 1};
}

Json answer(std::string_view action, double confidence) {
    return JsonObject{
        {"answers", JsonObject{
            {"repair_action", JsonObject{
                {"choice", action},
                {"confidence", confidence},
                {"probabilities", JsonObject{{std::string(action), confidence}}},
            }},
        }},
    };
}

const std::string& string_field(const Json& value, std::string_view name) {
    const auto* field = value.get(name);
    REQUIRE(field != nullptr);
    REQUIRE(field->as_string() != nullptr);
    return *field->as_string();
}

const Json& question(const Json& request) {
    const auto* questions = request.get("questions");
    REQUIRE(questions != nullptr);
    const auto* repair_action = questions->get("repair_action");
    REQUIRE(repair_action != nullptr);
    return *repair_action;
}

}  // namespace

TEST_CASE("fixed_repair_reasons_never_consume_a_model_answer") {
    CHECK(rule_action("codexPool=dead_slot helper=2") == RepairAction::host_repair_pool);
    CHECK(rule_action("helper_error detail=x") == RepairAction::host_recover);
    CHECK(rule_action("relay=errored consecutiveFailures=3") == RepairAction::host_restart_daemon);
    CHECK(rule_action("catalog_missing_model") == RepairAction::host_ensure_config);
    CHECK_FALSE(rule_action("relay=errored").has_value());

    const auto response = parse(R"({"answers":{"repair_action":{"choice":"needs_human","confidence":1.0}}})");
    const auto decision = resolve_repair(facts("relay=errored consecutiveFailures=3"), &response);
    CHECK(decision.action == RepairAction::host_restart_daemon);
    CHECK(decision.source == RepairDecisionSource::rule);
    CHECK(decision.confidence == 1.0);
}

TEST_CASE("open_case_threshold_defers_low_confidence_and_accepts_confident_choice") {
    const auto low = answer("host_adopt_credential", MODEL_ACTION_CONFIDENCE - 0.01);
    const auto deferred = resolve_repair(facts("relay=errored"), &low);
    CHECK(deferred.action == RepairAction::needs_human);
    CHECK(deferred.source == RepairDecisionSource::defer);

    const auto high = answer("host_adopt_credential", MODEL_ACTION_CONFIDENCE);
    const auto parsed = parse_model_decision(high);
    REQUIRE(parsed.has_value());
    CHECK(parsed->action == RepairAction::host_adopt_credential);
    const auto selected = resolve_repair(facts("relay=errored"), &high);
    CHECK(selected.action == RepairAction::host_adopt_credential);
    CHECK(selected.source == RepairDecisionSource::model);
}

TEST_CASE("malformed_or_out_of_range_model_answers_defer") {
    const std::array cases{
        parse("{}"),
        parse(R"({"answers":{"repair_action":{"choice":"unknown","confidence":0.9}}})"),
        parse(R"({"answers":{"repair_action":{"choice":"host_recover","confidence":-0.1}}})"),
        parse(R"({"answers":{"repair_action":{"choice":"host_recover","confidence":1.2}}})"),
    };
    for (const auto& reply : cases) {
        CHECK_FALSE(parse_model_decision(reply).has_value());
        const auto decision = resolve_repair(facts("relay=errored"), &reply);
        CHECK(decision.action == RepairAction::needs_human);
        CHECK(decision.source == RepairDecisionSource::defer);
    }
}

TEST_CASE("repair_decision_fixture_matches_the_rule_boundary") {
    const auto fixture = parse(read_file(fixture_path("repair-decision-cases.json")));
    const auto* raw_cases = fixture.get("cases");
    REQUIRE(raw_cases != nullptr);
    const auto* cases = raw_cases->as_array();
    REQUIRE(cases != nullptr);
    CHECK(cases->size() >= 40);
    std::size_t model_cases = 0;
    for (const auto& item : *cases) {
        CAPTURE(string_field(item, "id"));
        const auto& reason = string_field(item, "reason");
        const auto expected = parse_repair_action(string_field(item, "expected"));
        REQUIRE(expected.has_value());
        CHECK(std::ranges::find(REPAIR_ACTIONS, *expected) != REPAIR_ACTIONS.end());
        const auto& kind = string_field(item, "kind");
        if (kind == "fixed_rule") {
            CHECK(rule_action(reason) == expected);
        } else {
            REQUIRE(kind == "model");
            CHECK(reason == "relay=errored");
            CHECK_FALSE(rule_action(reason).has_value());
            CHECK(std::ranges::find(live_actions, *expected) != live_actions.end());
            ++model_cases;
        }
    }
    CHECK(model_cases >= 40);
    const auto request = build_request(facts("relay=errored"));
    CHECK(string_field(request, "model") == REPAIR_DECISION_MODEL);
}

TEST_CASE("repair_decision_route_is_the_ubiquity_gateway_decisions_surface") {
    CHECK(GATEWAY_DECISION_ENDPOINT == "https://ai.ubq.fi/v1/decisions");
    CHECK(REPAIR_DECISION_MODEL == "~liquid/d1-ultra-latest");
    CHECK(REPAIR_DECISION_RESOLVED_MODEL == "liquid/d1.3-ultra-20261130");
    CHECK(GATEWAY_DECISION_ENDPOINT.find("openrouter.ai") == std::string_view::npos);
}

TEST_CASE("model_request_is_typed_and_carries_no_credentials") {
    const auto request = build_request(facts("relay=errored"));
    CHECK(string_field(request, "model") == "~liquid/d1-ultra-latest");
    CHECK(string_field(question(request), "type") == "choice");
    const auto* criteria = question(request).get("criteria");
    REQUIRE(criteria != nullptr);
    REQUIRE(criteria->as_object() != nullptr);
    CHECK(criteria->as_object()->size() == 4);
    for (const auto action : {"host_restart_daemon", "host_adopt_credential", "host_recover", "needs_human"}) {
        CAPTURE(action);
        CHECK(criteria->get(action) != nullptr);
    }
    CHECK(criteria->get("host_repair_pool") == nullptr);
    CHECK(criteria->get("host_ensure_config") == nullptr);
    const auto text = core::serialize_json(request);
    CHECK(text.find("access_token") == std::string::npos);
    CHECK(text.find("refresh_token") == std::string::npos);
}

TEST_CASE("system_one_request_keeps_the_exact_typed_shape") {
    const RepairStateFacts fixture{HostId::vps, "relay=errored", "errored", std::nullopt, std::nullopt,
                                   std::nullopt, "tail", std::nullopt, 2};
    const auto body = build_request(fixture);
    CHECK(string_field(body, "model") == "~liquid/d1-ultra-latest");
    CHECK(string_field(body, "state").find("Host: vps") != std::string::npos);
    CHECK(string_field(body, "state").find("daemon log tail: tail") != std::string::npos);
    CHECK(string_field(question(body), "type") == "choice");
    const auto* criteria = question(body).get("criteria");
    REQUIRE(criteria != nullptr);
    CHECK(criteria->get("needs_human") != nullptr);
    CHECK(core::serialize_json(body).find("refresh_token") == std::string::npos);
}

TEST_CASE("repair_decision_wire_fields_roundtrip_with_known_probabilities") {
    const auto reply = parse(R"({"answers":{"repair_action":{"choice":"host_restart_daemon","confidence":0.6,
        "probabilities":{"needs_human":0.4,"host_restart_daemon":0.6,"host_recover":null,"unknown":0.1}}}})");
    const auto decoded = parse_model_decision(reply);
    REQUIRE(decoded.has_value());
    CHECK(decoded->probabilities.size() == 2);
    CHECK(decoded->probabilities.at("needs_human") == 0.4);
    CHECK(decoded->probabilities.at("host_restart_daemon") == 0.6);
    const auto reloaded = repair_decision_from_json(to_json(*decoded));
    REQUIRE(reloaded.has_value());
    CHECK(*reloaded == *decoded);
}
