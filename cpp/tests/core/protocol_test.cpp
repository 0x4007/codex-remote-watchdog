#include <doctest.h>

#include "watchdog/core/protocol.hpp"
#include "watchdog/core/runtime.hpp"

#include <limits>
#include <string>
#include <string_view>
#include <utility>

namespace {

using namespace watchdog::core;

Json json_fixture(std::string_view text) {
    auto parsed = parse_json(text);
    REQUIRE(parsed.has_value());
    return std::move(*parsed);
}

HelperEnvelope canary_envelope() {
    return {
        "UNKNOWN_OP_CANARY", true, "DETAIL_CANARY",
        {
            {"FIELD_KEY_CANARY", "FIELD_VALUE_CANARY"},
            {"access_token", "ACCESS_CANARY"},
            {"array", JsonArray{"ARRAY_VALUE_CANARY", JsonObject{{"inside", "NESTED_VALUE_CANARY"}}}},
            {"explicitNull", nullptr},
            {"nested", JsonObject{{"deep", "NESTED_CANARY"}, {"items", JsonArray{"ARRAY_CANARY"}}}},
            {"refresh_token", "REFRESH_CANARY"},
        },
    };
}

ProbeReport fixture_probe() {
    ProbeReport report{};
    report.status = ProbeStatus::ok;
    report.socket_present = true;
    report.codex_path = "/fixture/codex";
    report.codex_version = "0.163.0";
    report.app_server_version = "0.163.0";
    report.initialize_ms = 4;
    return report;
}

const Json& member(const Json& value, std::string_view key) {
    const auto* item = value.get(key);
    REQUIRE(item);
    return *item;
}

}  // namespace

TEST_CASE("helper_envelope_debug_redacts_all_values_unknown_keys_and_operations") {
    const auto envelope = canary_envelope();
    const auto ordinary = debug_string(envelope);
    const auto pretty = debug_string(envelope, DebugFormat::pretty);
    for (const auto* output : {&ordinary, &pretty}) {
        for (const auto* canary : {
                 "UNKNOWN_OP_CANARY", "DETAIL_CANARY", "FIELD_KEY_CANARY", "FIELD_VALUE_CANARY",
                 "ACCESS_CANARY", "REFRESH_CANARY", "NESTED_CANARY", "ARRAY_CANARY",
                 "ARRAY_VALUE_CANARY", "NESTED_VALUE_CANARY",
             }) {
            CHECK(output->find(canary) == std::string::npos);
        }
        CHECK(output->find("<unrecognized>") != std::string::npos);
        CHECK(output->find("detail_present") != std::string::npos);
        CHECK(output->find("field_count") != std::string::npos);
    }
}

TEST_CASE("helper_envelope_debug_keeps_only_recognized_operation_and_safe_counts") {
    const HelperEnvelope envelope{"cycle", false, "DETAIL_CANARY", {{"canary", "VALUE_CANARY"}}};
    const auto ordinary = debug_string(envelope);
    CHECK(ordinary.find("cycle") != std::string::npos);
    CHECK(ordinary.find("ok: Some(false)") != std::string::npos);
    CHECK(ordinary.find("detail_present: true") != std::string::npos);
    CHECK(ordinary.find("field_count: 1") != std::string::npos);
    CHECK(ordinary.find("DETAIL_CANARY") == std::string::npos);
    CHECK(ordinary.find("VALUE_CANARY") == std::string::npos);
}

TEST_CASE("helper_envelope_serialization_remains_the_exact_wire_shape") {
    const auto envelope = canary_envelope();
    const auto value = to_json(envelope);
    CHECK(static_cast<bool>(member(value, "op") == Json("UNKNOWN_OP_CANARY")));
    CHECK(member(value, "ok") == Json(true));
    CHECK(static_cast<bool>(member(value, "detail") == Json("DETAIL_CANARY")));
    CHECK(static_cast<bool>(member(value, "access_token") == Json("ACCESS_CANARY")));
    CHECK(static_cast<bool>(member(value, "refresh_token") == Json("REFRESH_CANARY")));
    CHECK(static_cast<bool>(member(member(value, "nested"), "deep") == Json("NESTED_CANARY")));
    const auto* array = member(value, "array").as_array();
    REQUIRE(array);
    REQUIRE_FALSE(array->empty());
    CHECK(static_cast<bool>(array->front() == Json("ARRAY_VALUE_CANARY")));
    CHECK(member(value, "explicitNull").is_null());

    const auto decoded = helper_envelope_from_json(json_fixture(serialize_json(value)));
    REQUIRE(decoded.has_value());
    CHECK(*decoded == envelope);
    CHECK(to_json(*decoded) == value);
    const auto empty = helper_envelope_from_json(JsonObject{});
    REQUIRE(empty.has_value());
    CHECK(serialize_json(to_json(*empty)) == R"({"op":null})");
}

TEST_CASE("probe_wire_fields_keep_null_optional_and_unknown_values") {
    ProbeReport report{};
    report.status = ProbeStatus::daemon_down;
    report.extra = {{"futureMetric", 9}};
    const auto value = to_json(report);
    CHECK(member(value, "status") == Json("daemon_down"));
    CHECK(member(value, "codexPath").is_null());
    CHECK(value.get("managedCodexVersion") == nullptr);
    CHECK(value.get("daemonCredential") == nullptr);
    CHECK(value.get("catalog") == nullptr);
    CHECK(member(value, "futureMetric") == Json(9));

    const auto decoded = probe_report_from_json(value);
    REQUIRE(decoded.has_value());
    CHECK(*decoded == report);
    CHECK(classify_probe(ProbeInput{255, false, report}) == ProbeStatus::unreachable);
    CHECK(classify_probe(ProbeInput{std::nullopt, true, report}) == ProbeStatus::timeout);
    CHECK(classify_probe(ProbeInput{255, true, report}) == ProbeStatus::timeout);
    CHECK(classify_probe(ProbeInput{0, false, std::nullopt}) == ProbeStatus::helper_error);
    CHECK(classify_probe(ProbeInput{2, false, report}) == ProbeStatus::daemon_down);
    CHECK_FALSE(report.is_success());
    CHECK(is_graceful_skip(ProbeStatus::unreachable));
    CHECK(is_graceful_skip(ProbeStatus::timeout));
    CHECK(is_graceful_skip(ProbeStatus::daemon_down));
    CHECK(is_graceful_skip(ProbeStatus::codex_missing));
    CHECK_FALSE(is_graceful_skip(ProbeStatus::ok));
    CHECK_FALSE(is_graceful_skip(ProbeStatus::framing_error));
    CHECK_FALSE(is_graceful_skip(ProbeStatus::rpc_error));
    CHECK_FALSE(is_graceful_skip(ProbeStatus::helper_error));
}

TEST_CASE("usage_profile_uses_the_frozen_wire_token") {
    const auto pavlovcik = ProfileId::parse("pavlovcik");
    REQUIRE(pavlovcik.has_value());
    const UsageValidation validation{
        *pavlovcik, ValidationClass::unknown, std::nullopt, "deferred", {},
    };
    const auto value = to_json(validation);
    CHECK(member(value, "profile") == Json("pavlovcik"));
    CHECK(member(value, "class") == Json("unknown"));
    CHECK(member(value, "httpStatus").is_null());
    const auto decoded = usage_validation_from_json(value);
    REQUIRE(decoded.has_value());
    CHECK(*decoded == validation);

    const auto status = codex_version_status("1.2.3", "1.2.4");
    CHECK(status.skew == true);
    CHECK_FALSE(status.restart);
    REQUIRE(status.informational.has_value());
    CHECK(*status.informational == "codex CLI 1.2.3 and app-server 1.2.4 differ; informational only, "
          "the managed Codex update path follows its independently selected daemon package");
    const auto status_roundtrip = codex_version_status_from_json(to_json(status));
    REQUIRE(status_roundtrip.has_value());
    CHECK(*status_roundtrip == status);

    CHECK(codex_version_status("1.2.3", "1.2.3").skew == false);
    CHECK_FALSE(codex_version_status("1.2.3", std::nullopt).skew.has_value());
    CHECK_FALSE(codex_version_status(std::nullopt, "1.2.3").restart);

    const auto dynamic = usage_validation_from_json(json_fixture(R"({"profile":"team","class":"valid"})"));
    REQUIRE(dynamic.has_value());
    CHECK(dynamic->profile.value() == "team");
}

TEST_CASE("tri_state_probe_options_preserve_absent_null_and_value") {
    const auto absent = to_json(fixture_probe());
    for (const auto* key : {"managedCodexVersion", "daemonCredential", "catalog"}) {
        CHECK(absent.get(key) == nullptr);
    }
    const auto without = probe_report_from_json(absent);
    REQUIRE(without.has_value());
    CHECK_FALSE(without->managed_codex_version.has_value());
    CHECK_FALSE(without->daemon_credential.has_value());
    CHECK_FALSE(without->catalog.has_value());

    auto explicit_null = to_json(fixture_probe());
    for (const auto* key : {"managedCodexVersion", "daemonCredential", "catalog"}) {
        set(*explicit_null.as_object(), key, nullptr);
    }
    const auto nulls = probe_report_from_json(explicit_null);
    REQUIRE(nulls.has_value());
    CHECK(nulls->managed_codex_version == PresentOption<std::string>(std::in_place, std::nullopt));
    CHECK(nulls->daemon_credential == PresentOption<DaemonCredentialReport>(std::in_place, std::nullopt));
    CHECK(nulls->catalog == PresentOption<CatalogReport>(std::in_place, std::nullopt));
    const auto null_roundtrip = to_json(*nulls);
    for (const auto* key : {"managedCodexVersion", "daemonCredential", "catalog"}) {
        CHECK(member(null_roundtrip, key).is_null());
    }

    auto explicit_value = to_json(fixture_probe());
    set(*explicit_value.as_object(), "managedCodexVersion", "0.162.1");
    set(*explicit_value.as_object(), "daemonCredential", json_fixture(
        R"({"daemonStartedMs":10,"credentialMtimeMs":20,"stale":false})"));
    set(*explicit_value.as_object(), "catalog", json_fixture(R"({
        "status":"catalog_missing_model","activeProvider":"uos","configuredModel":"fixture",
        "configuredModelPresent":true,"modelCount":1,"providerCatalogUrlSet":true,
        "providerCatalogUrlIsGateway":true,"apiKeyModelDiscovery":true,"detail":null
    })"));
    const auto with = probe_report_from_json(explicit_value);
    REQUIRE(with.has_value());
    CHECK(with->managed_codex_version == PresentOption<std::string>(std::in_place, "0.162.1"));
    REQUIRE(with->daemon_credential.has_value());
    REQUIRE(with->daemon_credential->has_value());
    CHECK_FALSE(with->daemon_credential->value().stale);
    REQUIRE(with->catalog.has_value());
    REQUIRE(with->catalog->has_value());
    CHECK(with->catalog->value().model_count == 1);

    const auto roundtrip = to_json(*with);
    CHECK(member(roundtrip, "managedCodexVersion") == Json("0.162.1"));
    CHECK(member(member(roundtrip, "daemonCredential"), "daemonStartedMs") == Json(10));
    CHECK(member(member(roundtrip, "catalog"), "activeProvider") == Json("uos"));
}

TEST_CASE("probe_facts_preserve_synthetic_read_only_observation_values") {
    const auto report = probe_report_from_json(json_fixture(R"({
        "status":"ok","socketPresent":true,"appServerVersion":"1.2.3","managedCodexVersion":"1.2.3",
        "catalog":{"status":"ok"},"remoteControl":{"status":"connected"},
        "account":{"planType":"plus"},"rateLimits":{"primaryUsedPercent":12.5},
        "threads":{"total":2,"active":1}
    })"));
    REQUIRE(report.has_value());
    CHECK(report->is_success());
    CHECK(report->status == ProbeStatus::ok);
    CHECK(report->app_server_version == "1.2.3");
    REQUIRE(report->managed_codex_version.has_value());
    CHECK(*report->managed_codex_version == "1.2.3");
    REQUIRE(report->catalog.has_value());
    REQUIRE(report->catalog->has_value());
    CHECK(report->catalog->value().status == CatalogStatus::ok);
    REQUIRE(report->remote_control.has_value());
    CHECK(report->remote_control->status == "connected");
    REQUIRE(report->account.has_value());
    CHECK(report->account->plan_type == "plus");
    REQUIRE(report->rate_limits.has_value());
    CHECK(report->rate_limits->primary_used_percent == 12.5);
    REQUIRE(report->threads.has_value());
    CHECK(report->threads->total == 2);
    CHECK(report->threads->active == 1);

    const auto unknown = probe_report_from_json(json_fixture(R"({
        "status":"helper_error","socketPresent":false,
        "detail":"control socket state unknown","socketState":"unknown"
    })"));
    REQUIRE(unknown.has_value());
    CHECK(unknown->status == ProbeStatus::helper_error);
    CHECK_FALSE(unknown->socket_present);
    CHECK(unknown->detail == "control socket state unknown");
    const auto* socket_state = find(unknown->extra, "socketState");
    REQUIRE(socket_state);
    CHECK(*socket_state == Json("unknown"));
}

TEST_CASE("known wire fields keep typed data errors while unknown values stay generic") {
    const auto duplicate = helper_envelope_from_json(json_fixture(R"({"op":null,"op":"cycle"})"));
    REQUIRE_FALSE(duplicate.has_value());
    CHECK(duplicate.error() == (ProtocolError{ProtocolErrorKind::duplicate_field, "op"}));
    const auto absent = probe_report_from_json(json_fixture(R"({"status":"ok"})"));
    REQUIRE_FALSE(absent.has_value());
    CHECK(absent.error() == (ProtocolError{ProtocolErrorKind::missing_field, "socketPresent"}));
    const auto bad_status = probe_report_from_json(json_fixture(R"({"status":"new","socketPresent":true})"));
    REQUIRE_FALSE(bad_status.has_value());
    CHECK(bad_status.error() == (ProtocolError{ProtocolErrorKind::invalid_field, "status"}));
    const auto extra = helper_envelope_from_json(json_fixture(R"({"unknown":1,"unknown":2})"));
    REQUIRE(extra.has_value());
    CHECK(serialize_json(to_json(*extra)) == R"({"op":null,"unknown":2})");
    CHECK_FALSE(usage_validation_from_json(json_fixture(
        R"({"profile":"primary","class":"valid","httpStatus":65536})")).has_value());
}

TEST_CASE("flattened wire fields compare as maps independently of their raw member order") {
    ProbeReport report = fixture_probe();
    report.extra = {
        {"z", 1},
        {"a", JsonObject{{"second", nullptr}, {"first", false}}},
        {"z", 2},
    };
    report.remote_control = RemoteControlFacts{
        "connected", std::nullopt, {{"futureZ", true}, {"futureA", false}},
    };
    const auto raw = serialize_json(Json(report.extra));
    CHECK(raw == R"json({"z":1,"a":{"second":null,"first":false},"z":2})json");
    const auto decoded = probe_report_from_json(json_fixture(serialize_json(to_json(report))));
    REQUIRE(decoded.has_value());
    CHECK(*decoded == report);
    CHECK(decoded->extra.size() == 2);
    CHECK(decoded->extra.front().first == "a");
    CHECK(decoded->extra.back().second == Json(2));

    auto different = report;
    set(different.extra, "z", 3);
    CHECK_FALSE(*decoded == different);
}

TEST_CASE("notification_and_repair_facts_wire_values_round_trip") {
    const NotifyRequest request{"fixture", "warning", "body", NotifyPriority::high, {"warning", "codex"}};
    const auto decoded_request = notify_request_from_json(to_json(request));
    REQUIRE(decoded_request.has_value());
    CHECK(*decoded_request == request);
    CHECK(as_str(NotifyPriority::default_priority) == "default");
    CHECK(as_str(NotifyPriority::urgent) == "urgent");
    CHECK_FALSE(notify_request_from_json(json_fixture(R"({
        "issueKey":"fixture","title":"warning","message":"body","priority":"high","tags":[1]
    })")).has_value());

    const RepairStateFacts facts{HostId::vps, "relay=errored", "errored", false,
                                std::nullopt, "1.2.3", std::nullopt, "ok", 1};
    const auto decoded_facts = repair_state_facts_from_json(to_json(facts));
    REQUIRE(decoded_facts.has_value());
    CHECK(*decoded_facts == facts);
    CHECK_FALSE(repair_state_facts_from_json(json_fixture(
        R"({"host":"pi","reason":"fixture","recoveryAttempts":0})")).has_value());
}

TEST_CASE("json_retains_64_bit_integers_order_unknowns_and_valid_text") {
    const auto input = json_fixture(R"({"z":18446744073709551615,"a":[-9223372036854775808,"\u0000\u00e9"],"z":5})");
    CHECK(member(input, "z").as_u64() == 5);
    REQUIRE(input.as_object());
    REQUIRE(input.as_object()->size() == 3);
    CHECK(input.as_object()->front().second.as_u64() == std::numeric_limits<std::uint64_t>::max());
    CHECK_FALSE(input.as_object()->front().second.as_i64().has_value());
    const auto* array = member(input, "a").as_array();
    REQUIRE(array);
    CHECK((*array)[0].as_i64() == std::numeric_limits<std::int64_t>::min());
    CHECK_FALSE((*array)[0].as_u64().has_value());
    CHECK(serialize_json(sorted_json(input)) == "{\"a\":[-9223372036854775808,\"\\u0000\xc3\xa9\"],\"z\":5}");
    CHECK(input == sorted_json(input));
    CHECK_FALSE(parse_json(R"({} {})").has_value());
    CHECK_FALSE(parse_json(R"({"x":1,})").has_value());
    CHECK_FALSE(parse_json(R"([1.])").has_value());
    CHECK_FALSE(parse_json(R"([001])").has_value());
    CHECK_FALSE(parse_json(R"("\ud800")").has_value());
    CHECK_FALSE(parse_json("\xef\xbb\xbf{}").has_value());
    const auto malformed = parse_json("\"\xff\"");
    REQUIRE_FALSE(malformed.has_value());
    CHECK(malformed.error() == JsonError::invalid_utf8);
    const auto overdepth = parse_json(std::string(128, '[') + "0" + std::string(128, ']'));
    REQUIRE_FALSE(overdepth.has_value());
    CHECK(overdepth.error() == JsonError::too_deep);
}
