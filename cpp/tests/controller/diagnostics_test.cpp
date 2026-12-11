#include "diagnostics.hpp"
#include "fixtures.hpp"

#include <doctest.h>

#include <array>
#include <fstream>
#include <iterator>
#include <limits>
#include <string>
#include <string_view>
#include <utility>

namespace watchdog::controller::test {
namespace {

using core::HelperEnvelope;
using core::HelperRun;
using core::Json;
using core::JsonArray;
using core::JsonObject;
using core::ProbeStatus;
using core::RuntimeError;
using namespace std::string_view_literals;

constexpr std::string_view SENTINEL = "SECRET_SENTINEL_NEVER_SERIALIZE";

HelperRun process_run(std::optional<std::int32_t> code, std::string_view output,
                      std::string_view errors, bool timed_out, bool stdout_truncated) {
    return HelperRun{
        .process = {
            .code = code,
            .timed_out = timed_out,
            .stdout_bytes = bytes(output),
            .stderr_bytes = bytes(errors),
            .stdout_truncated = stdout_truncated,
            .stderr_truncated = false,
            .duration_ms = 1,
        },
        .envelope = std::nullopt,
    };
}

HelperRun diagnostic_envelope_run(std::optional<std::string_view> op, std::optional<bool> ok,
                                  std::optional<std::string_view> detail, JsonObject fields,
                                  std::string_view output = {}, std::string_view errors = {},
                                  bool timed_out = false, bool stdout_truncated = false) {
    auto result = process_run(0, output, errors, timed_out, stdout_truncated);
    result.envelope = HelperEnvelope{
        .op = op ? std::optional<std::string>(*op) : std::nullopt,
        .ok = ok,
        .detail = detail ? std::optional<std::string>(*detail) : std::nullopt,
        .fields = std::move(fields),
    };
    return result;
}

Json record_json(core::ExecutionTarget target, const RunResult& result) {
    const auto observation = result
        ? observation_for(target, observe_host(*result))
        : failed_observation(target, status_for_runtime_error(result.error()));
    return diagnostics::to_json(diagnostics::record(target, 1000, 1001, result, observation));
}

const Json& field(const Json& value, std::string_view key) {
    const auto* item = value.get(key);
    REQUIRE(item);
    return *item;
}

Json report(std::string_view status) {
    return JsonObject{{"status", status}, {"socketPresent", true}};
}

Json pool(std::string_view state, std::string_view auth) {
    return JsonObject{
        {"state", state},
        {"authHealth", JsonObject{
            {"state", auth},
            {"slots", JsonArray{JsonObject{
                {"slot", 1},
                {"state", "available"},
                {"nativeOwnerKnown", true},
            }}},
        }},
    };
}

std::string broker_diagnostic(std::string_view phase, std::string_view cause,
                              std::string_view error) {
    return "watchdog-broker-diagnostic " + core::serialize_json(JsonObject{
        {"schema", 1}, {"phase", phase}, {"cause", cause}, {"error", error},
    }) + "\n";
}

TEST_CASE("runtime_and_process_failures_have_distinct_safe_categories") {
    const auto denied = record_json(vps, RuntimeError::denied);
    CHECK(field(denied, "status") == Json("helper_error"));
    CHECK(field(denied, "runtimeError") == Json("denied"));
    CHECK(field(denied, "envelope") == Json("absent"));

    const auto deadline = record_json(vps, RuntimeError::deadline);
    CHECK(field(deadline, "status") == Json("timeout"));
    CHECK(field(deadline, "runtimeError") == Json("deadline"));

    const auto exit78 = record_json(vps, process_run(
        78, {}, "platform=unresolved stage=prepare " + std::string(SENTINEL) + "\n", false, false));
    CHECK(field(exit78, "status") == Json("helper_error"));
    CHECK(field(exit78, "processCode") == Json(78));
    CHECK(field(exit78, "stage") == Json("prepare"));
    CHECK(core::serialize_json(exit78).find(SENTINEL) == std::string::npos);

    const auto exit255 = record_json(vps, process_run(255, {}, {}, false, false));
    CHECK(field(exit255, "status") == Json("unreachable"));
    CHECK(field(exit255, "processCode") == Json(255));

    const auto timed_out = record_json(vps, process_run(0, {}, {}, true, false));
    CHECK(field(timed_out, "status") == Json("helper_error"));
    CHECK(field(timed_out, "timedOut") == Json(true));
    CHECK(field(timed_out, "envelope") == Json("truncated"));
}

TEST_CASE("envelope_and_health_classes_remain_distinct") {
    const auto malformed = record_json(vps, process_run(
        0, "not-json " + std::string(SENTINEL), {}, false, false));
    CHECK(field(malformed, "status") == Json("helper_error"));
    CHECK(field(malformed, "envelope") == Json("malformed"));

    const auto truncated = record_json(vps, process_run(0, {}, {}, false, true));
    CHECK(field(truncated, "status") == Json("helper_error"));
    CHECK(field(truncated, "envelope") == Json("truncated"));

    const auto wrong_op = record_json(vps, diagnostic_envelope_run(
        "inspect", true, std::nullopt, {{"protocolVersion", 1}, {"report", report("ok")}}));
    CHECK(field(wrong_op, "status") == Json("helper_error"));
    CHECK(field(wrong_op, "op") == Json("inspect"));
    CHECK(field(wrong_op, "opMatch") == Json("mismatch"));
    CHECK(field(wrong_op, "protocolMatch") == Json("match"));

    const auto wrong_protocol = record_json(vps, diagnostic_envelope_run(
        "cycle", true, std::nullopt, {{"protocolVersion", 2}, {"report", report("ok")}}));
    CHECK(field(wrong_protocol, "status") == Json("helper_error"));
    CHECK(field(wrong_protocol, "protocolMatch") == Json("mismatch"));

    const auto pool_failed = record_json(vps, diagnostic_envelope_run(
        "cycle", false, std::nullopt, {
            {"protocolVersion", 1}, {"report", report("ok")}, {"pool", pool("dead_slot", "ok")},
        }));
    CHECK(field(pool_failed, "status") == Json("ok"));
    CHECK(field(pool_failed, "report") == Json("ok"));
    CHECK(field(pool_failed, "pool") == Json("dead_slot"));
    CHECK(field(pool_failed, "authHealth") == Json("ok"));

    const auto daemon_failed = record_json(vps, diagnostic_envelope_run(
        "cycle", false, std::nullopt, {{"protocolVersion", 1}, {"report", report("daemon_down")}}));
    CHECK(field(daemon_failed, "status") == Json("daemon_down"));
    CHECK(field(daemon_failed, "report") == Json("daemon_down"));

    const auto all_ok = record_json(vps, diagnostic_envelope_run(
        "cycle", true, std::nullopt, {
            {"protocolVersion", 1}, {"report", report("ok")}, {"pool", pool("ok", "ok")},
        }));
    CHECK(field(all_ok, "status") == Json("ok"));
    CHECK(field(all_ok, "report") == Json("ok"));
    CHECK(field(all_ok, "pool") == Json("ok"));
    CHECK(field(all_ok, "authHealth") == Json("ok"));
    CHECK(field(all_ok, "opMatch") == Json("match"));
    CHECK(field(all_ok, "protocolMatch") == Json("match"));
    CHECK(field(all_ok, "ok") == Json(true));
}

TEST_CASE("supervisor_broker_and_child_facts_are_closed_and_bounded") {
    const auto error_text = broker_diagnostic("authenticate", "denied", "denied")
        + "watchdog-confined-failure "
        + core::serialize_json(JsonObject{
            {"schema", 1}, {"error", "denied"}, {"childPresent", true}, {"childCode", 78},
            {"childTimedOut", false}, {"childStdoutTruncated", false}, {"childStderrTruncated", false},
            {"childEnvelope", "parsed"}, {"childStage", "prepare"}, {"secret", SENTINEL},
        }) + "\nplatform=unresolved stage=confined-run error=" + std::string(SENTINEL) + "\n";
    const auto record = record_json(vps, process_run(78, {}, error_text, false, false));
    CHECK(field(record, "supervisorError") == Json("denied"));
    CHECK(field(record, "brokerPhase") == Json("authenticate"));
    CHECK(field(record, "brokerCause") == Json("denied"));
    CHECK(field(record, "childPresent") == Json(true));
    CHECK(field(record, "childCode") == Json(78));
    CHECK(field(record, "childEnvelope") == Json("parsed"));
    CHECK(field(record, "childStage") == Json("prepare"));
    CHECK(field(record, "stage") == Json("confined_run"));
    const auto line = core::serialize_json(record);
    CHECK(line.size() <= diagnostics::MAX_RECORD_BYTES);
    CHECK(line.find(SENTINEL) == std::string::npos);

    const std::array broker_failures{
        std::pair{"receive"sv, "protocol"sv},
        std::pair{"send"sv, "io"sv},
        std::pair{"request_order"sv, "protocol"sv},
        std::pair{"request_limit"sv, "protocol"sv},
        std::pair{"authenticate"sv, "denied"sv},
    };
    for (const auto& [phase, cause] : broker_failures) {
        const auto classified = record_json(vps, process_run(
            78, {}, broker_diagnostic(phase, cause, "protocol"), false, false));
        CHECK(field(classified, "brokerPhase") == Json(phase));
        CHECK(field(classified, "brokerCause") == Json(cause));
    }
}

TEST_CASE("auth_health_cause_and_read_outcomes_are_closed_and_bounded") {
    const auto record = record_json(vps, diagnostic_envelope_run(
        "cycle", false, std::nullopt, {
            {"protocolVersion", 1}, {"report", report("ok")}, {"pool", pool("ok", "unknown")},
            {"authHealthCause", "slot_metadata_inconsistent"},
            {"capacityRead", JsonObject{
                {"kind", "http"}, {"status", 65535}, {"truncated", false}, {"json", "valid"},
            }},
            {"identityRead", JsonObject{
                {"kind", "http"}, {"status", 401}, {"truncated", true}, {"json", "invalid"},
            }},
        }));
    CHECK(field(record, "authHealthCause") == Json("slot_metadata_inconsistent"));
    CHECK(field(field(record, "capacityRead"), "kind") == Json("http"));
    CHECK(field(field(record, "capacityRead"), "status") == Json(65535));
    CHECK(field(field(record, "identityRead"), "truncated") == Json(true));
    CHECK(core::serialize_json(record).size() <= diagnostics::MAX_RECORD_BYTES);

    const auto malformed = record_json(vps, diagnostic_envelope_run(
        "cycle", false, std::nullopt, {
            {"protocolVersion", 1}, {"report", report("ok")}, {"authHealthCause", SENTINEL},
            {"capacityRead", JsonObject{{"kind", "runtime"}, {"error", SENTINEL}}},
            {"identityRead", JsonObject{{"kind", SENTINEL}}},
        }));
    CHECK(field(malformed, "authHealthCause") == Json("unrecognized"));
    CHECK(field(field(malformed, "capacityRead"), "kind") == Json("malformed"));
    CHECK(field(field(malformed, "identityRead"), "kind") == Json("malformed"));
    CHECK(core::serialize_json(malformed).find(SENTINEL) == std::string::npos);
}

TEST_CASE("secret_sentinels_never_serialize") {
    const auto result = diagnostic_envelope_run(SENTINEL, true, SENTINEL, {
        {"protocolVersion", 1},
        {"report", JsonObject{
            {"status", "ok"}, {"socketPresent", true}, {"codexPath", SENTINEL}, {"detail", SENTINEL},
        }},
        {"pool", JsonObject{
            {"state", "dead_slot"}, {"source", SENTINEL}, {"detail", SENTINEL},
            {"authHealth", JsonObject{
                {"state", "ok"}, {"detail", SENTINEL},
                {"slots", JsonArray{JsonObject{
                    {"slot", 1}, {"accountIdHash", SENTINEL}, {"state", "available"},
                    {"nativeOwnerKnown", true}, {"nativeOwnerCodexHome", SENTINEL},
                }}},
            }},
        }},
        {"detail", SENTINEL},
    }, std::string(SENTINEL) + "\n{\"ok\":true,\"op\":\"cycle\"}\n", std::string(SENTINEL) + "\n");
    const auto record = record_json(vps, result);
    const auto line = core::serialize_json(record);
    CHECK(line.size() <= diagnostics::MAX_RECORD_BYTES);
    CHECK(line.find(SENTINEL) == std::string::npos);
    CHECK(field(record, "op") == Json("other"));
}

TEST_CASE("diagnostic_record_conservative_maximum_serializes_closed") {
    using namespace diagnostics;
    const DiagnosticRecord record{
        .target = vps,
        .admitted_ms = std::numeric_limits<std::int64_t>::min(),
        .finished_ms = std::numeric_limits<std::int64_t>::min(),
        .status = ProbeStatus::codex_missing,
        .runtime_error = RuntimeError::invalid_request,
        .process_code = std::numeric_limits<std::int32_t>::min(),
        .timed_out = false,
        .stdout_truncated = false,
        .stderr_truncated = false,
        .process_duration_ms = std::numeric_limits<std::uint64_t>::max(),
        .envelope = EnvelopeState::malformed,
        .op = core::Verb::gateway_pool_repair,
        .op_match = MatchState::mismatch,
        .protocol_match = MatchState::mismatch,
        .ok = false,
        .report = ProbeStatus::codex_missing,
        .pool = PoolClass::malformed,
        .auth_health = AuthHealthClass::auth_failed,
        .auth_health_cause = AuthHealthCause::slot_metadata_inconsistent,
        .capacity_read = HttpRead{std::numeric_limits<std::uint16_t>::max(), false,
                                  ReadJsonClass::not_attempted},
        .identity_read = HttpRead{std::numeric_limits<std::uint16_t>::max(), false,
                                  ReadJsonClass::not_attempted},
        .failure = {
            .stage = StageClass::confined_run,
            .supervisor_error = RuntimeError::invalid_request,
            .broker_phase = BrokerPhaseClass::request_order,
            .broker_cause = BrokerCauseClass::protocol,
            .child_present = false,
            .child_code = std::numeric_limits<std::int32_t>::min(),
            .child_timed_out = false,
            .child_stdout_truncated = false,
            .child_stderr_truncated = false,
            .child_envelope = EnvelopeState::malformed,
            .child_stage = StageClass::confined_run,
        },
    };
    const auto line = core::serialize_json(to_json(record));
    std::ifstream fixture(std::filesystem::path(WATCHDOG_NATIVE_FIXTURES_DIR)
                          / "auth-health-diagnostics-maximum.json", std::ios::binary);
    REQUIRE(fixture);
    const std::string expected((std::istreambuf_iterator<char>(fixture)),
                               std::istreambuf_iterator<char>());
    CHECK(line == expected);
    CHECK(line.size() == 996);
    CHECK(line.size() <= MAX_RECORD_BYTES);
    const auto value = json(line);
    CHECK(field(value, "schema") == Json(1));
    CHECK(field(value, "target") == Json("vps"));
    CHECK(field(value, "authHealthCause") == Json("slot_metadata_inconsistent"));
    CHECK(field(field(value, "capacityRead"), "kind") == Json("http"));
    CHECK(field(field(value, "capacityRead"), "status") == Json(65535));
    CHECK(field(field(value, "capacityRead"), "json") == Json("not_attempted"));
    CHECK(field(value, "childPresent") == Json(false));
    CHECK(line.find(SENTINEL) == std::string::npos);
}

}  // namespace
}  // namespace watchdog::controller::test
