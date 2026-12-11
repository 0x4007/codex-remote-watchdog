#include "diagnostics.hpp"

#include "text.hpp"
#include "watchdog/controller/model.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <limits>
#include <string>
#include <string_view>
#include <utility>

namespace watchdog::controller::diagnostics {
namespace {

using core::HelperEnvelope;
using core::Json;
using core::JsonObject;
using core::RuntimeError;
using namespace std::string_view_literals;

constexpr std::string_view PREFIX = "watchdog-helper-diagnostic ";
constexpr std::string_view STAGE_PREFIX = "platform=unresolved stage=";

// These prefixes are part of the platform's stderr diagnostic contract.
constexpr std::string_view BROKER_FAILURE_PREFIX = "watchdog-broker-diagnostic ";
constexpr std::string_view CONFINED_FAILURE_PREFIX = "watchdog-confined-failure ";

constexpr std::array envelope_tokens{
    std::pair{EnvelopeState::absent, "absent"sv},
    std::pair{EnvelopeState::parsed, "parsed"sv},
    std::pair{EnvelopeState::malformed, "malformed"sv},
    std::pair{EnvelopeState::truncated, "truncated"sv},
};

constexpr std::array broker_phase_tokens{
    std::pair{BrokerPhaseClass::receive, "receive"sv},
    std::pair{BrokerPhaseClass::authenticate, "authenticate"sv},
    std::pair{BrokerPhaseClass::send, "send"sv},
    std::pair{BrokerPhaseClass::request_order, "request_order"sv},
    std::pair{BrokerPhaseClass::request_limit, "request_limit"sv},
    std::pair{BrokerPhaseClass::unknown, "unknown"sv},
};

constexpr std::array broker_cause_tokens{
    std::pair{BrokerCauseClass::io, "io"sv},
    std::pair{BrokerCauseClass::protocol, "protocol"sv},
    std::pair{BrokerCauseClass::denied, "denied"sv},
    std::pair{BrokerCauseClass::unknown, "unknown"sv},
};

struct StageToken {
    StageClass stage;
    std::string_view name;
    std::string_view process_token;
};

constexpr std::array stage_tokens{
    StageToken{StageClass::current_exe, "current_exe", "current-exe"},
    StageToken{StageClass::release, "release", "release"},
    StageToken{StageClass::grant, "grant", "grant"},
    StageToken{StageClass::prepare, "prepare", "prepare"},
    StageToken{StageClass::supervisor, "supervisor", "supervisor"},
    StageToken{StageClass::confined_run, "confined_run", "confined-run"},
};

template <typename E, std::size_t N>
std::string_view class_name(
    E value, const std::array<std::pair<E, std::string_view>, N>& classes) {
    for (const auto& [category, token] : classes) {
        if (value == category) {
            return token;
        }
    }
    return "unknown";
}

template <typename E, std::size_t N>
E class_for(std::string_view value, const std::array<std::pair<E, std::string_view>, N>& classes,
            E fallback) {
    for (const auto& [category, token] : classes) {
        if (value == token) {
            return category;
        }
    }
    return fallback;
}

std::string_view as_str(EnvelopeState state) {
    return class_name(state, envelope_tokens);
}

std::string_view as_str(MatchState state) {
    switch (state) {
    case MatchState::absent: return "absent";
    case MatchState::match: return "match";
    case MatchState::mismatch: return "mismatch";
    }
    return "mismatch";
}

std::string as_str(const OpClass& value) {
    if (const auto* verb = std::get_if<core::Verb>(&value)) {
        std::string name(core::as_str(*verb));
        std::ranges::replace(name, '-', '_');
        return name;
    }
    return std::get<UnrecognizedOp>(value) == UnrecognizedOp::absent ? "absent" : "other";
}

std::string_view as_str(const ReportClass& value) {
    if (const auto* status = std::get_if<core::ProbeStatus>(&value)) {
        return core::as_str(*status);
    }
    return std::get<UnreadableReport>(value) == UnreadableReport::absent ? "absent" : "malformed";
}

std::string_view as_str(PoolClass state) {
    switch (state) {
    case PoolClass::absent: return "absent";
    case PoolClass::malformed: return "malformed";
    case PoolClass::ok: return "ok";
    case PoolClass::dead_slot: return "dead_slot";
    case PoolClass::unknown: return "unknown";
    }
    return "unknown";
}

std::string_view as_str(AuthHealthClass state) {
    switch (state) {
    case AuthHealthClass::absent: return "absent";
    case AuthHealthClass::malformed: return "malformed";
    case AuthHealthClass::ok: return "ok";
    case AuthHealthClass::auth_failed: return "auth_failed";
    case AuthHealthClass::unknown: return "unknown";
    }
    return "unknown";
}

std::string_view as_str(const SupervisorErrorClass& value) {
    const auto* error = std::get_if<RuntimeError>(&value);
    return error ? runtime_error_name(*error) : "unknown";
}

std::string_view as_str(BrokerPhaseClass phase) {
    return class_name(phase, broker_phase_tokens);
}

std::string_view as_str(BrokerCauseClass cause) {
    return class_name(cause, broker_cause_tokens);
}

std::string_view as_str(StageClass stage) {
    for (const auto& token : stage_tokens) {
        if (stage == token.stage) {
            return token.name;
        }
    }
    return "unknown";
}

template <typename T>
Json nullable(const std::optional<T>& value) {
    return value ? Json(*value) : Json{};
}

template <typename E>
Json nullable_name(const std::optional<E>& value) {
    return value ? Json(as_str(*value)) : Json{};
}

const std::string* string_field(const Json& value, std::string_view key) {
    const auto* item = value.get(key);
    return item ? item->as_string() : nullptr;
}

bool bool_field(const Json& value, std::string_view key) {
    const auto* item = value.get(key);
    return item && item->as_bool().value_or(false);
}

bool starts_with_token(std::string_view text, std::string_view token) {
    if (!text.starts_with(token)) {
        return false;
    }
    text.remove_prefix(token.size());
    return text.empty() || whitespace_prefix_bytes(text) != 0;
}

std::optional<StageClass> stage_from_process(std::string_view text) {
    text = trim_whitespace(text);
    if (starts_with_token(text, "release-identity")) {
        return StageClass::release;
    }
    for (const auto& token : stage_tokens) {
        if (starts_with_token(text, token.process_token)) {
            return token.stage;
        }
    }
    return std::nullopt;
}

std::optional<StageClass> stage_from_name(std::string_view text) {
    for (const auto& token : stage_tokens) {
        if (text == token.name || text == token.process_token) {
            return token.stage;
        }
    }
    return std::nullopt;
}

SupervisorErrorClass supervisor_error_class(std::string_view text) {
    const auto error = parse_runtime_error(text);
    if (!error || *error == RuntimeError::missing_api_key) {
        return UnknownSupervisorError::unknown;
    }
    return *error;
}

void read_confined_failure(const Json& value, FailureFacts& facts) {
    if (const auto* error = string_field(value, "error")) {
        facts.supervisor_error = supervisor_error_class(*error);
    }
    facts.child_present = bool_field(value, "childPresent");
    facts.child_timed_out = bool_field(value, "childTimedOut");
    facts.child_stdout_truncated = bool_field(value, "childStdoutTruncated");
    facts.child_stderr_truncated = bool_field(value, "childStderrTruncated");
    facts.child_code.reset();
    if (const auto* field = value.get("childCode")) {
        const auto code = field->as_i64();
        if (code && *code >= std::numeric_limits<std::int32_t>::min()
            && *code <= std::numeric_limits<std::int32_t>::max()) {
            facts.child_code = static_cast<std::int32_t>(*code);
        }
    }
    facts.child_envelope.reset();
    if (facts.child_present) {
        const auto* envelope = string_field(value, "childEnvelope");
        facts.child_envelope = envelope
            ? class_for(*envelope, envelope_tokens, EnvelopeState::malformed)
            : EnvelopeState::malformed;
    }
    const auto* stage = string_field(value, "childStage");
    facts.child_stage = stage ? stage_from_name(*stage) : std::nullopt;
}

void read_broker_failure(const Json& value, FailureFacts& facts) {
    const auto* phase = string_field(value, "phase");
    const auto* cause = string_field(value, "cause");
    facts.broker_phase.reset();
    facts.broker_cause.reset();
    if (phase) {
        facts.broker_phase = class_for(*phase, broker_phase_tokens, BrokerPhaseClass::unknown);
    }
    if (cause) {
        facts.broker_cause = class_for(*cause, broker_cause_tokens, BrokerCauseClass::unknown);
    }
    if (!facts.supervisor_error) {
        if (const auto* error = string_field(value, "error")) {
            facts.supervisor_error = supervisor_error_class(*error);
        }
    }
}

FailureFacts failure_facts(const core::ProcessOutput& process) {
    FailureFacts facts{};
    if (process.stderr_bytes.empty()) {
        return facts;
    }
    const auto text = std::string_view(reinterpret_cast<const char*>(process.stderr_bytes.data()),
                                       process.stderr_bytes.size());
    if (!core::valid_utf8(text)) {
        return facts;
    }
    const bool stage_eligible = process.code != 0 || process.timed_out
        || process.stdout_truncated || process.stderr_truncated;
    for (std::size_t start = 0; start < text.size();) {
        const auto end = text.find('\n', start);
        const auto line = trim_whitespace(text.substr(start, end - start));
        start = end == std::string_view::npos ? text.size() : end + 1;
        if (line.starts_with(CONFINED_FAILURE_PREFIX)) {
            if (const auto json = core::parse_json(line.substr(CONFINED_FAILURE_PREFIX.size()))) {
                read_confined_failure(*json, facts);
            }
        } else if (line.starts_with(BROKER_FAILURE_PREFIX)) {
            if (const auto json = core::parse_json(line.substr(BROKER_FAILURE_PREFIX.size()))) {
                read_broker_failure(*json, facts);
            }
        } else if (stage_eligible && !facts.stage && line.starts_with(STAGE_PREFIX)) {
            facts.stage = stage_from_process(line.substr(STAGE_PREFIX.size()));
        }
    }
    return facts;
}

PoolClass pool_class(const Json* value) {
    if (!value) {
        return PoolClass::absent;
    }
    const auto pool = parse_pool(*value);
    if (!pool) {
        return PoolClass::malformed;
    }
    switch (pool->state) {
    case PoolState::ok: return PoolClass::ok;
    case PoolState::dead_slot: return PoolClass::dead_slot;
    case PoolState::unknown: return PoolClass::unknown;
    }
    return PoolClass::unknown;
}

AuthHealthClass pool_auth_class(const Json& pool) {
    const auto* health = pool.get("authHealth");
    if (!health) {
        return AuthHealthClass::absent;
    }
    const auto* state = string_field(*health, "state");
    if (state) {
        if (*state == "ok") {
            return AuthHealthClass::ok;
        }
        if (*state == "auth_failed") {
            return AuthHealthClass::auth_failed;
        }
        if (*state == "unknown") {
            return AuthHealthClass::unknown;
        }
    }
    return AuthHealthClass::malformed;
}

void read_envelope(const HelperEnvelope& envelope, DiagnosticRecord& diagnostic) {
    diagnostic.envelope = EnvelopeState::parsed;
    if (envelope.op) {
        const auto verb = core::parse_verb(*envelope.op);
        diagnostic.op = verb ? OpClass(*verb) : OpClass(UnrecognizedOp::other);
        diagnostic.op_match = verb == core::Verb::cycle ? MatchState::match : MatchState::mismatch;
    }
    if (const auto* version = core::find(envelope.fields, "protocolVersion")) {
        diagnostic.protocol_match = version->as_u64() == core::NATIVE_PROTOCOL_VERSION
            ? MatchState::match : MatchState::mismatch;
    }
    diagnostic.ok = envelope.ok;
    if (const auto* value = core::find(envelope.fields, "report")) {
        const auto report = core::probe_report_from_json(*value);
        diagnostic.report = report ? ReportClass(report->status) : ReportClass(UnreadableReport::malformed);
    }
    const auto* pool = core::find(envelope.fields, "pool");
    diagnostic.pool = pool_class(pool);
    if (pool && diagnostic.pool != PoolClass::malformed) {
        diagnostic.auth_health = pool_auth_class(*pool);
    }
    diagnostic.auth_health_cause = auth_health_cause(core::find(envelope.fields, "authHealthCause"));
    diagnostic.capacity_read = read_outcome(core::find(envelope.fields, "capacityRead"));
    diagnostic.identity_read = read_outcome(core::find(envelope.fields, "identityRead"));
}

bool is_not_ascii_whitespace(std::uint8_t byte) {
    // Rust's u8::is_ascii_whitespace excludes vertical tab.
    return std::string_view(" \t\n\f\r").find(static_cast<char>(byte)) == std::string_view::npos;
}

}  // namespace

DiagnosticRecord record(core::ExecutionTarget target, std::int64_t admitted_ms,
                        std::int64_t finished_ms,
                        const core::Result<core::HelperRun, RuntimeError>& result,
                        const Observation& observation) {
    DiagnosticRecord diagnostic{
        .target = target,
        .admitted_ms = admitted_ms,
        .finished_ms = finished_ms,
        .status = observation.status,
    };
    if (!result) {
        diagnostic.runtime_error = result.error();
        return diagnostic;
    }
    const auto& process = result->process;
    diagnostic.process_code = process.code;
    diagnostic.timed_out = process.timed_out;
    diagnostic.stdout_truncated = process.stdout_truncated;
    diagnostic.stderr_truncated = process.stderr_truncated;
    diagnostic.process_duration_ms = process.duration_ms;
    diagnostic.failure = failure_facts(process);
    if (process.timed_out || process.stdout_truncated) {
        diagnostic.envelope = EnvelopeState::truncated;
    } else if (result->envelope) {
        read_envelope(*result->envelope, diagnostic);
    } else if (const auto json = last_json_value(process.stdout_bytes)) {
        if (const auto parsed = core::helper_envelope_from_json(*json)) {
            read_envelope(*parsed, diagnostic);
        } else {
            diagnostic.envelope = EnvelopeState::malformed;
        }
    } else if (std::ranges::any_of(process.stdout_bytes, is_not_ascii_whitespace)) {
        diagnostic.envelope = EnvelopeState::malformed;
    }
    return diagnostic;
}

Json to_json(const DiagnosticRecord& diagnostic) {
    const auto& failure = diagnostic.failure;
    return JsonObject{
        {"schema", 1},
        {"target", core::as_str(diagnostic.target)},
        {"verb", "cycle"},
        {"admittedMs", diagnostic.admitted_ms},
        {"finishedMs", diagnostic.finished_ms},
        {"status", core::as_str(diagnostic.status)},
        {"runtimeError", diagnostic.runtime_error ? Json(runtime_error_name(*diagnostic.runtime_error)) : Json{}},
        {"processCode", nullable(diagnostic.process_code)},
        {"timedOut", diagnostic.timed_out},
        {"stdoutTruncated", diagnostic.stdout_truncated},
        {"stderrTruncated", diagnostic.stderr_truncated},
        {"processDurationMs", nullable(diagnostic.process_duration_ms)},
        {"envelope", as_str(diagnostic.envelope)},
        {"op", as_str(diagnostic.op)},
        {"opMatch", as_str(diagnostic.op_match)},
        {"protocolMatch", as_str(diagnostic.protocol_match)},
        {"ok", nullable(diagnostic.ok)},
        {"report", as_str(diagnostic.report)},
        {"pool", as_str(diagnostic.pool)},
        {"authHealth", as_str(diagnostic.auth_health)},
        {"authHealthCause", as_str(diagnostic.auth_health_cause)},
        {"capacityRead", to_json(diagnostic.capacity_read)},
        {"identityRead", to_json(diagnostic.identity_read)},
        {"stage", nullable_name(failure.stage)},
        {"supervisorError", nullable_name(failure.supervisor_error)},
        {"brokerPhase", nullable_name(failure.broker_phase)},
        {"brokerCause", nullable_name(failure.broker_cause)},
        {"childPresent", failure.child_present},
        {"childCode", nullable(failure.child_code)},
        {"childTimedOut", failure.child_timed_out},
        {"childStdoutTruncated", failure.child_stdout_truncated},
        {"childStderrTruncated", failure.child_stderr_truncated},
        {"childEnvelope", nullable_name(failure.child_envelope)},
        {"childStage", nullable_name(failure.child_stage)},
    };
}

void emit(core::ExecutionTarget target, std::int64_t admitted_ms, std::int64_t finished_ms,
          const core::Result<core::HelperRun, RuntimeError>& result,
          const Observation& observation) {
    const auto payload = core::serialize_json(to_json(record(target, admitted_ms, finished_ms,
                                                             result, observation)));
    if (payload.size() <= MAX_RECORD_BYTES) {
        std::string line(PREFIX);
        line.append(payload);
        line.push_back('\n');
        static_cast<void>(std::fwrite(line.data(), 1, line.size(), stderr));
    }
}

}  // namespace watchdog::controller::diagnostics
