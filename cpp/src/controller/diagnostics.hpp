#pragma once

#include "auth_health.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <variant>

namespace watchdog::controller {

struct Observation;

namespace diagnostics {

inline constexpr std::size_t MAX_RECORD_BYTES = 1024;

enum class EnvelopeState { absent, parsed, malformed, truncated };
enum class MatchState { absent, match, mismatch };
enum class UnrecognizedOp { absent, other };
using OpClass = std::variant<UnrecognizedOp, core::Verb>;
enum class UnreadableReport { absent, malformed };
using ReportClass = std::variant<UnreadableReport, core::ProbeStatus>;
enum class PoolClass { absent, malformed, ok, dead_slot, unknown };
enum class AuthHealthClass { absent, malformed, ok, auth_failed, unknown };
enum class UnknownSupervisorError { unknown };
using SupervisorErrorClass = std::variant<UnknownSupervisorError, core::RuntimeError>;
enum class BrokerPhaseClass { receive, authenticate, send, request_order, request_limit, unknown };
enum class BrokerCauseClass { io, protocol, denied, unknown };
enum class StageClass { current_exe, release, grant, prepare, supervisor, confined_run };

struct FailureFacts {
    std::optional<StageClass> stage;
    std::optional<SupervisorErrorClass> supervisor_error;
    std::optional<BrokerPhaseClass> broker_phase;
    std::optional<BrokerCauseClass> broker_cause;
    bool child_present = false;
    std::optional<std::int32_t> child_code;
    bool child_timed_out = false;
    bool child_stdout_truncated = false;
    bool child_stderr_truncated = false;
    std::optional<EnvelopeState> child_envelope;
    std::optional<StageClass> child_stage;
};

struct DiagnosticRecord {
    core::ExecutionTarget target;
    std::int64_t admitted_ms;
    std::int64_t finished_ms;
    core::ProbeStatus status;
    std::optional<core::RuntimeError> runtime_error{};
    std::optional<std::int32_t> process_code{};
    bool timed_out = false;
    bool stdout_truncated = false;
    bool stderr_truncated = false;
    std::optional<std::uint64_t> process_duration_ms{};
    EnvelopeState envelope = EnvelopeState::absent;
    OpClass op = UnrecognizedOp::absent;
    MatchState op_match = MatchState::absent;
    MatchState protocol_match = MatchState::absent;
    std::optional<bool> ok{};
    ReportClass report = UnreadableReport::absent;
    PoolClass pool = PoolClass::absent;
    AuthHealthClass auth_health = AuthHealthClass::absent;
    AuthHealthCause auth_health_cause = AuthHealthCause::absent;
    ReadOutcome capacity_read = ReadState::absent;
    ReadOutcome identity_read = ReadState::absent;
    FailureFacts failure{};
};

[[nodiscard]] DiagnosticRecord record(
    core::ExecutionTarget target, std::int64_t admitted_ms, std::int64_t finished_ms,
    const core::Result<core::HelperRun, core::RuntimeError>& result,
    const Observation& observation);
[[nodiscard]] core::Json to_json(const DiagnosticRecord& record);
void emit(core::ExecutionTarget target, std::int64_t admitted_ms, std::int64_t finished_ms,
          const core::Result<core::HelperRun, core::RuntimeError>& result,
          const Observation& observation);

}  // namespace diagnostics
}  // namespace watchdog::controller
