#include "watchdog/core/process.hpp"
#include "watchdog/core/rpc.hpp"

namespace watchdog::core {
namespace {

std::string_view boolean_text(bool value) noexcept {
    return value ? "true" : "false";
}

}  // namespace

std::string_view error_message(ProcessErrorKind kind) noexcept {
    switch (kind) {
    case ProcessErrorKind::spawn: return "process spawn failed";
    case ProcessErrorKind::missing_pid: return "process did not expose a PID after spawn";
    case ProcessErrorKind::invalid_pid: return "process PID does not fit the Unix process-group range";
    case ProcessErrorKind::wait: return "process wait failed";
    case ProcessErrorKind::wait_and_kill: return "process wait and process-group cleanup failed";
    case ProcessErrorKind::wait_timeout: return "process descendant cleanup timed out";
    case ProcessErrorKind::kill: return "process-group cleanup failed";
    case ProcessErrorKind::io: return "process I/O failed";
    case ProcessErrorKind::stdin_write: return "process stdin write failed";
    case ProcessErrorKind::stdin_timeout: return "process stdin did not settle within the deadline";
    case ProcessErrorKind::task: return "process task failed";
    case ProcessErrorKind::invalid_output_limit: return "process output limit must be greater than zero";
    case ProcessErrorKind::invalid_timeout: return "process timeout must be greater than zero";
    }
    return {};
}

std::string_view error_message(RpcErrorKind kind) noexcept {
    switch (kind) {
    case RpcErrorKind::connect_timeout: return "rpc connect timed out";
    case RpcErrorKind::handshake_timeout: return "rpc handshake timed out";
    case RpcErrorKind::read_timeout: return "rpc read timed out";
    case RpcErrorKind::write_timeout: return "rpc write timed out";
    case RpcErrorKind::io: return "rpc I/O failed";
    case RpcErrorKind::websocket: return "websocket failed";
    case RpcErrorKind::upgrade_status: return "websocket upgrade returned an unexpected HTTP status";
    case RpcErrorKind::eof: return "rpc peer disconnected";
    case RpcErrorKind::framing: return "rpc framing error";
    case RpcErrorKind::json: return "rpc JSON failed";
    case RpcErrorKind::response: return "rpc peer error";
    case RpcErrorKind::closed: return "rpc session is closed";
    case RpcErrorKind::message_too_large: return "rpc message exceeds the configured bound";
    }
    return {};
}

std::string debug_string(const ProcessSpec& spec) {
    const auto count = spec.stdin_bytes ? std::to_string(spec.stdin_bytes->size()) : "none";
    return "ProcessSpec { argument_count: " + std::to_string(spec.args.size())
        + ", timeout_ms: " + std::to_string(spec.timeout.count())
        + ", stdin_bytes: " + count
        + ", max_output_bytes: " + std::to_string(spec.max_output_bytes)
        + ", environment_override: " + std::string(boolean_text(spec.env.has_value())) + " }";
}

std::string debug_string(const ProcessOutput& output) {
    const auto code = output.code ? std::to_string(*output.code) : "none";
    return "ProcessOutput { code: " + code
        + ", timed_out: " + std::string(boolean_text(output.timed_out))
        + ", stdout_bytes: " + std::to_string(output.stdout_bytes.size())
        + ", stderr_bytes: " + std::to_string(output.stderr_bytes.size())
        + ", stdout_truncated: " + std::string(boolean_text(output.stdout_truncated))
        + ", stderr_truncated: " + std::string(boolean_text(output.stderr_truncated))
        + ", duration_ms: " + std::to_string(output.duration_ms) + " }";
}

}  // namespace watchdog::core
