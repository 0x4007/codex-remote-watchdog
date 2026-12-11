#include "watchdog/helper/service.hpp"

#include "watchdog/gateway/listener.hpp"
#include "watchdog/helper/helper.hpp"
#include "watchdog/helper/support.hpp"

#include <chrono>
#include <thread>

namespace watchdog::helper {
namespace {

using namespace std::chrono_literals;
using core::Json;
using core::JsonObject;
using core::ProcessOutput;
using core::RuntimeError;
using core::RuntimePort;
namespace fs = std::filesystem;

constexpr std::string_view RECOVERY_STAMP = "lastRecoveryMs";
constexpr std::string_view RESTART_STAMP = "lastRestartMs";

struct SocketRepairReport {
    bool ok = false;
    bool healthy = false;
    bool attempted = false;
    std::optional<std::string> detail;
    std::optional<std::string> repaired_to;
    std::optional<std::uint32_t> pid;
    std::optional<std::string> relay;
};

SocketRepairReport socket_report(std::string_view detail, bool attempted = false) {
    SocketRepairReport result;
    result.attempted = attempted;
    result.detail = detail;
    return result;
}

bool command_succeeded(const ProcessOutput& output) {
    return output.code == 0 && !output.timed_out && !output.stdout_truncated && !output.stderr_truncated;
}

std::string_view clear_stale_link(RuntimePort& runtime) {
    const auto output = runtime.fixed_operation(core::fixed::ClearStalePrimarySocket{});
    if (!output) {
        return runtime_detail(output.error());
    }
    if (command_succeeded(*output)) {
        return "stale published control socket removed";
    }
    return output->timed_out ? "stale socket clear timed out" : "stale socket clear failed";
}

core::Result<std::optional<std::string>, RuntimeError> rpc_handshake(RuntimePort& runtime) {
    auto session = runtime.rpc(primary_profile());
    if (!session) {
        return session.error();
    }
    if (!(*session)->initialize({"codex-remote-watchdog-recover", "1.0.0", std::nullopt})) {
        (*session)->close();
        return RuntimeError::protocol;
    }
    const auto status = rpc_or_null(**session, "remoteControl/status/read", Json{});
    auto relay = pick_string(status ? &*status : nullptr, "status");
    (*session)->close();
    return relay;
}

SocketRepairReport repair_socket(const HelperScope& scope, RuntimePort& runtime) {
    const auto present = runtime.socket_state(primary_profile());
    if (!present) {
        return socket_report("control socket state unknown");
    }
    if (*present) {
        if (auto relay = rpc_handshake(runtime)) {
            auto result = socket_report("published socket answers");
            result.healthy = true;
            result.relay = std::move(*relay);
            return result;
        }
    }
    const auto published = profile_socket_for(scope, primary_profile());
    std::error_code error;
    const auto target_path = fs::read_symlink(published, error);
    const auto target = error ? std::nullopt : std::optional{utf8_lossy(target_path.native())};
    const auto pid = daemon_pid(scope);
    if (!pid) {
        if (!*present && target) {
            return socket_report(clear_stale_link(runtime));
        }
        return socket_report("no proven daemon pid recorded");
    }
    if (!gateway::valid_platform_pid(*pid)) {
        return socket_report("daemon pid is outside the platform process range", true);
    }
    const auto read = runtime.fixed_operation(core::fixed::BoundSocketRead{*pid});
    if (!read) {
        return socket_report(runtime_detail(read.error()), true);
    }
    if (read->timed_out) {
        return socket_report("bound socket read timed out", true);
    }
    if (read->stdout_truncated || read->stderr_truncated) {
        return socket_report("bound socket read output was truncated", true);
    }
    if (read->code != 0) {
        return socket_report("bound socket read failed", true);
    }
    const auto bound = gateway::bound_socket_for_pid(read->stdout_bytes, *pid);
    if (!bound) {
        return socket_report("no unambiguous PID-bound control socket evidence", true);
    }
    const auto decision = gateway::socket_repair_target(false, target, pid, *bound);
    const auto* repair = std::get_if<gateway::SocketRepair>(&decision);
    if (!repair) {
        return socket_report(std::get<gateway::SocketRepairNoop>(decision).detail, true);
    }
    auto verified = core::VerifiedSocketPath::make(repair->socket);
    if (!verified) {
        return socket_report("bound control socket path is invalid", true);
    }
    if (fs::is_regular_file(fs::symlink_status(published, error))) {
        return socket_report("published control socket is a regular file", true);
    }
    const auto output = runtime.fixed_operation(core::fixed::PublishBoundSocket{*pid, std::move(*verified)});
    if (!output) {
        return socket_report(runtime_detail(output.error()), true);
    }
    if (output->timed_out) {
        return socket_report("bound socket publication timed out", true);
    }
    if (output->stdout_truncated || output->stderr_truncated) {
        return socket_report("bound socket publication output was truncated", true);
    }
    if (output->code != 0) {
        return socket_report("bound socket publication failed", true);
    }
    auto relay = rpc_handshake(runtime);
    if (!relay) {
        return socket_report("published socket did not answer after publication", true);
    }
    return {true, false, true, std::nullopt, repair->socket, pid, std::move(*relay)};
}

bool cooldown_active(const fs::path& path, std::string_view field, std::int64_t cooldown_ms,
                     std::int64_t now) {
    const auto state = read_state_json(path);
    const auto* last = state ? state->get(field) : nullptr;
    const auto stamp = last ? last->as_i64() : std::nullopt;
    return stamp && (*stamp > now || static_cast<std::uint64_t>(now) - static_cast<std::uint64_t>(*stamp) <
                                         static_cast<std::uint64_t>(cooldown_ms));
}

bool write_cooldown(const fs::path& path, std::string_view field, std::int64_t now) {
    return !write_state_json(path, JsonObject{{std::string(field), now}});
}

std::optional<std::string> idle_gate_detail(RuntimePort& runtime) {
    const auto active = active_session_count(runtime);
    if (!active) {
        return "idle gate indeterminate";
    }
    if (*active > 0) {
        return "idle gate: " + std::to_string(*active) + " active session(s)";
    }
    return std::nullopt;
}

bool remote_round_trip(RuntimePort& runtime) {
    auto session = runtime.rpc(primary_profile());
    if (!session) {
        return false;
    }
    const bool ok = (*session)->initialize({"codex-remote-watchdog-restart", "1.0.0", std::nullopt}) &&
                    rpc_or_null(**session, "remoteControl/status/read", Json{}).has_value();
    (*session)->close();
    return ok;
}

struct RestartOutcome {
    bool replaced;
    std::string_view started_by;
    std::optional<std::int32_t> stop_code;
    std::optional<std::int32_t> start_code;
    std::optional<bool> socket_released;
};

std::optional<std::int32_t> exit_code(const core::Result<ProcessOutput, RuntimeError>& output) {
    return output ? output->code : std::nullopt;
}

RestartOutcome restart_with_stop(RuntimePort& runtime, bool try_launcher) {
    const auto stop = exit_code(runtime.fixed_operation(core::fixed::NativeRemoteStop{primary_profile()}));
    const auto released = wait_socket_released(runtime);
    if (try_launcher) {
        const auto launcher = exit_code(runtime.fixed_operation(
            core::fixed::DaemonLauncher{core::DaemonLauncherAction::restart}));
        if (launcher == 0) {
            return {released == true, "launcher", stop, launcher, released};
        }
    }
    const auto start = exit_code(runtime.fixed_operation(core::fixed::NativeRemoteRecover{primary_profile()}));
    return {released == true, "cli", stop, start, released};
}

RestartOutcome replace_daemon(const HelperScope& scope, RuntimePort& runtime) {
    if (scope.target.remote_host() == core::HostId::mac) {
        return restart_with_stop(runtime, true);
    }
    const auto started = exit_code(runtime.fixed_operation(
        core::fixed::DaemonLauncher{core::DaemonLauncherAction::restart}));
    if (started == 0) {
        return {true, "launcher", std::nullopt, started, std::nullopt};
    }
    return restart_with_stop(runtime, false);
}

bool verify_restart(RuntimePort& runtime) {
    for (int attempt = 0; attempt < 30; ++attempt) {
        const auto present = runtime.socket_state(primary_profile());
        if (present && *present && remote_round_trip(runtime)) {
            return true;
        }
        if (attempt + 1 < 30) {
            std::this_thread::sleep_for(500ms);
        }
    }
    return false;
}

}  // namespace

core::HelperEnvelope recover(const HelperScope& scope, RuntimePort& runtime, const core::Clock& clock) {
    const auto repair = repair_socket(scope, runtime);
    JsonObject fields{{"host", scope.host_name()}, {"socketRepair", nullable(repair.detail)}};
    if (repair.healthy || repair.ok) {
        if (repair.relay == "connected") {
            if (repair.repaired_to) {
                fields.emplace_back("repairedTo", *repair.repaired_to);
                fields.emplace_back("pid", repair.pid ? Json(*repair.pid) : Json{});
            }
            return envelope("recover", true, std::nullopt, std::move(fields));
        }
        if (repair.relay != "disabled" && repair.relay != "errored") {
            return envelope("recover", false, "relay state unknown");
        }
    }
    if (repair.attempted && !repair.ok) {
        return envelope("recover", false, "bound socket repair unsuccessful", std::move(fields));
    }
    const auto path = state_file(scope, "recovery.json");
    const auto now = clock.wall_ms();
    if (cooldown_active(path, RECOVERY_STAMP, core::RECOVERY_COOLDOWN_MS, now)) {
        return envelope("recover", false, "cooldown active", std::move(fields));
    }
    if (auto detail = idle_gate_detail(runtime)) {
        return envelope("recover", false, std::move(detail), std::move(fields));
    }
    const auto present = runtime.socket_state(primary_profile());
    if (!present) {
        return envelope("recover", false, "control socket state unknown", std::move(fields));
    }
    if (!write_cooldown(path, RECOVERY_STAMP, now)) {
        return envelope("recover", false, "recovery attempt record failed",
                        {{"cooldown", "failed:state write failed"}});
    }
    std::string_view started_by = "cli";
    core::Result<ProcessOutput, RuntimeError> output = RuntimeError::unresolved;
    if (*present) {
        output = runtime.fixed_operation(core::fixed::NativeRemoteEnable{primary_profile()});
    } else {
        output = runtime.fixed_operation(core::fixed::DaemonLauncher{core::DaemonLauncherAction::start});
        if (output && output->code == 0 && !output->timed_out) {
            started_by = "launcher";
        } else {
            output = runtime.fixed_operation(core::fixed::NativeRemoteRecover{primary_profile()});
        }
    }
    fields.emplace_back("startedBy", started_by);
    fields.emplace_back("cooldown", "ok");
    if (!output) {
        return envelope("recover", false, std::string(runtime_detail(output.error())), std::move(fields));
    }
    fields.emplace_back("exitCode", output->code ? Json(*output->code) : Json{});
    fields.emplace_back("timedOut", output->timed_out);
    bool ok = false;
    if (command_succeeded(*output)) {
        const auto relay = rpc_handshake(runtime);
        ok = relay && *relay == "connected";
    }
    return envelope("recover", ok, ok ? std::nullopt : std::optional<std::string>{
                        "recovery command or relay readback failed"}, std::move(fields));
}

core::HelperEnvelope restart_daemon(const HelperScope& scope, RuntimePort& runtime, const core::Clock& clock) {
    const auto now = clock.wall_ms();
    const auto path = state_file(scope, "daemon-restart.json");
    JsonObject fields{{"host", scope.host_name()}};
    if (cooldown_active(path, RESTART_STAMP, core::DAEMON_RESTART_COOLDOWN_MS, now)) {
        return envelope("restart-daemon", false, "cooldown active", std::move(fields));
    }
    if (!daemon_credential_report(scope).stale) {
        return envelope("restart-daemon", false,
                        "credential-mtime daemon restart requires proven stale evidence", std::move(fields));
    }
    if (auto detail = idle_gate_detail(runtime)) {
        return envelope("restart-daemon", false, std::move(detail), std::move(fields));
    }
    if (!write_cooldown(path, RESTART_STAMP, now)) {
        fields.emplace_back("cooldown", "failed:state write failed");
        return envelope("restart-daemon", false, "restart attempt record failed", std::move(fields));
    }
    const auto outcome = replace_daemon(scope, runtime);
    const bool verified = verify_restart(runtime);
    fields.emplace_back("stopExitCode", outcome.stop_code ? Json(*outcome.stop_code) : Json{});
    fields.emplace_back("startExitCode", outcome.start_code ? Json(*outcome.start_code) : Json{});
    fields.emplace_back("startedBy", outcome.started_by);
    fields.emplace_back("socketReleased", outcome.socket_released ? Json(*outcome.socket_released) : Json{});
    fields.emplace_back("cooldown", "ok");
    const bool ok = verified && outcome.replaced;
    std::optional<std::string> detail;
    if (!ok) {
        if (!outcome.socket_released) {
            detail = "control socket release state unknown";
        } else if (outcome.replaced) {
            detail = "the daemon was replaced but never answered";
        } else {
            detail = "the daemon was not replaced; its published socket stayed up";
        }
    }
    return envelope("restart-daemon", ok, std::move(detail), std::move(fields));
}

}  // namespace watchdog::helper
