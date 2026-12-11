#include "fixed_internal.hpp"
#include "watchdog/io/process.hpp"

#include <algorithm>

namespace watchdog::platform {
using namespace std::chrono_literals;
namespace fx = core::fixed;

std::chrono::milliseconds fixed_timeout(const core::FixedOperation& op) {
    if (const auto* external = std::get_if<fx::ExternalOnlyGatewayPoolRepair>(&op)) {
        return std::chrono::milliseconds(std::clamp<std::uint64_t>(external->timeout_ms, 1, 120'000));
    }
    switch (fixed_operation_kind(op)) {
    case FixedOperationKind::codex_update: return 180s;
    case FixedOperationKind::daemon_launcher: return 60s;
    case FixedOperationKind::native_owner_daemon_start:
    case FixedOperationKind::native_owner_daemon_stop:
    case FixedOperationKind::gateway_ensure_start:
    case FixedOperationKind::native_remote_recover: return 30s;
    case FixedOperationKind::native_remote_enable:
    case FixedOperationKind::native_remote_stop: return 20s;
    case FixedOperationKind::publish_bound_socket:
    case FixedOperationKind::clear_stale_primary_socket: return 10s;
    case FixedOperationKind::mac_gateway_definition_reload:
    case FixedOperationKind::gateway_restart: return 45s;
    default: return 15s;
    }
}

core::RuntimeError map_process_error(const core::ProcessError& error) {
    using K = core::ProcessErrorKind;
    using E = core::RuntimeError;
    switch (error.kind) {
    case K::spawn: return E::denied;
    case K::invalid_output_limit:
    case K::invalid_timeout: return E::invalid_request;
    case K::stdin_timeout:
    case K::wait_timeout: return E::deadline;
    default: return E::io;
    }
}

core::Result<void, core::RuntimeError> fixed_allowed(
    const WorkerGrant& grant, const core::FixedOperation& op) {
    if (!grant.allows_fixed(fixed_operation_kind(op))) return core::RuntimeError::denied;
    for (const auto need : fixed_operation_needs(op)) {
        if (std::ranges::find(grant.needs(), need) == grant.needs().end()) {
            return core::RuntimeError::denied;
        }
    }
    const auto& invocation = grant.invocation();
    const bool allowed = std::visit([&](const auto& action) {
        using T = std::decay_t<decltype(action)>;
        if constexpr (std::is_same_v<T, fx::NativeOwnerDaemonStart> ||
                      std::is_same_v<T, fx::NativeOwnerDaemonStop>) {
            return invocation && invocation->verb() == core::Verb::refresh_profile &&
                   invocation->profile() == action.profile;
        } else if constexpr (std::is_same_v<T, fx::NativeRemoteEnable> ||
                             std::is_same_v<T, fx::NativeRemoteRecover> ||
                             std::is_same_v<T, fx::NativeRemoteStop>) {
            return action.profile.value() == "primary" && invocation &&
                   (invocation->verb() == core::Verb::recover ||
                    invocation->verb() == core::Verb::restart_daemon);
        }
        return true;
    }, op);
    if (!allowed) return core::RuntimeError::denied;
    return {};
}

namespace fixed_detail {
namespace {
#ifdef __APPLE__
constexpr std::string_view daemon_job = "gui/501/com.openai.codex-remote-daemon";
constexpr std::string_view daemon_plist = "/Users/nv/Library/LaunchAgents/com.openai.codex-remote-daemon.plist";
constexpr std::string_view gateway_job = "gui/501/com.ubiquity.ai.local";
#else
constexpr std::string_view gateway_unit = "ai-ubq-fi.service";
#endif

Spec spec(fs::path program, std::vector<std::string> args,
          std::chrono::milliseconds timeout, std::optional<Env> env = std::nullopt) {
    return {std::move(program), std::move(args), timeout, std::nullopt, output_limit, std::move(env)};
}

Result<Spec> launcher_spec(core::DaemonLauncherAction action, std::chrono::milliseconds timeout) {
    using A = core::DaemonLauncherAction;
    if (action == A::stop) return Error::invalid_request;
#ifdef __APPLE__
    std::vector<std::string> args{"kickstart"};
    if (action != A::start) args.emplace_back("-k");
    args.emplace_back(daemon_job);
    return spec("/bin/launchctl", std::move(args), timeout);
#else
    if (action == A::kickstart) return Error::invalid_request;
    return spec("/usr/bin/systemctl",
                {"--user", action == A::start ? "start" : "restart", "codex-remote-daemon.service"},
                timeout);
#endif
}

}  // namespace

Result<fs::path> Executor::resolve_codex() const {
    std::vector<fs::path> candidates{grant.home() / ".local/bin/codex",
                                     grant.home() / ".codex/packages/standalone/current/bin/codex"};
    if (const auto host = grant.target().remote_host()) {
        for (auto candidate : core::host_config(*host).codex) candidates.emplace_back(candidate);
    }
    for (const auto& candidate : candidates) {
        std::error_code error;
        if (fs::is_regular_file(candidate, error)) return candidate;
    }
    return Error::denied;
}

Result<Spec> Executor::fixed_spec(const Operation& op) const {
    auto duration = fixed_timeout(op);
    if (auto bound = std::get_if<fx::BoundSocketRead>(&op)) return socket_read_spec(bound->daemon_pid);
    if (auto launcher = std::get_if<fx::DaemonLauncher>(&op)) return launcher_spec(launcher->action, duration);
    if (std::holds_alternative<fx::GatewayListenerRead>(op)) {
        return spec(lsof, {"-nP", "-iTCP:7999", "-sTCP:LISTEN"}, duration, Env{});
    }
    if (std::holds_alternative<fx::GatewayJobRead>(op)) {
#ifdef __APPLE__
        return spec("/bin/launchctl", {"print", std::string(gateway_job)}, duration, Env{});
#else
        return Error::invalid_request;
#endif
    }
    if (std::holds_alternative<fx::GatewayUnitRead>(op)) {
#ifdef __APPLE__
        return Error::invalid_request;
#else
        if (grant.target().remote_host() != core::HostId::vps) return Error::denied;
        return spec("/usr/bin/systemctl", {"show", "--property=ActiveState", "--value",
                                          std::string(gateway_unit)}, duration, Env{});
#endif
    }
    const bool ensure_start = std::holds_alternative<fx::GatewayEnsureStart>(op);
    if (ensure_start || std::holds_alternative<fx::GatewayRestart>(op)) {
#ifdef __APPLE__
        if (grant.target().remote_host() != core::HostId::mac) return Error::denied;
        std::vector<std::string> args{"kickstart"};
        if (!ensure_start) args.emplace_back("-k");
        args.emplace_back(gateway_job);
        return spec("/bin/launchctl", std::move(args), duration, Env{});
#else
        if (grant.target().remote_host() != core::HostId::vps) return Error::denied;
        return spec("/usr/bin/sudo", {"-n", "/usr/bin/systemctl", ensure_start ? "start" : "restart",
                                     std::string(gateway_unit)}, duration);
#endif
    }
    const auto primary = *core::ProfileId::parse("primary");
    auto codex_home = core::profile_config_home(grant.home(), primary);
    std::vector<std::string> args;
    if (const auto* version = std::get_if<fx::VersionRead>(&op)) {
        if (version->kind == core::VersionReadKind::cli) args = {"--version"};
        else args = {"app-server", "daemon", "version"};
    } else if (const auto* start = std::get_if<fx::NativeOwnerDaemonStart>(&op)) {
        codex_home = grant.profile_config_home(start->profile);
        args = {"app-server", "daemon", "start"};
    } else if (const auto* stop = std::get_if<fx::NativeOwnerDaemonStop>(&op)) {
        codex_home = grant.profile_config_home(stop->profile);
        args = {"app-server", "daemon", "stop"};
    } else if (const auto* enable = std::get_if<fx::NativeRemoteEnable>(&op)) {
        codex_home = core::profile_config_home(grant.home(), enable->profile);
        args = {"remote-control", "start", "--json"};
    } else if (const auto* recover = std::get_if<fx::NativeRemoteRecover>(&op)) {
        codex_home = core::profile_config_home(grant.home(), recover->profile);
        args = {"remote-control", "start", "--json"};
    } else if (const auto* remote_stop = std::get_if<fx::NativeRemoteStop>(&op)) {
        codex_home = core::profile_config_home(grant.home(), remote_stop->profile);
        args = {"remote-control", "stop", "--json"};
    } else if (std::holds_alternative<fx::CodexUpdate>(op)) {
        args = {"update"};
    } else {
        return Error::invalid_request;
    }
    auto program = resolve_codex();
    if (!program) return program.error();
    Env env{{"HOME", grant.home().string()}, {"CODEX_HOME", codex_home.string()}};
    return spec(*program, std::move(args), duration, std::move(env));
}

Result<Output> Executor::run(const Spec& child) const {
#ifndef NDEBUG
    if (fixture) return Error::denied;
#endif
    auto result = io::run_bounded(child);
    if (!result) return map_process_error(result.error());
    return std::move(*result);
}

Result<Output> Executor::run_phase(const Operation& op, Phase phase, const Spec& child) const {
    auto allowed = fixed_allowed(grant, op);
    if (!allowed) return allowed.error();
#ifndef NDEBUG
    if (fixture) return fixture->reply(op, phase, child, grant.home());
#else
    (void)phase;
#endif
    return run(child);
}

Result<Output> Executor::launch_daemon(const fx::DaemonLauncher& launcher) const {
    auto child = fixed_spec(launcher);
    if (!child) return child.error();
    auto first = run_phase(launcher, Phase::main, *child);
#ifdef __APPLE__
    if (first && !first->timed_out && first->code != 0) {
        auto boot = run_phase(launcher, Phase::daemon_bootstrap,
                              spec("/bin/launchctl", {"bootstrap", "gui/501", std::string(daemon_plist)}, 30s));
        if (!boot || boot->timed_out || boot->code != 0) return boot;
        return run_phase(launcher, Phase::daemon_retry, *child);
    }
#endif
    return first;
}

Result<Output> Executor::reload_gateway() const {
#ifdef __APPLE__
    const Operation op = fx::MacGatewayDefinitionReload{};
    auto bootout = run_phase(op, Phase::gateway_bootout,
                             spec("/bin/launchctl", {"bootout", std::string(gateway_job)}, 15s));
    if (!bootout) return bootout.error();
    auto boot = run_phase(op, Phase::gateway_bootstrap,
                          spec("/bin/launchctl", {"bootstrap", "gui/501", std::string(GATEWAY_PLIST_PATH)}, 15s));
    if (!boot || boot->timed_out || boot->code != 0) return boot;
    return run_phase(op, Phase::gateway_verify,
                     spec("/bin/launchctl", {"print", std::string(gateway_job)}, 15s));
#else
    return Error::invalid_request;
#endif
}

Result<Output> Executor::execute(const Operation& op) const {
#ifndef NDEBUG
    if (fixture && !supported_fixture_operation(op)) return Error::denied;
#endif
    if (const auto* value = std::get_if<fx::BoundSocketRead>(&op)) return bound_socket(*value);
    if (const auto* value = std::get_if<fx::PublishBoundSocket>(&op)) return publish_socket(*value);
    if (std::holds_alternative<fx::ClearStalePrimarySocket>(op)) return clear_stale();
    if (const auto* launcher = std::get_if<fx::DaemonLauncher>(&op)) return launch_daemon(*launcher);
    if (std::holds_alternative<fx::MacGatewayDefinitionReload>(op)) return reload_gateway();
    if (const auto* repair = std::get_if<fx::ExternalOnlyGatewayPoolRepair>(&op)) {
        const auto host = grant.target().remote_host();
        if (!host) return Error::invalid_request;
        const auto& config = core::host_config(*host);
        fs::path root(config.gateway_repo);
#ifndef NDEBUG
        if (fixture) {
            auto relative = root.lexically_relative(config.home);
            if (relative.empty() || *relative.begin() == "..") return Error::invalid_request;
            root = grant.home() / relative;
        }
#endif
        return repair_gateway(*repair, root);
    }
    auto child = fixed_spec(op);
    if (!child) return child.error();
    if (std::holds_alternative<fx::CodexUpdate>(op)) {
        child->env->emplace("PATH", grant.home().string() + "/.local/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");
        return run(*child);
    }
    if (std::holds_alternative<fx::NativeOwnerDaemonStart>(op) ||
        std::holds_alternative<fx::NativeOwnerDaemonStop>(op)) return run(*child);
    return run_phase(op, Phase::main, *child);
}

}  // namespace fixed_detail

core::Result<core::ProcessOutput, core::RuntimeError> execute_fixed(
    const WorkerGrant& grant, const core::NativeRelease& release, const core::FixedOperation& op
#ifndef NDEBUG
    , FixedFixtureHandle* fixture
#endif
) {
    auto allowed = fixed_allowed(grant, op);
    if (!allowed) return allowed.error();
    fixed_detail::Executor executor{grant, release
#ifndef NDEBUG
        , fixture
#endif
    };
    std::optional<std::uint32_t> pid;
    if (auto bound = std::get_if<fx::BoundSocketRead>(&op)) pid = bound->daemon_pid;
    if (auto publish = std::get_if<fx::PublishBoundSocket>(&op)) pid = publish->daemon_pid;
    if (pid) {
        if (!valid_platform_pid(*pid)) return core::RuntimeError::invalid_request;
        auto actual = executor.current_daemon_pid();
        if (!actual) return actual.error();
        if (*actual != *pid) return core::RuntimeError::denied;
    }
    return executor.execute(op);
}

}  // namespace watchdog::platform
