#include "fixed_internal.hpp"

#ifndef NDEBUG
#include "watchdog/io/fd.hpp"

#include <cerrno>
#include <deque>
#include <fcntl.h>
#include <mutex>
#include <sys/stat.h>
#include <unistd.h>

namespace watchdog::platform {
namespace {
namespace fx = core::fixed;
using Phase = FixedFixturePhase;
constexpr std::size_t max_steps = 64;
constexpr std::size_t max_state_bytes = 8192;

bool supported_pair(const core::FixedOperation& op, Phase phase) {
    if (std::holds_alternative<fx::VersionRead>(op) ||
        std::holds_alternative<fx::GatewayListenerRead>(op) ||
        std::holds_alternative<fx::GatewayJobRead>(op) ||
        std::holds_alternative<fx::GatewayUnitRead>(op) ||
        std::holds_alternative<fx::GatewayEnsureStart>(op) ||
        std::holds_alternative<fx::GatewayRestart>(op) ||
        std::holds_alternative<fx::BoundSocketRead>(op)) return phase == Phase::main;
    if (auto remote = std::get_if<fx::NativeRemoteEnable>(&op)) {
        return remote->profile.value() == "primary" && phase == Phase::main;
    }
    if (auto remote = std::get_if<fx::NativeRemoteRecover>(&op)) {
        return remote->profile.value() == "primary" && phase == Phase::main;
    }
    if (auto remote = std::get_if<fx::NativeRemoteStop>(&op)) {
        return remote->profile.value() == "primary" && phase == Phase::main;
    }
    if (auto launcher = std::get_if<fx::DaemonLauncher>(&op)) {
        if (launcher->action == core::DaemonLauncherAction::stop) return false;
#ifdef __APPLE__
        if (phase == Phase::daemon_bootstrap || phase == Phase::daemon_retry) return true;
#endif
        return phase == Phase::main;
    }
#ifdef __APPLE__
    if (std::holds_alternative<fx::MacGatewayDefinitionReload>(op)) {
        return phase == Phase::gateway_bootout || phase == Phase::gateway_bootstrap ||
               phase == Phase::gateway_verify;
    }
#endif
    if (std::holds_alternative<fx::PublishBoundSocket>(op)) return phase == Phase::publish_socket_recheck;
    if (auto external = std::get_if<fx::ExternalOnlyGatewayPoolRepair>(&op)) {
        return external->profile.value() == "primary" && phase == Phase::main;
    }
    return false;
}

std::map<std::string, core::Json> snapshots(const std::filesystem::path& home) {
    std::map<std::string, core::Json> result;
    for (const auto name : {"gateway-recovery.json", "recovery.json", "daemon-restart.json"}) {
        io::UniqueFd fd(::open((core::state_root(home) / name).c_str(),
                               O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
        struct stat info{};
        if (!fd || ::fstat(fd.get(), &info) != 0 || !S_ISREG(info.st_mode) ||
            info.st_size < 0 || static_cast<std::uint64_t>(info.st_size) > max_state_bytes) continue;
        std::array<char, max_state_bytes + 1> bytes{};
        std::size_t used = 0;
        while (used < bytes.size()) {
            const auto n = ::read(fd.get(), bytes.data() + used, bytes.size() - used);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                if (n == 0) {
                    auto parsed = core::parse_json({bytes.data(), used});
                    if (parsed) result.emplace(name, std::move(*parsed));
                }
                break;
            }
            used += static_cast<std::size_t>(n);
        }
    }
    return result;
}
}  // namespace

bool fixed_detail::supported_fixture_operation(const core::FixedOperation& op) {
    if (auto external = std::get_if<fx::ExternalOnlyGatewayPoolRepair>(&op)) {
        return external->profile.value() == "primary";
    }
    return !std::holds_alternative<fx::CodexUpdate>(op) &&
           !std::holds_alternative<fx::NativeOwnerDaemonStart>(op) &&
           !std::holds_alternative<fx::NativeOwnerDaemonStop>(op);
}

struct FixedFixtureHandle::State {
    std::mutex mutex;
    std::deque<FixedFixtureStep> steps;
    std::vector<FixedFixtureCall> calls;
};

core::Result<FixedFixtureHandle, core::RuntimeError> FixedFixtureHandle::make(std::vector<FixedFixtureStep> steps) {
    if (steps.size() > max_steps) return core::RuntimeError::invalid_request;
    auto state = std::make_shared<State>();
    for (auto& step : steps) {
        if (!supported_pair(step.operation, step.phase) ||
            step.output.stdout_bytes.size() > fixed_detail::output_limit ||
            step.output.stderr_bytes.size() > fixed_detail::output_limit) return core::RuntimeError::invalid_request;
        state->steps.push_back(std::move(step));
    }
    return FixedFixtureHandle(std::move(state));
}

std::vector<FixedFixtureCall> FixedFixtureHandle::calls() const {
    const std::lock_guard lock(state_->mutex);
    return state_->calls;
}

std::size_t FixedFixtureHandle::remaining() const {
    const std::lock_guard lock(state_->mutex);
    return state_->steps.size();
}

core::Result<void, core::RuntimeError> FixedFixtureHandle::assert_consumed() const {
    if (remaining() != 0) return core::RuntimeError::invalid_request;
    return {};
}

core::Result<core::ProcessOutput, core::RuntimeError> FixedFixtureHandle::reply(
    const core::FixedOperation& op, Phase phase, const core::ProcessSpec& child,
    const std::filesystem::path& home) {
    const std::lock_guard lock(state_->mutex);
    if (state_->steps.empty() || state_->calls.size() >= max_steps) return core::RuntimeError::invalid_request;
    auto& step = state_->steps.front();
    if (step.operation != op || step.phase != phase) return core::RuntimeError::invalid_request;
    state_->calls.push_back({op, phase, child.program, child.args, child.timeout, child.max_output_bytes,
                             child.stdin_bytes.has_value(), child.env, snapshots(home)});
    auto out = std::move(step.output);
    state_->steps.pop_front();
    return out;
}
}  // namespace watchdog::platform
#endif
