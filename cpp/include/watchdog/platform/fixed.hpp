#pragma once

#include "watchdog/platform/platform.hpp"

#include <memory>

namespace watchdog::platform {

[[nodiscard]] std::chrono::milliseconds fixed_timeout(const core::FixedOperation& operation);
[[nodiscard]] core::RuntimeError map_process_error(const core::ProcessError& error);
[[nodiscard]] core::Result<void, core::RuntimeError>
fixed_allowed(const WorkerGrant& grant, const core::FixedOperation& operation);

#ifndef NDEBUG
enum class FixedFixturePhase {
    main, daemon_bootstrap, daemon_retry, gateway_bootout, gateway_bootstrap, gateway_verify,
    publish_socket_recheck,
};

struct FixedFixtureStep {
    core::FixedOperation operation;
    FixedFixturePhase phase;
    core::ProcessOutput output;
};

struct FixedFixtureCall {
    core::FixedOperation operation;
    FixedFixturePhase phase;
    std::filesystem::path program;
    std::vector<std::string> args;
    std::chrono::milliseconds timeout;
    std::size_t max_output_bytes;
    bool stdin_present;
    std::optional<std::map<std::string, std::string>> env;
    std::map<std::string, core::Json> state_snapshots;
};

namespace fixed_detail { struct Executor; }
class FixedFixtureHandle {
public:
    [[nodiscard]] static core::Result<FixedFixtureHandle, core::RuntimeError>
    make(std::vector<FixedFixtureStep> steps);
    [[nodiscard]] std::vector<FixedFixtureCall> calls() const;
    [[nodiscard]] std::size_t remaining() const;
    [[nodiscard]] core::Result<void, core::RuntimeError> assert_consumed() const;

private:
    struct State;
    explicit FixedFixtureHandle(std::shared_ptr<State> state) : state_(std::move(state)) {}
    friend struct fixed_detail::Executor;
    [[nodiscard]] core::Result<core::ProcessOutput, core::RuntimeError> reply(
        const core::FixedOperation& operation, FixedFixturePhase phase,
        const core::ProcessSpec& spec, const std::filesystem::path& home);
    std::shared_ptr<State> state_;
};
#endif

// Reauthorizes the typed operation before resolving any host program or socket.
[[nodiscard]] core::Result<core::ProcessOutput, core::RuntimeError> execute_fixed(
    const WorkerGrant& grant, const core::NativeRelease& release, const core::FixedOperation& operation
#ifndef NDEBUG
    , FixedFixtureHandle* fixture = nullptr
#endif
);

}  // namespace watchdog::platform
