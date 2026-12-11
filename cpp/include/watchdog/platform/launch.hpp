#pragma once

#include "watchdog/platform/client.hpp"
#include "watchdog/platform/platform.hpp"

namespace watchdog::platform {

inline constexpr std::string_view WORKER_MARKER_ENV = "WATCHDOG_PLATFORM_WORKER";
inline constexpr std::string_view WORKER_NONCE_ENV = "WATCHDOG_WORKER_NONCE";
inline constexpr int WORKER_CHANNEL_FD = 3;
inline constexpr std::chrono::seconds WORKER_DEADLINE{240};
inline constexpr std::string_view CONFINED_FAILURE_PREFIX = "watchdog-confined-failure ";

class Supervisor;
class BrokerRuntime;

class WorkerLaunch {
public:
#ifndef NDEBUG
    void set_fixture_deadline(std::chrono::milliseconds deadline) { spec_.timeout = deadline; }
#endif

private:
#ifndef NDEBUG
    friend struct LaunchTestAccess;
#endif
    friend core::Result<WorkerLaunch, PlatformError> prepare(
        const WorkerGrant&, const std::filesystem::path&, const std::filesystem::path&,
        const std::filesystem::path&, std::span<const std::string>,
        std::optional<std::vector<std::uint8_t>>);
    friend core::Result<core::ProcessOutput, core::RuntimeError> run_confined(Supervisor, WorkerLaunch);
#ifndef NDEBUG
    friend core::Result<core::ProcessOutput, core::RuntimeError> run_confined_with_bootstrap_nonce(
        Supervisor, WorkerLaunch, std::string);
#endif

    WorkerLaunch(core::ProcessSpec spec, FdChannel parent, io::UniqueFd child, std::string nonce);
    [[nodiscard]] core::Result<core::ProcessOutput, core::RuntimeError> run(
        Supervisor supervisor, std::string nonce);

    core::ProcessSpec spec_;
    FdChannel parent_;
    io::UniqueFd child_;
    std::string nonce_;
};

[[nodiscard]] bool is_worker_process();
[[nodiscard]] core::Result<WorkerLaunch, PlatformError> prepare(
    const WorkerGrant& grant, const std::filesystem::path& worker,
    const std::filesystem::path& release_root, const std::filesystem::path& policy_root,
    std::span<const std::string> worker_args,
    std::optional<std::vector<std::uint8_t>> stdin_bytes = std::nullopt);
[[nodiscard]] core::Result<core::ProcessOutput, core::RuntimeError> run_confined(
    Supervisor supervisor, WorkerLaunch launch);
#ifndef NDEBUG
[[nodiscard]] core::Result<core::ProcessOutput, core::RuntimeError> run_confined_with_bootstrap_nonce(
    Supervisor supervisor, WorkerLaunch launch, std::string nonce);
#endif

[[nodiscard]] core::Result<FdChannel, core::RuntimeError> inherited_channel();
[[nodiscard]] core::Result<std::pair<core::NativeIdentity, core::ExecutionTarget>, core::RuntimeError>
bootstrap_worker(BrokerRuntime& runtime, PlatformRole expected_role,
                 std::span<const std::string> expected_args);
[[nodiscard]] core::Result<HelperContext, PlatformError> helper_context(
    core::NativeIdentity identity, core::ExecutionTarget target, core::HelperInvocation invocation);
[[nodiscard]] core::ExecutionTarget execution_target_from_environment();

// Each callback is linked by its binary and reached only after private-channel bootstrap.
using HelperWorkerEngine = int (*)(const HelperContext&, const core::HelperRequest&, core::RuntimePort&);
using ControllerWorkerEngine = int (*)(core::ExecutionTarget, core::RuntimePort&);

[[nodiscard]] int run_helper_worker(std::span<const std::string> args, HelperWorkerEngine engine,
                                    AccessEnvelopeEncoder encode_access_envelope = nullptr);
[[nodiscard]] int run_controller_worker(ControllerWorkerEngine engine);

}  // namespace watchdog::platform
