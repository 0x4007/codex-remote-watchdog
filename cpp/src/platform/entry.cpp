#include "watchdog/platform/entry.hpp"

#include "launch_internal.hpp"
#include "watchdog/platform/broker.hpp"
#include "watchdog/platform/release.hpp"
#include "watchdog/platform/resource.hpp"

#include <cstdio>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#include <utility>

namespace watchdog::platform {
namespace {

namespace fs = std::filesystem;
constexpr PlatformError unresolved{PlatformErrorKind::unresolved};

core::Result<fs::path, PlatformError> current_executable() {
#ifdef __APPLE__
    std::vector<char> buffer(1024, '\0');
    auto size = static_cast<std::uint32_t>(buffer.size());
    if (_NSGetExecutablePath(buffer.data(), &size) != 0) {
        buffer.resize(size);
        if (_NSGetExecutablePath(buffer.data(), &size) != 0) {
            return unresolved;
        }
    }
    const fs::path raw(buffer.data());
#else
    const fs::path raw("/proc/self/exe");
#endif
    std::error_code error;
    auto canonical = fs::canonical(raw, error);
    if (error) {
        return unresolved;
    }
    return canonical;
}

int stage_failure(const char* stage, PlatformError error) {
    std::fprintf(stderr, "platform=unresolved stage=%s\n", stage);
    return error.exit_code();
}

const char* runtime_debug_name(core::RuntimeError error) {
    switch (error) {
        case core::RuntimeError::unresolved: return "Unresolved";
        case core::RuntimeError::deadline: return "Deadline";
        case core::RuntimeError::denied: return "Denied";
        case core::RuntimeError::missing_api_key: return "MissingApiKey";
        case core::RuntimeError::invalid_request: return "InvalidRequest";
        case core::RuntimeError::transport: return "Transport";
        case core::RuntimeError::protocol: return "Protocol";
        case core::RuntimeError::truncated: return "Truncated";
        case core::RuntimeError::io: return "Io";
    }
    return "Unresolved";
}

int run_supervisor(core::ExecutionTarget target, PlatformRole role,
                   std::optional<core::HelperInvocation> invocation, detail::HelperInput input) {
    auto identity = supervisor_identity();
    if (!identity) {
        return stage_failure("release-identity", unresolved);
    }
    auto& [release, policy_root] = *identity;
    auto grant = worker_grant(target, role, invocation);
    if (!grant) {
        std::fputs("platform=invalid stage=grant\n", stderr);
        return grant.error().exit_code();
    }
    const auto executable = current_executable();
    if (!executable) {
        return stage_failure("current-exe", unresolved);
    }
    const auto args = invocation ? invocation->remote_args() : std::vector<std::string>{};
    auto launch = prepare(*grant, *executable, release.root, policy_root, args, std::move(input));
    if (!launch) {
        return stage_failure("prepare", launch.error());
    }
    auto supervisor = Supervisor::production(std::move(*grant), std::move(release));
    if (!supervisor) {
        if (role == PlatformRole::controller) {
            return unresolved.exit_code();
        }
        return stage_failure("supervisor", unresolved);
    }
    const auto output = run_confined(std::move(*supervisor), std::move(*launch));
    if (role == PlatformRole::controller) {
        const auto report = resource::format_report(resource::read_self_scope()) + "\n";
        (void)std::fwrite(report.data(), 1, report.size(), stderr);
    }
    if (!output) {
        std::fprintf(stderr, "platform=unresolved stage=confined-run error=%s\n",
                     runtime_debug_name(output.error()));
        return unresolved.exit_code();
    }
    if (!output->stdout_bytes.empty()) {
        (void)std::fwrite(output->stdout_bytes.data(), 1, output->stdout_bytes.size(), stdout);
    }
    if (!output->stderr_bytes.empty()) {
        (void)std::fwrite(output->stderr_bytes.data(), 1, output->stderr_bytes.size(), stderr);
    }
    return output->code.value_or(1);
}

}  // namespace

core::Result<std::pair<core::NativeRelease, fs::path>, PlatformError> supervisor_identity() {
    const auto executable = current_executable();
    if (!executable || !executable->has_parent_path()) {
        return unresolved;
    }
    const auto root = executable->parent_path();
    const auto manifest = read_manifest(root / MANIFEST_FILE);
    if (!manifest) {
        return unresolved;
    }
    const auto target = core::parse_native_target(manifest->platform);
    if (!target) {
        return PlatformError{PlatformErrorKind::mixed_release_target};
    }
    const auto pin = core::ReleasePin::make(manifest->source_sha, manifest->policy_sha256, *target);
    if (!pin) {
        return PlatformError{PlatformErrorKind::mixed_protocol_identity};
    }
    auto home = root;
    for (int index = 0; index < 6; ++index) {
        const auto parent = home.parent_path();
        if (parent.empty() || parent == home) {
            return unresolved;
        }
        home = parent;
    }
    const auto verified = verify_release(home, *pin);
    if (!verified) {
        return unresolved;
    }
    auto release = core::resolve_native_release(home, *pin);
    if (!release) {
        return unresolved;
    }
    return std::pair{std::move(*release), verified->native.root / "policies/macos"};
}

int run_helper_entry(std::span<const std::string> args, HelperWorkerEngine engine,
                     AccessEnvelopeEncoder encode_access_envelope) {
    if (is_worker_process()) {
        return run_helper_worker(args, engine, encode_access_envelope);
    }
    auto invocation = helper_entry_arguments(args);
    if (!invocation) {
        return invocation.error().exit_code();
    }
    auto input = detail::read_helper_stdin();
    if (!input) {
        return 65;
    }
    return run_supervisor(execution_target_from_environment(), PlatformRole::helper,
                          std::move(*invocation), std::move(*input));
}

int run_controller_entry(std::span<const std::string> args, ControllerWorkerEngine engine) {
    if (is_worker_process()) {
        return run_controller_worker(engine);
    }
    if (const auto accepted = controller_entry_arguments(args); !accepted) {
        return accepted.error().exit_code();
    }
    return run_supervisor(core::ExecutionTarget::local_pi(), PlatformRole::controller,
                          std::nullopt, std::nullopt);
}

}  // namespace watchdog::platform
