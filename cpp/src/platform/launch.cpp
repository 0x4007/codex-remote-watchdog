#include "watchdog/platform/launch.hpp"

#include "launch_internal.hpp"
#include "text.hpp"
#include "watchdog/io/process.hpp"
#include "watchdog/platform/broker.hpp"
#include "watchdog/platform/confinement.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <future>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace watchdog::platform {
namespace {

namespace fs = std::filesystem;
using core::RuntimeError;
using core::ProcessOutput;
using core::ProcessSpec;
constexpr PlatformError unresolved{PlatformErrorKind::unresolved};

constexpr core::NativeTarget local_platform() {
#ifdef __APPLE__
    return core::NativeTarget::macos_arm64;
#else
    return core::NativeTarget::linux_arm64;
#endif
}

std::string_view error_name(RuntimeError error) {
    switch (error) {
        case RuntimeError::unresolved: return "unresolved";
        case RuntimeError::deadline: return "deadline";
        case RuntimeError::denied: return "denied";
        case RuntimeError::missing_api_key: return "missing-api-key";
        case RuntimeError::invalid_request: return "invalid_request";
        case RuntimeError::transport: return "transport";
        case RuntimeError::protocol: return "protocol";
        case RuntimeError::truncated: return "truncated";
        case RuntimeError::io: return "io";
    }
    return {};
}

std::string_view bytes_as_text(const std::vector<std::uint8_t>& bytes) {
    return bytes.empty() ? std::string_view{} :
        std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

std::string_view child_envelope_state(const ProcessOutput& output) {
    if (output.timed_out || output.stdout_truncated) {
        return "truncated";
    }
    const auto text = bytes_as_text(output.stdout_bytes);
    if (!core::valid_utf8(text)) {
        return "malformed";
    }
    const auto trimmed = detail::trim_space(text);
    if (trimmed.empty()) {
        return "absent";
    }
    const auto last_break = trimmed.rfind('\n');
    const auto line = detail::trim_space(trimmed.substr(last_break == std::string_view::npos ? 0 : last_break + 1));
    const auto json = core::parse_json(line);
    return json && core::helper_envelope_from_json(*json) ? "parsed" : "malformed";
}

std::optional<std::string_view> child_stage(const ProcessOutput& output) {
    constexpr std::string_view prefix = "platform=unresolved stage=";
    auto text = bytes_as_text(output.stderr_bytes);
    if (!core::valid_utf8(text)) {
        return std::nullopt;
    }
    while (!text.empty()) {
        auto line = detail::trim_space(detail::take_line(text));
        if (!line.starts_with(prefix)) {
            continue;
        }
        line.remove_prefix(prefix.size());
        const auto token = detail::take_word(line);
        if (token == "current-exe") return "current_exe";
        if (token == "release" || token == "release-identity") return "release";
        if (token == "grant" || token == "prepare" || token == "supervisor") return token;
        if (token == "confined-run") return "confined_run";
    }
    return std::nullopt;
}

void emit_confined_failure(RuntimeError error, const ProcessOutput* child) {
    const auto stage = child ? child_stage(*child) : std::nullopt;
    const auto facts = core::JsonObject{
        {"schema", 1},
        {"error", error_name(error)},
        {"childPresent", child != nullptr},
        {"childCode", child && child->code ? core::Json(*child->code) : core::Json()},
        {"childTimedOut", child && child->timed_out},
        {"childStdoutTruncated", child && child->stdout_truncated},
        {"childStderrTruncated", child && child->stderr_truncated},
        {"childEnvelope", child ? child_envelope_state(*child) : "absent"},
        {"childStage", stage ? core::Json(*stage) : core::Json()},
    };
    const auto line = std::string(CONFINED_FAILURE_PREFIX) + core::serialize_json(facts) + "\n";
    (void)std::fwrite(line.data(), 1, line.size(), stderr);
}

core::Result<void, PlatformError> ensure_state_write_root(const WorkerGrant& grant) {
    const auto state = core::state_root(grant.home());
    if (std::ranges::find(grant.write_roots(), state) == grant.write_roots().end()) {
        return {};
    }
    std::error_code error;
    fs::create_directories(state, error);
    if (error || chmod(state.c_str(), 0700) != 0) {
        return unresolved;
    }
    return {};
}

core::Result<std::string, PlatformError> generate_worker_nonce() {
    constexpr std::string_view hex = "0123456789abcdef";
    std::array<std::uint8_t, 32> bytes{};
    const io::UniqueFd random(open("/dev/urandom", O_RDONLY | O_CLOEXEC));
    if (!random) {
        return unresolved;
    }
    std::size_t filled = 0;
    while (filled < bytes.size()) {
        const auto count = read(random.get(), bytes.data() + filled, bytes.size() - filled);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return unresolved;
        }
        filled += static_cast<std::size_t>(count);
    }
    std::string nonce;
    nonce.reserve(2 * bytes.size());
    for (const auto byte : bytes) {
        nonce.push_back(hex[byte >> 4]);
        nonce.push_back(hex[byte & 0x0f]);
    }
    return nonce;
}

bool valid_nonce(std::string_view nonce) {
    return nonce.size() == 64 && std::ranges::all_of(nonce, [](unsigned char byte) {
        return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f') ||
               (byte >= 'A' && byte <= 'F');
    });
}

bool enter_worker_filter() {
#ifdef __linux__
    return static_cast<bool>(linux_confinement::install_worker_seccomp());
#else
    return true;
#endif
}

#ifdef __APPLE__
// Keep resolved Seatbelt parameters at the admitted direct paths even if a
// directory is exchanged for a symlink between discovery and planning.
bool snapshot_roots_match(const WorkerGrant& grant, const fs::path& canonical_home) {
    for (const auto* roots : {&grant.read_roots(), &grant.write_roots()}) {
        for (const auto& root : *roots) {
            std::error_code error;
            const auto resolved = fs::weakly_canonical(root, error);
            if (error || resolved != canonical_home / root.lexically_relative(grant.home())) {
                return false;
            }
        }
    }
    return true;
}

std::optional<std::string> read_seatbelt_profile(const fs::path& path) {
    constexpr std::size_t limit = 16 * 1024;
    const io::UniqueFd file(::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
    struct stat info{};
    if (!file || ::fstat(file.get(), &info) != 0 || !S_ISREG(info.st_mode) ||
        info.st_size <= 0 || info.st_size > static_cast<off_t>(limit)) {
        return std::nullopt;
    }
    std::string bytes(static_cast<std::size_t>(info.st_size) + 1, '\0');
    std::size_t total = 0;
    while (total < bytes.size()) {
        const auto count = ::read(file.get(), bytes.data() + total, bytes.size() - total);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) return std::nullopt;
        if (count == 0) break;
        total += static_cast<std::size_t>(count);
    }
    if (total != static_cast<std::size_t>(info.st_size)) return std::nullopt;
    bytes.resize(total);
    return bytes.find('\0') == bytes.npos ? std::optional{std::move(bytes)} : std::nullopt;
}

bool apply_snapshot_paths(macos::SeatbeltPlan& plan, const WorkerGrant& grant, const fs::path& home) {
    std::error_code error;
    const auto empty = fs::canonical("/var/empty", error);
    if (error || plan.args.size() < 3 || plan.args[0] != "-f" || plan.args[1] != plan.profile) {
        return false;
    }
    // The base planner canonicalizes existing paths. Check the actual argv
    // before launch as well as the filesystem before creating any state root.
    for (const std::string_view param : plan.args) {
        const bool read = param.starts_with("READ_");
        if (!read && !param.starts_with("WRITE_")) continue;
        const auto equals = param.find('=');
        if (equals == param.npos) return false;
        const fs::path path(param.substr(equals + 1));
        if (path == empty) continue;
        const auto& roots = read ? grant.read_roots() : grant.write_roots();
        if (std::ranges::none_of(roots, [&](const fs::path& root) {
                return path == root || path == home / root.lexically_relative(grant.home());
            })) {
            return false;
        }
    }

    const auto& selected = grant.invocation()->profile();
    const std::string_view secondary = selected && selected->value() != "primary"
        ? std::string_view(selected->value()) : "pavlovcik";
    std::vector<std::string> params;
    std::string read_rules;
    for (const auto& profile : grant.account_snapshot()->profiles()) {
        if (profile.id.value() == "primary" || profile.id.value() == secondary) continue;
        if (std::ranges::find(grant.write_roots(), profile.config_home) != grant.write_roots().end()) {
            return false;
        }
        if (std::ranges::find(grant.read_roots(), profile.config_home) == grant.read_roots().end()) continue;
        const auto key = "READ_ACCOUNT_" + std::to_string(params.size() / 2);
        params.emplace_back("-D");
        params.push_back(key + "=" + (home / profile.config_home.filename()).string());
        read_rules += "\n  (subpath (param \"" + key + "\"))";
    }
    if (params.empty()) return true;
    // Extend only the secondary read filter in the verified read-only policy.
    // All account data stays in -D arguments, never in Seatbelt source.
    if (plan.profile.filename() != macos::PROFILE_READ) return false;
    auto policy = read_seatbelt_profile(plan.profile);
    constexpr std::string_view slot = "(subpath (param \"READ_PAVLOVCIK\"))";
    if (!policy) return false;
    const auto pos = policy->find(slot);
    if (pos == policy->npos || pos != policy->rfind(slot)) return false;
    policy->insert(pos + slot.size(), read_rules);
    plan.args[0] = "-p";
    plan.args[1] = std::move(*policy);
    plan.args.insert(std::prev(plan.args.end()), params.begin(), params.end());
    return true;
}
#endif

}  // namespace

WorkerLaunch::WorkerLaunch(ProcessSpec spec, FdChannel parent, io::UniqueFd child, std::string nonce)
    : spec_(std::move(spec)), parent_(std::move(parent)), child_(std::move(child)),
      nonce_(std::move(nonce)) {}

bool is_worker_process() {
    const char* marker = std::getenv(WORKER_MARKER_ENV.data());
    return marker != nullptr && std::string_view(marker) == "1";
}

core::Result<WorkerLaunch, PlatformError> prepare(
    const WorkerGrant& grant, const fs::path& worker, const fs::path& release_root,
    const fs::path& policy_root, std::span<const std::string> worker_args, detail::HelperInput stdin_bytes) {
    if (grant.role() != PlatformRole::controller && grant.role() != PlatformRole::helper) {
        return PlatformError{PlatformErrorKind::invalid_entrypoint};
    }
    if (grant.target().native_target() != local_platform()) {
        return PlatformError{PlatformErrorKind::mixed_release_target};
    }
    if (grant.missing_account_snapshot()) {
        return unresolved;
    }
#ifdef __APPLE__
    fs::path canonical_home;
    if (grant.account_snapshot()) {
        struct stat info{};
        if (::lstat(grant.home().c_str(), &info) != 0 || !S_ISDIR(info.st_mode) ||
            info.st_uid != ::geteuid() || (info.st_mode & 0022) != 0) return unresolved;
        std::error_code error;
        canonical_home = fs::canonical(grant.home(), error);
        if (error || !snapshot_roots_match(grant, canonical_home)) return unresolved;
    }
#endif
    if (const auto ensured = ensure_state_write_root(grant); !ensured) {
        return ensured.error();
    }
    auto nonce = generate_worker_nonce();
    if (!nonce) {
        return nonce.error();
    }
#ifdef __APPLE__
    auto plan = macos::plan(grant, worker, release_root, policy_root);
    if (plan && grant.account_snapshot() && !apply_snapshot_paths(*plan, grant, canonical_home)) {
        return unresolved;
    }
#else
    (void)release_root;
    (void)policy_root;
    auto plan = linux_confinement::plan(grant, worker);
#endif
    if (!plan) {
        return unresolved;
    }
    auto& args = plan->args;
    const auto separator = std::find(args.rbegin(), args.rend(), "--");
    if (separator != args.rend()) {
        args.insert(std::prev(separator.base()), {"--setenv", std::string(WORKER_NONCE_ENV), *nonce});
    }
    args.insert(args.end(), worker_args.begin(), worker_args.end());
    ProcessSpec spec{
        .program = std::move(plan->program),
        .args = std::move(args),
        .timeout = WORKER_DEADLINE,
        .stdin_bytes = std::move(stdin_bytes),
        .max_output_bytes = 4 * 1024 * 1024,
        .env = std::map<std::string, std::string>{{"HOME", grant.home().string()}, {"TMPDIR", "/tmp"},
            {"LANG", "C"}, {"RUST_BACKTRACE", "0"}, {std::string(WORKER_MARKER_ENV), "1"},
            {std::string(WORKER_NONCE_ENV), *nonce}},
    };
    if (grant.account_snapshot()) {
        spec.env->emplace(ACCOUNT_SNAPSHOT_ENV, grant.account_snapshot()->encode());
    }
    auto pair = FdChannel::broker_pair();
    if (!pair) {
        return unresolved;
    }
    return WorkerLaunch(std::move(spec), std::move(pair->first),
                        std::move(pair->second).into_owned_fd(), std::move(*nonce));
}

core::Result<ProcessOutput, RuntimeError> WorkerLaunch::run(Supervisor supervisor, std::string nonce) {
    try {
        supervisor.with_bootstrap_nonce(std::move(nonce));
        auto served = std::async(std::launch::async,
            [supervisor = std::move(supervisor), parent = std::move(parent_)]() mutable {
                return supervisor.serve(std::move(parent));
            });
        auto child = io::run_bounded_with_fd(spec_, std::move(child_), WORKER_CHANNEL_FD);
        if (const auto result = served.get(); !result) {
            emit_confined_failure(result.error(), child ? &*child : nullptr);
            return result.error();
        }
        if (child) {
            return std::move(*child);
        }
        using enum core::ProcessErrorKind;
        switch (child.error().kind) {
            case invalid_timeout:
            case invalid_output_limit: return RuntimeError::invalid_request;
            case spawn: return RuntimeError::denied;
            case wait_timeout:
            case stdin_timeout: return RuntimeError::deadline;
            default: return RuntimeError::io;
        }
    } catch (const std::system_error&) {
        return RuntimeError::io;
    }
}

core::Result<ProcessOutput, RuntimeError> run_confined(Supervisor supervisor, WorkerLaunch launch) {
    auto nonce = std::move(launch.nonce_);
    return launch.run(std::move(supervisor), std::move(nonce));
}

#ifndef NDEBUG
core::Result<ProcessOutput, RuntimeError> run_confined_with_bootstrap_nonce(
    Supervisor supervisor, WorkerLaunch launch, std::string nonce) {
    return launch.run(std::move(supervisor), std::move(nonce));
}
#endif

core::Result<FdChannel, RuntimeError> inherited_channel() {
    io::UniqueFd descriptor(WORKER_CHANNEL_FD);
    const auto flags = fcntl(descriptor.get(), F_GETFL);
    if (flags < 0 || fcntl(descriptor.get(), F_SETFL, flags & ~O_NONBLOCK) < 0) {
        return RuntimeError::io;
    }
    return FdChannel::from_worker_stream(std::move(descriptor));
}

core::Result<std::pair<core::NativeIdentity, core::ExecutionTarget>, RuntimeError> bootstrap_worker(
    BrokerRuntime& runtime, PlatformRole expected_role, std::span<const std::string> expected_args) {
    const char* nonce = std::getenv(WORKER_NONCE_ENV.data());
    if (nonce == nullptr || !valid_nonce(nonce)) {
        return RuntimeError::protocol;
    }
    auto bootstrap = runtime.bootstrap(std::string(nonce));
    if (!bootstrap) {
        return bootstrap.error();
    }
    if (bootstrap->role != as_str(expected_role) ||
        !std::ranges::equal(bootstrap->args, expected_args)) {
        return RuntimeError::protocol;
    }
    const auto target = core::parse_native_target(bootstrap->target);
    if (!target || *target != local_platform()) {
        return RuntimeError::protocol;
    }
    auto execution = core::ExecutionTarget::local_pi();
    if (const auto host = core::parse_host_id(bootstrap->execution_target)) {
        execution = core::ExecutionTarget::remote(*host);
    } else if (bootstrap->execution_target != "pi") {
        return RuntimeError::protocol;
    }
    if (execution.native_target() != *target) {
        return RuntimeError::protocol;
    }
    auto release = core::ReleasePin::make(bootstrap->git_sha, bootstrap->policy_sha256, *target);
    if (!release) {
        return RuntimeError::protocol;
    }
    return std::pair{core::NativeIdentity{std::move(*release), core::NATIVE_PROTOCOL_VERSION}, execution};
}

core::ExecutionTarget execution_target_from_environment() {
    const char* execution = std::getenv("WATCHDOG_EXECUTION_TARGET");
    if (execution != nullptr && std::string_view(execution) == "pi") {
        return core::ExecutionTarget::local_pi();
    }
    return core::ExecutionTarget::remote(
        local_platform() == core::NativeTarget::macos_arm64 ? core::HostId::mac : core::HostId::vps);
}

core::Result<detail::HelperInput, core::HelperRequestError> detail::read_helper_stdin() {
    std::array<std::uint8_t, 8192> buffer{};
    std::vector<std::uint8_t> result;
    while (true) {
        const auto limit = std::min(buffer.size(), core::MAX_HELPER_STDIN_BYTES + 1 - result.size());
        const auto count = read(STDIN_FILENO, buffer.data(), limit);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0 || (count > 0 && result.size() + static_cast<std::size_t>(count) >
                          core::MAX_HELPER_STDIN_BYTES)) {
            return core::HelperRequestError::invalid_request;
        }
        if (count == 0) {
            break;
        }
        result.insert(result.end(), buffer.begin(), buffer.begin() + count);
    }
    return result.empty() ? HelperInput{} : HelperInput{std::move(result)};
}

int run_helper_worker(std::span<const std::string> args, HelperWorkerEngine engine,
                      AccessEnvelopeEncoder encode_access_envelope) {
    if (!is_worker_process() || !enter_worker_filter()) {
        return UNRESOLVED_BACKEND_EXIT_CODE;
    }
    auto invocation = helper_entry_arguments(args);
    if (!invocation) {
        return invocation.error().exit_code();
    }
    auto stdin_bytes = detail::read_helper_stdin();
    if (!stdin_bytes) {
        return 65;
    }
    auto channel = inherited_channel();
    if (!channel) {
        return UNRESOLVED_BACKEND_EXIT_CODE;
    }
    BrokerRuntime runtime(std::move(*channel), encode_access_envelope);
    auto bootstrap = bootstrap_worker(runtime, PlatformRole::helper, args);
    if (!bootstrap) {
        return UNRESOLVED_BACKEND_EXIT_CODE;
    }
    auto& [identity, target] = *bootstrap;
    auto context = helper_context(std::move(identity), target, *invocation);
    if (!context) {
        return context.error().exit_code();
    }
    const auto request = core::HelperRequest::make(std::move(*invocation), std::move(*stdin_bytes));
    if (!request) {
        return 65;
    }
    return engine == nullptr ? UNRESOLVED_BACKEND_EXIT_CODE : engine(*context, *request, runtime);
}

int run_controller_worker(ControllerWorkerEngine engine) {
    if (!is_worker_process() || !enter_worker_filter()) {
        return UNRESOLVED_BACKEND_EXIT_CODE;
    }
    auto channel = inherited_channel();
    if (!channel) {
        return UNRESOLVED_BACKEND_EXIT_CODE;
    }
    BrokerRuntime runtime(std::move(*channel));
    const auto bootstrap = bootstrap_worker(runtime, PlatformRole::controller, {});
    if (!bootstrap) {
        return UNRESOLVED_BACKEND_EXIT_CODE;
    }
    return engine == nullptr ? UNRESOLVED_BACKEND_EXIT_CODE : engine(bootstrap->second, runtime);
}

}  // namespace watchdog::platform
