#include "watchdog/platform/platform.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace watchdog::platform {
namespace {

namespace fs = std::filesystem;
using core::FixedOperation;
using core::HelperInvocation;
using core::ProfileId;
using core::Verb;
using core::VerbNeed;
using Kind = FixedOperationKind;

template <class... Visitors>
struct Visit : Visitors... {
    using Visitors::operator()...;
};

const ProfileId primary = ProfileId::parse("primary").value();
const ProfileId pavlovcik = ProfileId::parse("pavlovcik").value();
const std::array profiles{primary, pavlovcik};
constexpr PlatformError invalid_entrypoint{PlatformErrorKind::invalid_entrypoint};
constexpr PlatformError unresolved{PlatformErrorKind::unresolved};

std::vector<VerbNeed> helper_needs(Verb verb) {
    const auto declared = core::verb_needs(verb);
    std::vector<VerbNeed> needs(declared.begin(), declared.end());
    if (verb == Verb::gateway_reload
        && std::ranges::find(needs, VerbNeed::service_read) == needs.end()) {
        needs.push_back(VerbNeed::service_read);
    }
    return needs;
}

std::string_view backend_name(ConfinementBackend backend) {
    switch (backend) {
        case ConfinementBackend::bubblewrap: return "Bubblewrap";
        case ConfinementBackend::sandbox_exec: return "SandboxExec";
        case ConfinementBackend::landlock: return "Landlock";
        case ConfinementBackend::none: return "None";
    }
    return {};
}

std::string_view need_name(VerbNeed need) {
    switch (need) {
        case VerbNeed::codex_credentials_read: return "CodexCredentialsRead";
        case VerbNeed::codex_credentials_write: return "CodexCredentialsWrite";
        case VerbNeed::socket: return "Socket";
        case VerbNeed::profile_sockets: return "ProfileSockets";
        case VerbNeed::loopback: return "Loopback";
        case VerbNeed::codex_binary: return "CodexBinary";
        case VerbNeed::interpreter: return "Interpreter";
        case VerbNeed::ssh: return "Ssh";
        case VerbNeed::chatgpt: return "Chatgpt";
        case VerbNeed::script_root: return "ScriptRoot";
        case VerbNeed::script_write: return "ScriptWrite";
        case VerbNeed::service_tools: return "ServiceTools";
        case VerbNeed::service_read: return "ServiceRead";
        case VerbNeed::process_table: return "ProcessTable";
        case VerbNeed::launcher: return "Launcher";
    }
    return {};
}

std::set<Kind> fixed_operations_for(Verb verb, std::optional<core::HostId> host) {
    switch (verb) {
        case Verb::inspect:
        case Verb::validate:
        case Verb::validate_all:
        case Verb::adopt:
        case Verb::export_profile:
        case Verb::import_profile:
        case Verb::logs:
        case Verb::config_ensure:
        case Verb::gateway_pool:
        case Verb::refresh_profile:
            return {};
        case Verb::probe:
            return {Kind::version_cli, Kind::version_managed};
        case Verb::cycle: {
            std::set reads{Kind::version_cli, Kind::version_managed, Kind::gateway_listener_read,
                           Kind::gateway_job_read};
            if (host == core::HostId::vps) reads.insert(Kind::gateway_unit_read);
            return reads;
        }
        case Verb::recover:
            return {Kind::version_cli, Kind::version_managed, Kind::daemon_launcher,
                    Kind::native_remote_enable, Kind::native_remote_recover, Kind::bound_socket_read,
                    Kind::publish_bound_socket, Kind::clear_stale_primary_socket,
                    Kind::gateway_listener_read};
        case Verb::restart_daemon:
            return {Kind::version_cli, Kind::version_managed, Kind::daemon_launcher,
                    Kind::native_remote_stop, Kind::native_remote_recover};
        case Verb::update:
            return {Kind::version_cli, Kind::version_managed, Kind::codex_update};
        case Verb::gateway_reload:
            return {Kind::gateway_listener_read, Kind::gateway_job_read,
                    Kind::mac_gateway_definition_reload};
        case Verb::gateway_pool_repair:
            return {Kind::external_only_gateway_pool_repair};
        case Verb::gateway_ensure:
        case Verb::gateway_restart:
            if (!host) return {};
            return {*host == core::HostId::mac ? Kind::gateway_job_read : Kind::gateway_unit_read,
                    verb == Verb::gateway_ensure ? Kind::gateway_ensure_start : Kind::gateway_restart};
    }
    return {};
}

std::set<ProfileId> rpc_profiles_for(const HelperInvocation& invocation,
                                    std::span<const VerbNeed> needs, std::span<const ProfileId> active) {
    if (invocation.verb() == Verb::adopt) {
        return {primary};
    }
    if (std::ranges::find(needs, VerbNeed::profile_sockets) != needs.end()) {
        if (const auto& selected = invocation.profile()) {
            return {*selected};
        }
        return {active.begin(), active.end()};
    }
    if (std::ranges::find(needs, VerbNeed::socket) != needs.end()) {
        return {invocation.profile().value_or(primary)};
    }
    return {};
}

std::vector<ProfileId> read_profiles_for(const std::optional<HelperInvocation>& invocation,
                                         PlatformRole role, std::span<const ProfileId> active) {
    if (role == PlatformRole::controller) {
        return {active.begin(), active.end()};
    }
    if (!invocation) {
        return {};
    }
    switch (invocation->verb()) {
        case Verb::logs:
        case Verb::gateway_ensure:
        case Verb::gateway_restart:
            return {};
        case Verb::inspect:
        case Verb::probe:
        case Verb::cycle:
        case Verb::validate_all:
            return {active.begin(), active.end()};
        case Verb::validate:
        case Verb::refresh_profile:
        case Verb::export_profile:
        case Verb::import_profile:
            return {*invocation->profile()};
        case Verb::adopt:
        case Verb::gateway_pool_repair:
        case Verb::config_ensure:
        case Verb::recover:
        case Verb::restart_daemon:
        case Verb::update:
        case Verb::gateway_reload:
        case Verb::gateway_pool:
            return {primary};
    }
    return {};
}

bool has_path_prefix(const fs::path& path, const fs::path& prefix) {
    return std::ranges::mismatch(path, prefix).in2 == prefix.end();
}

}  // namespace

bool uses_account_snapshot(Verb verb) noexcept {
    switch (verb) {
        case Verb::inspect:
        case Verb::probe:
        case Verb::cycle:
        case Verb::validate:
        case Verb::validate_all:
        case Verb::refresh_profile:
        case Verb::adopt:
        case Verb::export_profile:
        case Verb::import_profile:
        case Verb::restart_daemon:
        case Verb::gateway_pool_repair:
            return true;
        case Verb::logs:
        case Verb::update:
        case Verb::recover:
        case Verb::config_ensure:
        case Verb::gateway_reload:
        case Verb::gateway_pool:
        case Verb::gateway_ensure:
        case Verb::gateway_restart:
            return false;
    }
    return true;
}

std::string_view as_str(PlatformRole role) noexcept {
    switch (role) {
        case PlatformRole::controller: return "controller";
        case PlatformRole::helper: return "helper";
        case PlatformRole::supervisor: return "supervisor";
        case PlatformRole::worker: return "worker";
    }
    return {};
}

CapabilityDenial CapabilityDenial::unresolved(std::string_view operation, VerbNeed need) {
    return {std::string(operation), need, ConfinementBackend::none,
            "backend enforcement is not implemented in the shared foundation"};
}

int PlatformError::exit_code() const noexcept {
    return kind == PlatformErrorKind::invalid_entrypoint ? INVALID_ENTRYPOINT_EXIT_CODE
                                                         : UNRESOLVED_BACKEND_EXIT_CODE;
}

std::string error_message(const PlatformError& error) {
    switch (error.kind) {
        case PlatformErrorKind::unresolved: return "confinement backend is unresolved";
        case PlatformErrorKind::capability:
            if (const auto& denial = error.denial) {
                return "capability denied: capability " + std::string(need_name(denial->need)) +
                    " denied for " + denial->operation + " by " +
                    std::string(backend_name(denial->backend)) + ": " + denial->detail;
            }
            return "capability denied";
        case PlatformErrorKind::invalid_entrypoint: return "entrypoint arguments are invalid";
        case PlatformErrorKind::mixed_release_target:
            return "release target does not match the execution target";
        case PlatformErrorKind::mixed_protocol_identity:
            return "release protocol identity is mixed or unsupported";
    }
    return {};
}

core::Result<PlatformHandshake, PlatformError> PlatformHandshake::make(
    PlatformRole role, core::ReleasePin release, std::uint32_t protocol_version) {
    if (protocol_version != core::NATIVE_PROTOCOL_VERSION) {
        return PlatformError{PlatformErrorKind::mixed_protocol_identity};
    }
    return PlatformHandshake{role, {std::move(release), protocol_version}};
}

EnforcedCapabilities::EnforcedCapabilities(std::span<const VerbNeed> needs)
    : capabilities_(needs.begin(), needs.end()) {}

bool EnforcedCapabilities::allows(VerbNeed need) const {
    return capabilities_.contains(need);
}

std::vector<VerbNeed> EnforcedCapabilities::missing(std::span<const VerbNeed> needs) const {
    std::vector<VerbNeed> result;
    std::ranges::copy_if(needs, std::back_inserter(result),
                         [this](VerbNeed need) { return !allows(need); });
    return result;
}

core::Result<void, CapabilityDenial> EnforcedCapabilities::assert_operation(
    const FixedOperation& operation) const {
    for (const auto need : fixed_operation_needs(operation)) {
        if (!allows(need)) {
            return CapabilityDenial::unresolved(fixed_operation_name(operation), need);
        }
    }
    return {};
}

HelperContext::HelperContext(core::ExecutionTarget target, fs::path home,
                             core::NativeIdentity identity, EnforcedCapabilities capabilities,
                             HelperInvocation invocation)
    : target_(target), home_(std::move(home)), identity_(std::move(identity)),
      capabilities_(std::move(capabilities)), invocation_(std::move(invocation)) {}

core::Result<HelperContext, PlatformError> HelperContext::from_platform(
    core::ExecutionTarget target, fs::path home, core::NativeIdentity identity,
    EnforcedCapabilities capabilities, HelperInvocation invocation,
    std::optional<accounts::AccountSnapshot> snapshot) {
    if (identity.protocol_version != core::NATIVE_PROTOCOL_VERSION) {
        return PlatformError{PlatformErrorKind::mixed_protocol_identity};
    }
    if (identity.release.target() != target.native_target()) {
        return PlatformError{PlatformErrorKind::mixed_release_target};
    }
    const auto missing = capabilities.missing(core::verb_needs(invocation.verb()));
    if (!missing.empty()) {
        return PlatformError{PlatformErrorKind::capability,
            CapabilityDenial{std::string(core::as_str(invocation.verb())), missing.front(),
                             ConfinementBackend::none, "required capability is absent"}};
    }
    if (snapshot && invocation.profile() &&
        std::ranges::find(snapshot->profiles(), *invocation.profile(), &accounts::Profile::id)
            == snapshot->profiles().end()) {
        return unresolved;
    }
    HelperContext context(target, std::move(home), std::move(identity), std::move(capabilities),
                          std::move(invocation));
    context.account_snapshot_ = std::move(snapshot);
    return context;
}

core::Result<void, PlatformError> controller_entry_arguments(std::span<const std::string> args) {
    if (args.empty()) {
        return {};
    }
    return invalid_entrypoint;
}

core::Result<HelperInvocation, PlatformError> helper_entry_arguments(
    std::span<const std::string> args) {
    auto invocation = HelperInvocation::parse(args);
    if (!invocation) {
        return invalid_entrypoint;
    }
    return std::move(*invocation);
}

std::array<FixedOperation, 3> cycle_read_operations() {
    return {core::fixed::GatewayListenerRead{}, core::fixed::GatewayJobRead{}, core::fixed::GatewayUnitRead{}};
}

FixedOperationKind fixed_operation_kind(const FixedOperation& operation) {
    using namespace core::fixed;
    return std::visit(Visit{
        [](const VersionRead& read) { return read.kind == core::VersionReadKind::cli
            ? Kind::version_cli : Kind::version_managed; },
        [](const NativeOwnerDaemonStart&) { return Kind::native_owner_daemon_start; },
        [](const NativeOwnerDaemonStop&) { return Kind::native_owner_daemon_stop; },
        [](const NativeRemoteEnable&) { return Kind::native_remote_enable; },
        [](const NativeRemoteRecover&) { return Kind::native_remote_recover; },
        [](const NativeRemoteStop&) { return Kind::native_remote_stop; },
        [](const CodexUpdate&) { return Kind::codex_update; },
        [](const DaemonLauncher&) { return Kind::daemon_launcher; },
        [](const GatewayListenerRead&) { return Kind::gateway_listener_read; },
        [](const GatewayJobRead&) { return Kind::gateway_job_read; },
        [](const GatewayUnitRead&) { return Kind::gateway_unit_read; },
        [](const GatewayEnsureStart&) { return Kind::gateway_ensure_start; },
        [](const GatewayRestart&) { return Kind::gateway_restart; },
        [](const BoundSocketRead&) { return Kind::bound_socket_read; },
        [](const PublishBoundSocket&) { return Kind::publish_bound_socket; },
        [](const ClearStalePrimarySocket&) { return Kind::clear_stale_primary_socket; },
        [](const MacGatewayDefinitionReload&) { return Kind::mac_gateway_definition_reload; },
        [](const ExternalOnlyGatewayPoolRepair&) { return Kind::external_only_gateway_pool_repair; },
    }, operation);
}

std::span<const VerbNeed> fixed_operation_needs(const FixedOperation& operation) {
    using enum VerbNeed;
    static constexpr std::array version{codex_credentials_read, codex_binary};
    static constexpr std::array remote{codex_credentials_read, socket, codex_binary};
    static constexpr std::array update{codex_credentials_read, codex_binary, chatgpt};
    static constexpr std::array launch{launcher};
    static constexpr std::array read{service_read};
    static constexpr std::array bound{process_table};
    static constexpr std::array publish{socket, process_table};
    static constexpr std::array service{service_tools};
    static constexpr std::array pool{codex_credentials_read, codex_credentials_write, script_root,
                                     script_write, interpreter, loopback, chatgpt};
    switch (fixed_operation_kind(operation)) {
        case Kind::version_cli:
        case Kind::version_managed: return version;
        case Kind::native_owner_daemon_start:
        case Kind::native_owner_daemon_stop:
        case Kind::native_remote_enable:
        case Kind::native_remote_recover:
        case Kind::native_remote_stop: return remote;
        case Kind::codex_update: return update;
        case Kind::daemon_launcher: return launch;
        case Kind::gateway_listener_read:
        case Kind::gateway_unit_read:
        case Kind::gateway_job_read: return read;
        case Kind::bound_socket_read: return bound;
        case Kind::publish_bound_socket:
        case Kind::clear_stale_primary_socket: return publish;
        case Kind::gateway_ensure_start:
        case Kind::gateway_restart:
        case Kind::mac_gateway_definition_reload: return service;
        case Kind::external_only_gateway_pool_repair: return pool;
    }
    return {};
}

std::string_view fixed_operation_name(const FixedOperation& operation) {
    switch (fixed_operation_kind(operation)) {
        case Kind::version_cli:
        case Kind::version_managed: return "version-read";
        case Kind::native_owner_daemon_start: return "native-owner-daemon-start";
        case Kind::native_owner_daemon_stop: return "native-owner-daemon-stop";
        case Kind::native_remote_enable: return "native-remote-enable";
        case Kind::native_remote_recover: return "native-remote-recover";
        case Kind::native_remote_stop: return "native-remote-stop";
        case Kind::codex_update: return "codex-update";
        case Kind::daemon_launcher: return "daemon-launcher";
        case Kind::gateway_listener_read: return "gateway-listener-read";
        case Kind::gateway_job_read: return "gateway-job-read";
        case Kind::gateway_unit_read: return "gateway-unit-read";
        case Kind::gateway_ensure_start: return "gateway-ensure-start";
        case Kind::gateway_restart: return "gateway-restart";
        case Kind::bound_socket_read: return "bound-socket-read";
        case Kind::publish_bound_socket: return "publish-bound-socket";
        case Kind::clear_stale_primary_socket: return "clear-stale-primary-socket";
        case Kind::mac_gateway_definition_reload: return "mac-gateway-definition-reload";
        case Kind::external_only_gateway_pool_repair: return "external-gateway-pool-repair";
    }
    return {};
}

EndpointKind endpoint_for(const core::NetworkRequest& request) {
    using namespace core::network;
    return std::visit(Visit{
        [](const Usage&) { return EndpointKind::usage; },
        [](const UsageCandidate&) { return EndpointKind::usage; },
        [](const LatestStableRelease&) { return EndpointKind::latest_stable_release; },
        [](const SystemOne&) { return EndpointKind::gateway_decision; },
        [](const Notify&) { return EndpointKind::notify; },
        [](const GatewayRead&) { return EndpointKind::gateway_read; },
    }, request);
}

WorkerGrant::WorkerGrant(core::ExecutionTarget target, PlatformRole role,
                         std::optional<HelperInvocation> invocation, fs::path home)
    : target_(target), home_(std::move(home)), role_(role), invocation_(std::move(invocation)) {}

const WorkerGrant::ProfilePaths* WorkerGrant::selected_paths(const ProfileId& profile) const noexcept {
    return selected_profile_paths_ && invocation_ && invocation_->profile() == profile
        ? &*selected_profile_paths_ : nullptr;
}

fs::path WorkerGrant::profile_config_home(const ProfileId& profile) const {
    const auto* paths = selected_paths(profile);
    return paths ? paths->config_home : core::profile_config_home(home_, profile);
}

fs::path WorkerGrant::profile_auth_path(const ProfileId& profile) const {
    const auto* paths = selected_paths(profile);
    return paths ? paths->auth_path : core::profile_path(home_, profile);
}

fs::path WorkerGrant::profile_socket(const ProfileId& profile) const {
    const auto* paths = selected_paths(profile);
    return paths ? paths->socket_path : core::profile_socket(home_, profile);
}

bool WorkerGrant::missing_account_snapshot() const noexcept {
    if (snapshot_refused_) return true;
    if (role_ != PlatformRole::helper || !invocation_ || target_.remote_host() != core::HostId::mac ||
        !uses_account_snapshot(invocation_->verb()) || account_snapshot_) {
        return false;
    }
#ifndef NDEBUG
    // Raw grants at a synthetic home also launch the fixed Rust and canary
    // fixture workers, which have their own admission protocol.
    return home_.native() == target_.home();
#else
    return true;
#endif
}

core::Result<WorkerGrant, PlatformError> WorkerGrant::build(
    core::ExecutionTarget target, PlatformRole role, std::optional<HelperInvocation> invocation,
    fs::path trusted_home, const accounts::Profile* selected_profile,
    std::optional<accounts::AccountSnapshot> snapshot) {
    WorkerGrant grant(target, role, std::move(invocation), std::move(trusted_home));
    std::vector<ProfileId> discovered;
    std::span<const ProfileId> active = profiles;
    if (snapshot) {
        for (const auto& profile : snapshot->profiles()) {
            discovered.push_back(profile.id);
        }
        active = discovered;
        grant.account_snapshot_ = std::move(snapshot);
    }
    const auto admitted = [&](const ProfileId& id) {
        return !grant.account_snapshot_ || std::ranges::find(active, id) != active.end();
    };
    if (selected_profile) {
        grant.selected_profile_paths_ = ProfilePaths{
            selected_profile->config_home, selected_profile->auth_path, selected_profile->socket_path};
    }
    const auto& call = grant.invocation_;
    const auto verb = call ? std::optional(call->verb()) : std::nullopt;
    const auto needs = [&](VerbNeed need) {
        return std::ranges::find(grant.needs_, need) != grant.needs_.end();
    };
    if (role == PlatformRole::controller) {
        grant.needs_ = {VerbNeed::codex_credentials_read, VerbNeed::codex_binary};
        grant.endpoints_ = {EndpointKind::usage, EndpointKind::latest_stable_release,
                            EndpointKind::gateway_decision, EndpointKind::notify,
                            EndpointKind::gateway_read};
        grant.fixed_operations_ = {Kind::version_cli};
        grant.rpc_profiles_.insert(profiles.begin(), profiles.end());
    } else if ((role == PlatformRole::helper || role == PlatformRole::worker) && call) {
        grant.needs_ = helper_needs(*verb);
        if (needs(VerbNeed::chatgpt)) {
            grant.endpoints_.insert(EndpointKind::usage);
        }
        if (needs(VerbNeed::loopback)) {
            grant.endpoints_.insert(EndpointKind::gateway_read);
        }
        grant.fixed_operations_ = fixed_operations_for(*verb, target.remote_host());
        grant.rpc_profiles_ = rpc_profiles_for(*call, grant.needs_, active);
        std::erase_if(grant.rpc_profiles_, [&](const ProfileId& id) { return !admitted(id); });
    } else {
        return invalid_entrypoint;
    }

    const auto& home = grant.home_;
    const auto state = core::state_root(home);
    std::set<fs::path> read_roots;
    std::set<fs::path> write_roots;
    if (needs(VerbNeed::codex_credentials_read)) {
        for (const auto& profile : read_profiles_for(call, role, active)) {
            if (admitted(profile)) {
                read_roots.insert(grant.profile_config_home(profile));
            }
        }
        read_roots.insert(state);
        if (admitted(primary)) {
            read_roots.insert(grant.profile_config_home(primary) / "app-server-daemon");
        }
    }
    if (needs(VerbNeed::codex_credentials_write)) {
        if (call && call->profile()) {
            write_roots.insert(grant.profile_config_home(*call->profile()));
        } else if (verb == Verb::config_ensure || verb == Verb::adopt ||
                   verb == Verb::gateway_pool_repair) {
            if (admitted(primary)) {
                write_roots.insert(core::profile_config_home(home, primary));
            }
        } else {
            for (const auto& profile : active) {
                write_roots.insert(core::profile_config_home(home, profile));
            }
        }
        write_roots.insert(state);
    }
    const auto host = target.remote_host();
    fs::path gateway = host ? core::host_config(*host).gateway_repo : "/var/empty";
    fs::path gateway_plist = GATEWAY_PLIST_PATH;
    if (grant.account_snapshot_ && host == core::HostId::mac) {
        const fs::path host_home = target.home();
        gateway = home / gateway.lexically_relative(host_home);
        gateway_plist = home / gateway_plist.lexically_relative(host_home);
    }
    if (needs(VerbNeed::script_root)) {
        read_roots.emplace(gateway);
    }
    if (host == core::HostId::mac && needs(VerbNeed::service_read) &&
        (verb == Verb::cycle || verb == Verb::gateway_reload)) {
        read_roots.insert(gateway_plist);
    }
    if (needs(VerbNeed::script_write)) {
        write_roots.emplace(gateway);
    }
    if (role == PlatformRole::controller || verb == Verb::recover ||
        verb == Verb::restart_daemon || verb == Verb::gateway_reload) {
        write_roots.insert(state);
    }
    grant.read_roots_.assign(read_roots.begin(), read_roots.end());
    grant.write_roots_.assign(write_roots.begin(), write_roots.end());
    grant.metadata_profiles_ = grant.rpc_profiles_;
    if (role != PlatformRole::controller && verb == Verb::inspect && admitted(primary)) {
        grant.metadata_profiles_.insert(primary);
    }
    const auto validated = validate_grant_paths(grant);
    if (!validated) {
        return validated.error();
    }
    return grant;
}

core::Result<WorkerGrant, PlatformError> worker_grant(
    core::ExecutionTarget target, PlatformRole role, std::optional<HelperInvocation> invocation) {
    return WorkerGrant::build(target, role, std::move(invocation), fs::path(target.home()), nullptr);
}

namespace {

bool metadata_missing(const fs::path& path) {
    struct stat info{};
    return ::lstat(path.c_str(), &info) < 0 && errno == ENOENT;
}

bool trusted_state_ancestry(const fs::path& home, const fs::path& state) {
    auto existing = home;
    for (const auto& component : state.lexically_relative(home)) {
        existing /= component;
        struct stat info{};
        if (::lstat(existing.c_str(), &info) < 0) {
            return errno == ENOENT;
        }
        if (!S_ISDIR(info.st_mode) || info.st_uid != ::geteuid() || (info.st_mode & 0022) != 0) {
            return false;
        }
    }
    return true;
}

bool allow_missing_primary_import(const fs::path& home, const fs::path& state,
                                  const accounts::DiscoveryResult& registry) {
    const auto canonical = core::profile_config_home(home, primary);
    const auto alias = home / ".codex-primary";
    const auto retired = state / "retired-accounts";
    const auto marker = retired / primary.value();
    const auto canonical_auth = core::profile_path(home, primary);
    const std::array guarded{home, canonical, canonical_auth, alias, alias / "auth.json",
                             state, retired, marker};
    if (std::ranges::any_of(registry.diagnostics, [&](const auto& diagnostic) {
            return std::ranges::find(guarded, diagnostic.path) != guarded.end();
        })) {
        return false;
    }
    // A registry scan checks retirement for candidate directories. A missing
    // profile directory also needs its marker checked before admission.
    return trusted_state_ancestry(home, state)
        && metadata_missing(marker) && metadata_missing(canonical_auth);
}

}  // namespace

core::Result<WorkerGrant, PlatformError> WorkerGrant::admit_at(
    fs::path home, core::ExecutionTarget target, std::span<const std::string> args, bool use_snapshot) {
    auto invocation = helper_entry_arguments(args);
    if (!invocation) {
        return invocation.error();
    }
    const bool capture = use_snapshot && uses_account_snapshot(invocation->verb());
    if (!capture && !invocation->profile()) {
        return build(target, PlatformRole::helper, std::move(*invocation), std::move(home), nullptr);
    }
    const auto state = core::state_root(home);
    if (capture && !trusted_state_ancestry(home, state)) {
        return unresolved;
    }
    const auto registry = capture ? accounts::AccountRegistry::discover_for_snapshot(home, state)
                                  : accounts::AccountRegistry::discover(home, state);
    const accounts::Profile* selected = nullptr;
    bool first_import = false;
    if (invocation->profile()) {
        const auto it = std::ranges::find(registry.profiles, *invocation->profile(), &accounts::Profile::id);
        if (it != registry.profiles.end() && !it->retired) {
            selected = &*it;
        } else if (invocation->verb() == Verb::import_profile && invocation->profile() == primary &&
                   !invocation->expected_sha256() && allow_missing_primary_import(home, state, registry)) {
            if (capture && !accounts::AccountSnapshot::primary_creation_allowed(home, state)) {
                return invalid_entrypoint;
            }
            first_import = true;
        } else if (!capture || registry.complete) {
            return invalid_entrypoint;
        }
    }
    std::optional<accounts::AccountSnapshot> snapshot;
    if (capture) {
        snapshot = accounts::AccountSnapshot::from_discovery(home, registry, first_import);
        if (!snapshot) {
            // The public CLI also calls admission before checking stdin and reporting a
            // displaced release. Preserve those exit codes. No roots or broker capabilities
            // are issued, and prepare refuses this grant before doing any filesystem work.
            WorkerGrant refusal(target, PlatformRole::helper, std::move(*invocation), std::move(home));
            refusal.snapshot_refused_ = true;
            return refusal;
        }
    }
    return build(target, PlatformRole::helper, std::move(*invocation), std::move(home), selected,
                 std::move(snapshot));
}

core::Result<WorkerGrant, PlatformError> admit_helper(core::ExecutionTarget target,
                                                     std::span<const std::string> args) {
    return WorkerGrant::admit_at(fs::path(target.home()), target, args,
                                target.remote_host() == core::HostId::mac);
}

core::Result<HelperContext, PlatformError> helper_context(core::NativeIdentity identity,
    core::ExecutionTarget target, core::HelperInvocation invocation) {
    const auto capabilities = EnforcedCapabilities(helper_needs(invocation.verb()));
    std::optional<accounts::AccountSnapshot> snapshot;
    if (target.remote_host() == core::HostId::mac && uses_account_snapshot(invocation.verb())) {
        const char* wire = std::getenv(ACCOUNT_SNAPSHOT_ENV);
        if (wire == nullptr) {
            return unresolved;
        }
        const auto size = ::strnlen(wire, accounts::AccountSnapshot::max_wire_bytes + 1);
        snapshot = accounts::AccountSnapshot::decode(target.home(), std::string_view(wire, size));
        if (!snapshot) {
            return unresolved;
        }
    }
    return HelperContext::from_platform(target, fs::path(target.home()), std::move(identity),
                                        capabilities, std::move(invocation), std::move(snapshot));
}

core::Result<void, PlatformError> validate_grant_paths(const WorkerGrant& grant) {
    const auto& home = grant.home();
    std::error_code error;
    const auto canonical = fs::canonical(home, error);
    const auto& canonical_home = error ? home : canonical;
    for (const auto* roots : {&grant.read_roots(), &grant.write_roots()}) {
        for (const auto& root : *roots) {
            if (!root.is_absolute() || !has_path_prefix(root, home) ||
                root.native().find('\0') != std::string::npos ||
                std::ranges::find(root, fs::path("..")) != root.end()) {
                return invalid_entrypoint;
            }
            if (fs::exists(root, error)) {
                const auto resolved = fs::canonical(root, error);
                if (error || !has_path_prefix(resolved, canonical_home)) {
                    return invalid_entrypoint;
                }
            }
        }
    }
    return {};
}

#ifndef NDEBUG
core::Result<WorkerGrant, PlatformError> admit_helper_for_fixture(fs::path home,
    core::ExecutionTarget target, std::span<const std::string> args) {
    return WorkerGrant::admit_at(std::move(home), target, args, false);
}

core::Result<WorkerGrant, PlatformError> admit_helper_snapshot_for_fixture(fs::path home,
    core::ExecutionTarget target, std::span<const std::string> args) {
    auto grant = WorkerGrant::admit_at(std::move(home), target, args, target.remote_host() == core::HostId::mac);
    if (grant && grant->missing_account_snapshot()) {
        return unresolved;
    }
    return grant;
}

bool WorkerGrant::remove_fixed_for_fixture(FixedOperationKind operation) {
    return fixed_operations_.erase(operation) != 0;
}

bool WorkerGrant::remove_rpc_for_fixture(const ProfileId& profile) {
    return rpc_profiles_.erase(profile) != 0;
}

bool WorkerGrant::remove_endpoint_for_fixture(EndpointKind endpoint) {
    return endpoints_.erase(endpoint) != 0;
}

WorkerGrant grant_for_fixture(fs::path home, core::ExecutionTarget target, PlatformRole role,
                              std::optional<HelperInvocation> invocation,
                              std::vector<fs::path> read_roots, std::vector<fs::path> write_roots) {
    auto grant = worker_grant(target, role, std::move(invocation)).value();
    grant.home_ = std::move(home);
    grant.read_roots_ = std::move(read_roots);
    grant.write_roots_ = std::move(write_roots);
    return grant;
}
#endif

}  // namespace watchdog::platform
