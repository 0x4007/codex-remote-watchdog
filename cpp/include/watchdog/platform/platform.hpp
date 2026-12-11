#pragma once

#include "watchdog/core/runtime.hpp"
#include "watchdog/core/verb.hpp"

#include <array>
#include <filesystem>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace watchdog::platform {

inline constexpr int UNRESOLVED_BACKEND_EXIT_CODE = 78;
inline constexpr int INVALID_ENTRYPOINT_EXIT_CODE = 64;
#ifdef __APPLE__
inline constexpr std::uint32_t MAX_PLATFORM_PID = 99'999;
#else
inline constexpr std::uint32_t MAX_PLATFORM_PID = 4'194'304;
#endif

[[nodiscard]] constexpr bool valid_platform_pid(std::uint32_t pid) noexcept {
    return pid > 0 && pid <= MAX_PLATFORM_PID;
}

enum class PlatformRole { controller, helper, supervisor, worker };
[[nodiscard]] std::string_view as_str(PlatformRole role) noexcept;

enum class ConfinementBackend { bubblewrap, sandbox_exec, landlock, none };
enum class EnforcementStatus { enforced, unresolved, unavailable };

struct ConfinementPlan {
    PlatformRole role;
    std::optional<std::filesystem::path> backend_path;
    ConfinementBackend backend;
    EnforcementStatus status;
    std::vector<core::VerbNeed> needs;
    bool operator==(const ConfinementPlan&) const = default;
};

struct CapabilityDenial {
    std::string operation;
    core::VerbNeed need;
    ConfinementBackend backend;
    std::string detail;
    [[nodiscard]] static CapabilityDenial unresolved(std::string_view operation, core::VerbNeed need);
    bool operator==(const CapabilityDenial&) const = default;
};

enum class PlatformErrorKind {
    unresolved, capability, invalid_entrypoint, mixed_release_target, mixed_protocol_identity,
};

struct PlatformError {
    PlatformErrorKind kind;
    std::optional<CapabilityDenial> denial{};
    [[nodiscard]] int exit_code() const noexcept;
    bool operator==(const PlatformError&) const = default;
};

[[nodiscard]] std::string error_message(const PlatformError& error);

struct PlatformHandshake {
    PlatformRole role;
    core::NativeIdentity identity;

    [[nodiscard]] static core::Result<PlatformHandshake, PlatformError> make(
        PlatformRole role, core::ReleasePin release, std::uint32_t protocol_version);
    bool operator==(const PlatformHandshake&) const = default;
};

class HelperContext;
class EnforcedCapabilities {
public:
    [[nodiscard]] bool allows(core::VerbNeed need) const;
    [[nodiscard]] std::vector<core::VerbNeed> missing(std::span<const core::VerbNeed> needs) const;
    [[nodiscard]] core::Result<void, CapabilityDenial> assert_operation(
        const core::FixedOperation& operation) const;
    bool operator==(const EnforcedCapabilities&) const = default;

private:
#ifndef NDEBUG
    friend struct PlatformTestAccess;
#endif
    friend core::Result<HelperContext, PlatformError> helper_context(
        core::NativeIdentity, core::ExecutionTarget, core::HelperInvocation);
    explicit EnforcedCapabilities(std::span<const core::VerbNeed> needs);

    std::set<core::VerbNeed> capabilities_;
};

class HelperContext {
public:
    [[nodiscard]] core::ExecutionTarget target() const noexcept { return target_; }
    [[nodiscard]] const std::filesystem::path& home() const noexcept { return home_; }
    [[nodiscard]] const core::NativeIdentity& identity() const noexcept { return identity_; }
    [[nodiscard]] const EnforcedCapabilities& capabilities() const noexcept { return capabilities_; }
    [[nodiscard]] const core::HelperInvocation& invocation() const noexcept { return invocation_; }
    [[nodiscard]] const std::optional<accounts::AccountSnapshot>& account_snapshot() const noexcept {
        return account_snapshot_;
    }
    bool operator==(const HelperContext&) const = default;

private:
#ifndef NDEBUG
    friend struct PlatformTestAccess;
#endif
    friend core::Result<HelperContext, PlatformError> helper_context(
        core::NativeIdentity, core::ExecutionTarget, core::HelperInvocation);
    [[nodiscard]] static core::Result<HelperContext, PlatformError> from_platform(
        core::ExecutionTarget target, std::filesystem::path home, core::NativeIdentity identity,
        EnforcedCapabilities capabilities, core::HelperInvocation invocation,
        std::optional<accounts::AccountSnapshot> snapshot = std::nullopt);
    HelperContext(core::ExecutionTarget target, std::filesystem::path home,
                  core::NativeIdentity identity, EnforcedCapabilities capabilities,
                  core::HelperInvocation invocation);

    core::ExecutionTarget target_;
    std::filesystem::path home_;
    core::NativeIdentity identity_;
    EnforcedCapabilities capabilities_;
    core::HelperInvocation invocation_;
    std::optional<accounts::AccountSnapshot> account_snapshot_;
};

inline constexpr char ACCOUNT_SNAPSHOT_ENV[] = "WATCHDOG_ACCOUNT_SNAPSHOT";
[[nodiscard]] bool uses_account_snapshot(core::Verb verb) noexcept;

[[nodiscard]] core::Result<void, PlatformError> controller_entry_arguments(
    std::span<const std::string> args);
[[nodiscard]] core::Result<core::HelperInvocation, PlatformError> helper_entry_arguments(
    std::span<const std::string> args);

[[nodiscard]] std::array<core::FixedOperation, 3> cycle_read_operations();
[[nodiscard]] std::span<const core::VerbNeed> fixed_operation_needs(
    const core::FixedOperation& operation);

enum class EndpointKind { usage, latest_stable_release, gateway_decision, notify, gateway_read };

[[nodiscard]] EndpointKind endpoint_for(const core::NetworkRequest& request);

enum class FixedOperationKind {
    version_cli, version_managed, native_owner_daemon_start, native_owner_daemon_stop,
    native_remote_enable, native_remote_recover, native_remote_stop, codex_update,
    daemon_launcher, gateway_listener_read, gateway_job_read, gateway_unit_read,
    gateway_ensure_start, gateway_restart, bound_socket_read,
    publish_bound_socket, clear_stale_primary_socket, mac_gateway_definition_reload,
    external_only_gateway_pool_repair,
};

[[nodiscard]] FixedOperationKind fixed_operation_kind(const core::FixedOperation& operation);
[[nodiscard]] std::string_view fixed_operation_name(const core::FixedOperation& operation);

inline constexpr std::string_view GATEWAY_PLIST_PATH =
    "/Users/nv/Library/LaunchAgents/com.ubiquity.ai.local.plist";
inline constexpr std::uint32_t GATEWAY_JOB_UID = 501;

class WorkerGrant {
public:
    [[nodiscard]] core::ExecutionTarget target() const noexcept { return target_; }
    [[nodiscard]] const std::filesystem::path& home() const noexcept { return home_; }
    [[nodiscard]] PlatformRole role() const noexcept { return role_; }
    [[nodiscard]] const std::optional<core::HelperInvocation>& invocation() const noexcept {
        return invocation_;
    }
    [[nodiscard]] const std::vector<core::VerbNeed>& needs() const noexcept { return needs_; }
    [[nodiscard]] const std::optional<accounts::AccountSnapshot>& account_snapshot() const noexcept {
        return account_snapshot_;
    }
    [[nodiscard]] bool missing_account_snapshot() const noexcept;
    [[nodiscard]] const std::vector<std::filesystem::path>& read_roots() const noexcept {
        return read_roots_;
    }
    [[nodiscard]] const std::vector<std::filesystem::path>& write_roots() const noexcept {
        return write_roots_;
    }
    [[nodiscard]] const std::set<EndpointKind>& endpoints() const noexcept { return endpoints_; }
    [[nodiscard]] const std::set<FixedOperationKind>& fixed_operations() const noexcept {
        return fixed_operations_;
    }
    [[nodiscard]] std::filesystem::path profile_config_home(const core::ProfileId& profile) const;
    [[nodiscard]] std::filesystem::path profile_auth_path(const core::ProfileId& profile) const;
    [[nodiscard]] std::filesystem::path profile_socket(const core::ProfileId& profile) const;
    [[nodiscard]] const std::set<core::ProfileId>& rpc_profiles() const noexcept {
        return rpc_profiles_;
    }
    [[nodiscard]] const std::set<core::ProfileId>& metadata_profiles() const noexcept {
        return metadata_profiles_;
    }
    [[nodiscard]] bool allows_endpoint(EndpointKind kind) const { return endpoints_.contains(kind); }
    [[nodiscard]] bool allows_fixed(FixedOperationKind kind) const { return fixed_operations_.contains(kind); }
    [[nodiscard]] bool allows_rpc(const core::ProfileId& profile) const { return rpc_profiles_.contains(profile); }
    [[nodiscard]] bool allows_socket_metadata(const core::ProfileId& profile) const {
        return metadata_profiles_.contains(profile);
    }
    bool operator==(const WorkerGrant&) const = default;

#ifndef NDEBUG
    bool remove_fixed_for_fixture(FixedOperationKind operation);
    bool remove_rpc_for_fixture(const core::ProfileId& profile);
    bool remove_endpoint_for_fixture(EndpointKind endpoint);
#endif

private:
#ifndef NDEBUG
    friend struct PlatformTestAccess;
#endif
    friend core::Result<WorkerGrant, PlatformError> worker_grant(
        core::ExecutionTarget, PlatformRole, std::optional<core::HelperInvocation>);
    friend core::Result<WorkerGrant, PlatformError> admit_helper(
        core::ExecutionTarget, std::span<const std::string>);
#ifndef NDEBUG
    friend WorkerGrant grant_for_fixture(std::filesystem::path, core::ExecutionTarget,
        PlatformRole, std::optional<core::HelperInvocation>, std::vector<std::filesystem::path>,
        std::vector<std::filesystem::path>);
    friend core::Result<WorkerGrant, PlatformError> admit_helper_for_fixture(
        std::filesystem::path, core::ExecutionTarget, std::span<const std::string>);
    friend core::Result<WorkerGrant, PlatformError> admit_helper_snapshot_for_fixture(
        std::filesystem::path, core::ExecutionTarget, std::span<const std::string>);
#endif
    WorkerGrant(core::ExecutionTarget target, PlatformRole role,
                std::optional<core::HelperInvocation> invocation, std::filesystem::path home);
    [[nodiscard]] static core::Result<WorkerGrant, PlatformError> build(
        core::ExecutionTarget target, PlatformRole role,
        std::optional<core::HelperInvocation> invocation, std::filesystem::path home,
        const accounts::Profile* selected_profile, std::optional<accounts::AccountSnapshot> snapshot = {});
    [[nodiscard]] static core::Result<WorkerGrant, PlatformError> admit_at(
        std::filesystem::path home, core::ExecutionTarget target, std::span<const std::string> args,
        bool use_snapshot);

    struct ProfilePaths {
        std::filesystem::path config_home;
        std::filesystem::path auth_path;
        std::filesystem::path socket_path;
        bool operator==(const ProfilePaths&) const = default;
    };
    [[nodiscard]] const ProfilePaths* selected_paths(const core::ProfileId& profile) const noexcept;

    core::ExecutionTarget target_;
    std::filesystem::path home_;
    PlatformRole role_;
    std::optional<core::HelperInvocation> invocation_;
    std::optional<ProfilePaths> selected_profile_paths_;
    std::optional<accounts::AccountSnapshot> account_snapshot_;
    bool snapshot_refused_ = false;
    std::vector<core::VerbNeed> needs_;
    std::vector<std::filesystem::path> read_roots_;
    std::vector<std::filesystem::path> write_roots_;
    std::set<EndpointKind> endpoints_;
    std::set<FixedOperationKind> fixed_operations_;
    std::set<core::ProfileId> rpc_profiles_;
    std::set<core::ProfileId> metadata_profiles_;
};

[[nodiscard]] core::Result<WorkerGrant, PlatformError> worker_grant(
    core::ExecutionTarget target, PlatformRole role,
    std::optional<core::HelperInvocation> invocation = std::nullopt);

// The trusted supervisor admits profile arguments using the target's registry.
[[nodiscard]] core::Result<WorkerGrant, PlatformError> admit_helper(
    core::ExecutionTarget target, std::span<const std::string> args);

[[nodiscard]] core::Result<void, PlatformError> validate_grant_paths(const WorkerGrant& grant);

#ifndef NDEBUG
// Generic broker fixtures can exercise Linux alias admission on either kernel.
[[nodiscard]] core::Result<WorkerGrant, PlatformError> admit_helper_for_fixture(
    std::filesystem::path home, core::ExecutionTarget target, std::span<const std::string> args);
// Use the production target's account admission with a disposable home.
[[nodiscard]] core::Result<WorkerGrant, PlatformError> admit_helper_snapshot_for_fixture(
    std::filesystem::path home, core::ExecutionTarget target, std::span<const std::string> args);

[[nodiscard]] WorkerGrant grant_for_fixture(
    std::filesystem::path home, core::ExecutionTarget target, PlatformRole role,
    std::optional<core::HelperInvocation> invocation, std::vector<std::filesystem::path> read_roots,
    std::vector<std::filesystem::path> write_roots);
#endif

}  // namespace watchdog::platform
