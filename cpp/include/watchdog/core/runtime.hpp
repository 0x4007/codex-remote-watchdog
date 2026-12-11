#pragma once

#include "watchdog/core/process.hpp"
#include "watchdog/core/protocol.hpp"
#include "watchdog/core/rpc.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace watchdog::credentials {
struct AccessEnvelope;
}

namespace watchdog::core {

inline constexpr std::uint32_t NATIVE_PROTOCOL_VERSION = 1;
inline constexpr std::size_t MAX_NETWORK_BODY_BYTES = 256 * 1024;
inline constexpr std::size_t MAX_ADMIN_CAPACITY_BODY_BYTES = 2 * 1024 * 1024;
inline constexpr std::uint64_t NETWORK_DEADLINE_MS = PROCESS_DEADLINE_MS;
inline constexpr std::chrono::milliseconds NETWORK_DEADLINE{NETWORK_DEADLINE_MS};

// Safe categories carry no transport or credential details.
enum class RuntimeError {
    unresolved, deadline, denied, missing_api_key, invalid_request, transport, protocol, truncated, io,
};

[[nodiscard]] std::string_view error_message(RuntimeError error) noexcept;

class Clock {
public:
    virtual ~Clock() = default;
    [[nodiscard]] virtual std::int64_t wall_ms() const = 0;
    [[nodiscard]] virtual std::uint64_t monotonic_ms() const = 0;
};

class SystemClock final : public Clock {
public:
    SystemClock();
    [[nodiscard]] std::int64_t wall_ms() const override;
    [[nodiscard]] std::uint64_t monotonic_ms() const override;

private:
    std::chrono::steady_clock::time_point origin_;
};

struct HelperRun {
    ProcessOutput process;
    std::optional<HelperEnvelope> envelope;
    [[nodiscard]] static HelperRun from_process(ProcessOutput process);
    bool operator==(const HelperRun&) const = default;
};

[[nodiscard]] std::string debug_string(const HelperRun& run);

enum class GatewayReadKind { models, auth_status, admin_identity, admin_capacity, upstream_health, health };
enum class NotifyPriority { default_priority, high, urgent };
[[nodiscard]] std::string_view as_str(NotifyPriority priority) noexcept;
[[nodiscard]] std::optional<NotifyPriority> parse_notify_priority(std::string_view text) noexcept;

struct NotifyRequest {
    std::string issue_key;
    std::string title;
    std::string message;
    NotifyPriority priority;
    std::vector<std::string> tags;
    bool operator==(const NotifyRequest&) const = default;
};

struct RepairStateFacts {
    HostId host;
    std::string reason;
    std::optional<std::string> relay_status;
    std::optional<bool> daemon_credential_stale;
    std::optional<std::string> app_server_version;
    std::optional<std::string> codex_version;
    std::optional<std::string> daemon_log_tail;
    std::optional<std::string> pool_state;
    std::uint64_t recovery_attempts;
    bool operator==(const RepairStateFacts&) const = default;
};

[[nodiscard]] Json to_json(const NotifyRequest& request);
[[nodiscard]] Json to_json(const RepairStateFacts& facts);
[[nodiscard]] Result<NotifyRequest, ProtocolError> notify_request_from_json(const Json& value);
[[nodiscard]] Result<RepairStateFacts, ProtocolError> repair_state_facts_from_json(const Json& value);

struct SystemOneRequest {
    RepairStateFacts facts;
    bool operator==(const SystemOneRequest&) const = default;
};

namespace network {

struct Usage {
    ProfileId profile;
    std::string access_token;
    std::string expected_sha256;
    bool operator==(const Usage&) const = default;
};

class UsageCandidate {
public:
    UsageCandidate(const UsageCandidate&) = default;
    UsageCandidate& operator=(const UsageCandidate&) = default;

    // The credentials phase owns the validated data and its wire encoding.
    [[nodiscard]] static Result<UsageCandidate, RuntimeError> make(
        ProfileId profile, std::shared_ptr<const credentials::AccessEnvelope> envelope);
    [[nodiscard]] const ProfileId& profile() const noexcept { return profile_; }
    [[nodiscard]] const credentials::AccessEnvelope& envelope() const noexcept { return *envelope_; }

private:
    UsageCandidate(ProfileId profile, std::shared_ptr<const credentials::AccessEnvelope> envelope);

    ProfileId profile_;
    std::shared_ptr<const credentials::AccessEnvelope> envelope_;
};

struct LatestStableRelease {
    bool operator==(const LatestStableRelease&) const = default;
};

struct SystemOne {
    SystemOneRequest typed_request;
    bool operator==(const SystemOne&) const = default;
};

struct Notify {
    NotifyRequest request;
    bool operator==(const Notify&) const = default;
};

struct GatewayRead {
    GatewayReadKind kind;
    bool operator==(const GatewayRead&) const = default;
};

}  // namespace network

using NetworkRequest = std::variant<network::Usage, network::UsageCandidate,
                                   network::LatestStableRelease, network::SystemOne,
                                   network::Notify, network::GatewayRead>;

[[nodiscard]] std::size_t max_reply_body_bytes(const NetworkRequest& request) noexcept;
[[nodiscard]] std::string debug_string(const NetworkRequest& request);
[[nodiscard]] std::string debug_string(const SystemOneRequest& request);

enum class SafeHeader { location, content_type };

struct HttpReply {
    std::uint16_t status;
    std::vector<std::uint8_t> body;
    std::map<SafeHeader, std::string> headers;
    bool truncated;
    bool operator==(const HttpReply&) const = default;
};

[[nodiscard]] std::string debug_string(const HttpReply& reply);

enum class VersionReadKind { cli, managed_package };
enum class DaemonLauncherAction { start, stop, restart, kickstart };

class VerifiedSocketPath {
public:
    [[nodiscard]] static Result<VerifiedSocketPath, RuntimeError> make(std::filesystem::path path);
    [[nodiscard]] const std::filesystem::path& as_path() const noexcept { return path_; }
    bool operator==(const VerifiedSocketPath&) const = default;

private:
    explicit VerifiedSocketPath(std::filesystem::path path) : path_(std::move(path)) {}

    std::filesystem::path path_;
};

namespace fixed {

struct VersionRead {
    VersionReadKind kind;
    bool operator==(const VersionRead&) const = default;
};
struct NativeOwnerDaemonStart {
    ProfileId profile;
    bool operator==(const NativeOwnerDaemonStart&) const = default;
};
struct NativeOwnerDaemonStop {
    ProfileId profile;
    bool operator==(const NativeOwnerDaemonStop&) const = default;
};
struct NativeRemoteEnable {
    ProfileId profile;
    bool operator==(const NativeRemoteEnable&) const = default;
};
struct NativeRemoteRecover {
    ProfileId profile;
    bool operator==(const NativeRemoteRecover&) const = default;
};
struct NativeRemoteStop {
    ProfileId profile;
    bool operator==(const NativeRemoteStop&) const = default;
};
struct CodexUpdate {
    bool operator==(const CodexUpdate&) const = default;
};
struct DaemonLauncher {
    DaemonLauncherAction action;
    bool operator==(const DaemonLauncher&) const = default;
};
struct GatewayListenerRead {
    bool operator==(const GatewayListenerRead&) const = default;
};
struct GatewayJobRead {
    bool operator==(const GatewayJobRead&) const = default;
};
struct GatewayUnitRead {
    bool operator==(const GatewayUnitRead&) const = default;
};
struct GatewayEnsureStart {
    bool operator==(const GatewayEnsureStart&) const = default;
};
struct GatewayRestart {
    bool operator==(const GatewayRestart&) const = default;
};
struct BoundSocketRead {
    std::uint32_t daemon_pid;
    bool operator==(const BoundSocketRead&) const = default;
};
struct PublishBoundSocket {
    std::uint32_t daemon_pid;
    VerifiedSocketPath socket;
    bool operator==(const PublishBoundSocket&) const = default;
};
struct ClearStalePrimarySocket {
    bool operator==(const ClearStalePrimarySocket&) const = default;
};
struct MacGatewayDefinitionReload {
    bool operator==(const MacGatewayDefinitionReload&) const = default;
};
struct ExternalOnlyGatewayPoolRepair {
    ProfileId profile;
    std::uint64_t timeout_ms;
    bool operator==(const ExternalOnlyGatewayPoolRepair&) const = default;
};

}  // namespace fixed

using FixedOperation = std::variant<
    fixed::VersionRead, fixed::NativeOwnerDaemonStart, fixed::NativeOwnerDaemonStop,
    fixed::NativeRemoteEnable, fixed::NativeRemoteRecover, fixed::NativeRemoteStop,
    fixed::CodexUpdate, fixed::DaemonLauncher, fixed::GatewayListenerRead, fixed::GatewayJobRead,
    fixed::BoundSocketRead, fixed::PublishBoundSocket, fixed::ClearStalePrimarySocket,
    fixed::MacGatewayDefinitionReload, fixed::ExternalOnlyGatewayPoolRepair,
    fixed::GatewayUnitRead, fixed::GatewayEnsureStart, fixed::GatewayRestart>;

class RuntimePort {
public:
    virtual ~RuntimePort() = default;
    [[nodiscard]] virtual Result<HelperRun, RuntimeError> run_helper(
        ExecutionTarget target, const HelperRequest& request, std::chrono::milliseconds deadline) = 0;
    [[nodiscard]] virtual Result<HttpReply, RuntimeError> network(const NetworkRequest& request) = 0;
    [[nodiscard]] virtual Result<std::unique_ptr<RpcPort>, RuntimeError> rpc(const ProfileId& profile) = 0;
    // True means the broker verified the actual profile socket; false means
    // absent, dangling, or non-socket. Unknown or refused state is an error.
    [[nodiscard]] virtual Result<bool, RuntimeError> socket_state(const ProfileId& profile);
    [[nodiscard]] virtual Result<ProcessOutput, RuntimeError> fixed_operation(
        const FixedOperation& operation) = 0;
};

struct NativeIdentity {
    ReleasePin release;
    std::uint32_t protocol_version;
    [[nodiscard]] bool compatible_with(const ReleasePin& expected) const noexcept;
    bool operator==(const NativeIdentity&) const = default;
};

}  // namespace watchdog::core
