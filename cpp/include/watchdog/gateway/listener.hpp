#pragma once

#include "watchdog/core/runtime.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace watchdog::gateway {

inline constexpr std::uint32_t GATEWAY_JOB_UID = 501;
inline constexpr std::string_view GATEWAY_PLIST_PATH =
    "/Users/nv/Library/LaunchAgents/com.ubiquity.ai.local.plist";
inline constexpr std::string_view GATEWAY_ENDPOINT = "http://127.0.0.1:7999/v1";

enum class GatewayStatus {
    ok, not_applicable, unknown, unavailable, loopback_only, auth_mismatch,
    stale_definition, unsafe_plist, job_unknown,
};
enum class GatewayListenerState { ok, loopback_only, absent, unreachable, unknown };
enum class GatewayAuthExpectation { local_no_auth, auth_required };
enum class GatewayAuthState { ok, mismatch, unknown };
enum class GatewayBindScope { lan, loopback, absent, unknown };

struct GatewayAuthFacts {
    GatewayAuthExpectation expected;
    GatewayAuthState state;
    std::optional<std::uint16_t> status;
    std::optional<std::string> detail;
    core::JsonObject extra;
    bool operator==(const GatewayAuthFacts&) const = default;
};

struct GatewayEvaluation {
    GatewayStatus status;
    std::optional<bool> applicable;
    std::optional<bool> reachable;
    GatewayListenerState listener;
    std::optional<GatewayAuthFacts> auth;
    std::optional<bool> plist_trusted;
    std::optional<bool> job_failed_or_not_running;
    std::optional<bool> stale_definition;
    bool recovery_eligible;
    std::optional<std::string> fingerprint;
    std::optional<std::string> detail;
    core::JsonObject extra;
    std::optional<std::uint16_t> health{};
    std::optional<std::string> unit_state{};
    bool operator==(const GatewayEvaluation&) const = default;
};

struct GatewayListenerFacts {
    GatewayBindScope bind;
    std::optional<bool> reachable;
    bool refused;
    std::optional<GatewayAuthFacts> auth;
    std::optional<std::uint16_t> health{};
    bool operator==(const GatewayListenerFacts&) const = default;
};

struct GatewayJobFacts {
    bool known;
    std::optional<std::string> state;
    std::optional<std::int64_t> last_exit_code;
    std::optional<std::vector<std::string>> arguments;
    std::optional<std::string> plist_path;
    bool operator==(const GatewayJobFacts&) const = default;
};

struct GatewayInput {
    bool host_match;
    bool uid_match;
    std::optional<bool> applicable;
    GatewayListenerState listener;
    std::optional<GatewayAuthFacts> auth;
    std::optional<bool> plist_trusted;
    std::optional<std::string> plist_detail;
    std::optional<GatewayJobFacts> loaded;
    std::optional<std::vector<std::string>> on_disk_arguments;
    std::optional<std::uint16_t> health{};
    bool operator==(const GatewayInput&) const = default;
};

struct PlistTrust {
    bool trusted;
    std::optional<std::string> detail;
    bool operator==(const PlistTrust&) const = default;
};

struct SocketRepairNoop {
    std::string detail;
    bool operator==(const SocketRepairNoop&) const = default;
};

struct SocketRepair {
    std::uint32_t pid;
    std::string socket;
    bool operator==(const SocketRepair&) const = default;
};

using SocketRepairDecision = std::variant<SocketRepairNoop, SocketRepair>;

[[nodiscard]] std::string_view as_str(GatewayStatus status) noexcept;
[[nodiscard]] std::string_view as_str(GatewayListenerState state) noexcept;
[[nodiscard]] std::string_view as_str(GatewayAuthExpectation expected) noexcept;
[[nodiscard]] std::string_view as_str(GatewayAuthState state) noexcept;
[[nodiscard]] std::string_view as_str(GatewayBindScope bind) noexcept;

[[nodiscard]] std::optional<GatewayStatus> parse_gateway_status(std::string_view text) noexcept;
[[nodiscard]] std::optional<GatewayListenerState> parse_gateway_listener_state(
    std::string_view text) noexcept;
[[nodiscard]] std::optional<GatewayAuthExpectation> parse_gateway_auth_expectation(
    std::string_view text) noexcept;
[[nodiscard]] std::optional<GatewayAuthState> parse_gateway_auth_state(std::string_view text) noexcept;

[[nodiscard]] core::Json to_json(const GatewayAuthFacts& facts);
[[nodiscard]] core::Json to_json(const GatewayEvaluation& evaluation);
[[nodiscard]] core::Json to_json(const GatewayListenerFacts& facts);
[[nodiscard]] core::Json to_json(const GatewayJobFacts& facts);
[[nodiscard]] std::optional<GatewayAuthFacts> gateway_auth_facts_from_json(const core::Json& value);
[[nodiscard]] std::optional<GatewayEvaluation> gateway_evaluation_from_json(const core::Json& value);

[[nodiscard]] GatewayAuthFacts classify_gateway_auth(std::optional<std::uint16_t> status,
                                                     GatewayAuthExpectation expected);
[[nodiscard]] std::pair<GatewayListenerState, std::optional<std::string>> classify_gateway_listener(
    const GatewayListenerFacts& facts, bool requires_lan_bind);
[[nodiscard]] bool arguments_equal(std::span<const std::string> left,
                                   std::span<const std::string> right);
[[nodiscard]] bool job_failed_or_not_running(std::string_view state,
                                             std::optional<std::int64_t> last_exit_code);
[[nodiscard]] std::string gateway_fingerprint(std::span<const std::string> loaded,
                                               std::span<const std::string> on_disk);
[[nodiscard]] GatewayEvaluation evaluate_gateway(GatewayInput input);
[[nodiscard]] GatewayEvaluation evaluate_vps_gateway(GatewayListenerState listener,
                                                       std::optional<GatewayAuthFacts> auth);
[[nodiscard]] GatewayEvaluation not_applicable_gateway();
[[nodiscard]] GatewayBindScope parse_listener_bind_scope(std::string_view text, std::uint16_t port);
[[nodiscard]] GatewayJobFacts parse_launchctl_print(std::string_view text);
[[nodiscard]] std::optional<std::vector<std::string>> parse_plist_program_arguments(std::string_view xml);
[[nodiscard]] PlistTrust inspect_trusted_plist(const std::filesystem::path& path, std::uint32_t owner_uid);
[[nodiscard]] std::optional<std::string> bound_socket_from_lsof(std::string_view output);
[[nodiscard]] bool valid_platform_pid(std::uint32_t pid) noexcept;
[[nodiscard]] std::optional<std::string> bound_socket_for_pid(
    std::string_view output, std::uint32_t expected_pid);
[[nodiscard]] std::optional<std::string> bound_socket_for_pid(
    std::span<const std::uint8_t> output, std::uint32_t expected_pid);
[[nodiscard]] SocketRepairDecision socket_repair_target(
    bool published_serving, std::optional<std::string_view> published_target,
    std::optional<std::uint32_t> daemon_pid, std::optional<std::string_view> bound_socket);
[[nodiscard]] std::optional<bool> active_provider_is_local_gateway(std::string_view text);

}  // namespace watchdog::gateway
