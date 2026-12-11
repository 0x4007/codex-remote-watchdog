#pragma once

#include "watchdog/core/runtime.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>

namespace watchdog::state {

using core::NotifyPriority;
using core::NotifyRequest;

inline constexpr std::int64_t NOTIFICATION_COOLDOWN_MS = 6 * 60 * 60'000;
using NotificationReceipts = std::map<std::string, std::int64_t>;

enum class NotificationResult { sent, cooldown, failed };

template <typename Error>
struct DeliveryOutcome {
    NotificationResult status;
    std::optional<Error> error;
};

enum class CooldownErrorKind { io, json, unsupported_version, invalid_state, empty_issue };

struct CooldownError {
    CooldownErrorKind kind;
    std::error_code io_error{};

    [[nodiscard]] std::string message() const;
};

class NotificationCooldown {
public:
    explicit NotificationCooldown(std::filesystem::path file,
                                  std::optional<std::filesystem::path> legacy_state_file = std::nullopt);

    [[nodiscard]] const std::filesystem::path& file() const noexcept { return file_; }

    // Send returns Result<void, Error>. The exclusive lock spans the callback
    // and the durable success receipt. Failed sends return their original error.
    template <typename Send>
    [[nodiscard]] auto deliver_with_cooldown(std::string_view issue, std::int64_t now_ms,
                                            Send&& send) const {
        using SendResult = std::invoke_result_t<Send>;
        using Error = std::remove_cvref_t<decltype(std::declval<SendResult>().error())>;
        using Result = core::Result<DeliveryOutcome<Error>, CooldownError>;
        std::optional<Error> send_error;
        const auto outcome = deliver(issue, now_ms, [&] {
            auto result = std::invoke(std::forward<Send>(send));
            if (result) {
                return true;
            }
            send_error.emplace(std::move(result.error()));
            return false;
        });
        if (!outcome) {
            return Result(outcome.error());
        }
        return Result(DeliveryOutcome<Error>{*outcome, std::move(send_error)});
    }

    [[nodiscard]] core::Result<void, CooldownError> seed(const NotificationReceipts& receipts) const;

private:
    [[nodiscard]] core::Result<NotificationResult, CooldownError> deliver(
        std::string_view issue, std::int64_t now_ms, const std::function<bool()>& send) const;
    [[nodiscard]] core::Result<NotificationReceipts, CooldownError> load() const;
    [[nodiscard]] core::Result<void, CooldownError> persist(const NotificationReceipts& receipts) const;

    std::filesystem::path file_;
    std::optional<std::filesystem::path> legacy_state_file_;
};

[[nodiscard]] std::string fault_issue_key(core::HostId host, std::string_view reason);
[[nodiscard]] std::string credential_issue_key(std::span<const std::string> profiles,
                                                std::optional<std::string_view> account_id_hash);

enum class CredentialAlertKind { refresh_unverified, sharing_unverified };

enum class GatewayDecisionFailureKind {
    missing_key,
    permission_denied,
    timeout,
    transport_error,
    http_error,
    truncated_response,
    invalid_response,
    unavailable,
    invalid_request,
    protocol_error,
    io_error,
};

[[nodiscard]] std::string_view as_str(GatewayDecisionFailureKind kind);
[[nodiscard]] std::optional<GatewayDecisionFailureKind> parse_gateway_decision_failure_kind(
    std::string_view value);

struct GatewayDecisionFailure {
    GatewayDecisionFailureKind kind;
    std::optional<std::uint16_t> http_status;
    bool truncated;

    [[nodiscard]] static GatewayDecisionFailure from_runtime(core::RuntimeError error);
};

enum class UpdateFailureKind { timed_out, non_zero_exit, installed_version_behind, helper_unavailable };

struct UpdateFailure {
    UpdateFailureKind kind;
    std::optional<std::int32_t> exit_code;
};

[[nodiscard]] NotifyRequest build_gateway_decision_failure_alert(
    core::HostId host, GatewayDecisionFailure failure, std::int64_t attempt_ms);
[[nodiscard]] NotifyRequest build_update_failure_alert(
    core::HostId host, std::string_view before, std::string_view latest, std::string_view after,
    UpdateFailure failure, std::int64_t retry_delay_ms);
[[nodiscard]] NotifyRequest build_host_unobservable_alert(core::HostId host, std::string_view status);
[[nodiscard]] NotifyRequest build_repair_alert(core::HostId host, std::string_view reason,
                                              std::string_view detail, std::optional<double> confidence);
[[nodiscard]] NotifyRequest build_credential_alert(std::span<const std::string> profiles,
                                                  std::optional<std::string_view> account_id_hash,
                                                  std::string_view reason,
                                                  std::optional<std::string_view> repair_note,
                                                  std::optional<CredentialAlertKind> kind);

[[nodiscard]] core::Result<NotificationResult, CooldownError> deliver_notification(
    core::RuntimePort& runtime, const NotificationCooldown& cooldown, const NotifyRequest& request,
    std::int64_t now_ms);

}  // namespace watchdog::state
