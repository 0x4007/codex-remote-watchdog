#pragma once

#include "watchdog/core/json.hpp"
#include "watchdog/core/verb.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace watchdog::core {

// Missing field, explicit null, or present value.
template <typename T>
using PresentOption = std::optional<std::optional<T>>;

enum class ProbeStatus {
    ok, daemon_down, codex_missing, framing_error, rpc_error, helper_error, unreachable, timeout,
};
enum class CatalogStatus { ok, not_applicable, unknown, catalog_missing_model };
enum class ValidationClass { valid, invalid, unknown };
enum class CredentialPolicy { host_local };

[[nodiscard]] std::string_view as_str(ProbeStatus status) noexcept;
[[nodiscard]] std::string_view as_str(CatalogStatus status) noexcept;
[[nodiscard]] std::string_view as_str(ValidationClass validation) noexcept;
[[nodiscard]] std::string_view as_str(CredentialPolicy policy) noexcept;
[[nodiscard]] std::optional<ProbeStatus> parse_probe_status(std::string_view value) noexcept;
[[nodiscard]] std::optional<CatalogStatus> parse_catalog_status(std::string_view value) noexcept;
[[nodiscard]] std::optional<ValidationClass> parse_validation_class(std::string_view value) noexcept;
[[nodiscard]] std::optional<CredentialPolicy> parse_credential_policy(std::string_view value) noexcept;

struct DaemonCredentialReport {
    std::optional<std::int64_t> daemon_started_ms;
    std::optional<std::int64_t> credential_mtime_ms;
    bool stale = false;
    bool operator==(const DaemonCredentialReport&) const = default;
};

struct RemoteControlFacts {
    std::string status;
    std::optional<std::string> environment_id;
    JsonObject extra;
    bool operator==(const RemoteControlFacts&) const = default;
};

struct AccountFacts {
    std::optional<std::string> plan_type;
    std::optional<std::string> account_id_hash;
    JsonObject extra;
    bool operator==(const AccountFacts&) const = default;
};

struct RateLimitFacts {
    std::optional<std::string> limit_id;
    std::optional<double> primary_used_percent;
    JsonObject extra;
    bool operator==(const RateLimitFacts&) const = default;
};

struct ThreadFacts {
    std::uint64_t total = 0;
    std::uint64_t active = 0;
    JsonObject extra;
    bool operator==(const ThreadFacts&) const = default;
};

struct CatalogReport {
    CatalogStatus status = CatalogStatus::unknown;
    std::optional<std::string> active_provider;
    std::optional<std::string> configured_model;
    std::optional<bool> configured_model_present;
    std::optional<std::uint64_t> model_count;
    std::optional<bool> provider_catalog_url_set;
    std::optional<bool> provider_catalog_url_is_gateway;
    std::optional<bool> api_key_model_discovery;
    std::optional<std::string> detail;
    JsonObject extra;
    bool operator==(const CatalogReport&) const = default;
};

struct ProbeReport {
    ProbeStatus status = ProbeStatus::helper_error;
    bool socket_present = false;
    std::optional<std::string> codex_path;
    std::optional<std::string> codex_version;
    std::optional<std::string> app_server_version;
    PresentOption<std::string> managed_codex_version;
    std::optional<std::int64_t> initialize_ms;
    std::optional<RemoteControlFacts> remote_control;
    std::optional<AccountFacts> account;
    std::optional<RateLimitFacts> rate_limits;
    std::optional<ThreadFacts> threads;
    PresentOption<DaemonCredentialReport> daemon_credential;
    PresentOption<CatalogReport> catalog;
    std::optional<std::string> detail;
    JsonObject extra;
    [[nodiscard]] bool is_success() const noexcept;
    bool operator==(const ProbeReport&) const = default;
};

struct ProbeInput {
    std::optional<std::int32_t> ssh_exit_code;
    bool timed_out = false;
    std::optional<ProbeReport> report;
    bool operator==(const ProbeInput&) const = default;
};

[[nodiscard]] ProbeStatus classify_probe(const ProbeInput& input) noexcept;
[[nodiscard]] bool is_graceful_skip(ProbeStatus status) noexcept;

struct UsageValidation {
    ProfileId profile;
    ValidationClass classification;
    std::optional<std::uint16_t> http_status;
    std::optional<std::string> detail;
    JsonObject extra;
    bool operator==(const UsageValidation&) const = default;
};

struct CodexVersionStatus {
    std::optional<std::string> cli_version;
    std::optional<std::string> app_server_version;
    std::optional<bool> skew;
    bool restart = false;
    std::optional<std::string> informational;
    JsonObject extra;
    bool operator==(const CodexVersionStatus&) const = default;
};

[[nodiscard]] CodexVersionStatus codex_version_status(std::optional<std::string_view> cli_version,
                                                        std::optional<std::string_view> app_server_version);

struct HelperEnvelope {
    std::optional<std::string> op;
    std::optional<bool> ok;
    std::optional<std::string> detail;
    JsonObject fields;
    bool operator==(const HelperEnvelope&) const = default;
};

enum class DebugFormat { compact, pretty };

[[nodiscard]] std::string debug_string(const HelperEnvelope& envelope,
                                        DebugFormat format = DebugFormat::compact);

enum class ProtocolErrorKind { expected_object, missing_field, duplicate_field, invalid_field };

struct ProtocolError {
    ProtocolErrorKind kind;
    // A schema field name. Never an input key or input value.
    std::string_view field{};
    bool operator==(const ProtocolError&) const = default;
};

[[nodiscard]] Json to_json(const DaemonCredentialReport& report);
[[nodiscard]] Json to_json(const RemoteControlFacts& facts);
[[nodiscard]] Json to_json(const AccountFacts& facts);
[[nodiscard]] Json to_json(const RateLimitFacts& facts);
[[nodiscard]] Json to_json(const ThreadFacts& facts);
[[nodiscard]] Json to_json(const CatalogReport& report);
[[nodiscard]] Json to_json(const ProbeReport& report);
[[nodiscard]] Json to_json(const UsageValidation& validation);
[[nodiscard]] Json to_json(const CodexVersionStatus& status);
[[nodiscard]] Json to_json(const HelperEnvelope& envelope);

[[nodiscard]] Result<DaemonCredentialReport, ProtocolError> daemon_credential_report_from_json(
    const Json& value);
[[nodiscard]] Result<RemoteControlFacts, ProtocolError> remote_control_facts_from_json(const Json& value);
[[nodiscard]] Result<AccountFacts, ProtocolError> account_facts_from_json(const Json& value);
[[nodiscard]] Result<RateLimitFacts, ProtocolError> rate_limit_facts_from_json(const Json& value);
[[nodiscard]] Result<ThreadFacts, ProtocolError> thread_facts_from_json(const Json& value);
[[nodiscard]] Result<CatalogReport, ProtocolError> catalog_report_from_json(const Json& value);
[[nodiscard]] Result<ProbeReport, ProtocolError> probe_report_from_json(const Json& value);
[[nodiscard]] Result<UsageValidation, ProtocolError> usage_validation_from_json(const Json& value);
[[nodiscard]] Result<CodexVersionStatus, ProtocolError> codex_version_status_from_json(const Json& value);
[[nodiscard]] Result<HelperEnvelope, ProtocolError> helper_envelope_from_json(const Json& value);

inline constexpr std::size_t MAX_HELPER_STDIN_BYTES = 256 * 1024;

enum class HelperRequestError { invalid_request };

// The helper process entry transports the invocation in argv and the
// optional payload as raw bytes. The response uses the JSON envelope above.
class HelperRequest {
public:
    [[nodiscard]] static Result<HelperRequest, HelperRequestError> make(
        HelperInvocation invocation, std::optional<std::vector<std::uint8_t>> bytes = std::nullopt);
    [[nodiscard]] const HelperInvocation& invocation() const noexcept { return invocation_; }
    [[nodiscard]] const std::optional<std::vector<std::uint8_t>>& stdin_bytes() const noexcept {
        return stdin_;
    }
    bool operator==(const HelperRequest&) const = default;

private:
    HelperRequest(HelperInvocation invocation, std::optional<std::vector<std::uint8_t>> bytes);

    HelperInvocation invocation_;
    std::optional<std::vector<std::uint8_t>> stdin_;
};

[[nodiscard]] std::string debug_string(const HelperRequest& request);

}  // namespace watchdog::core
