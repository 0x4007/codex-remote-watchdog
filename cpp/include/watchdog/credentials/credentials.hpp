#pragma once

#include "watchdog/core/protocol.hpp"
#include "watchdog/core/verb.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

namespace watchdog::credentials {

using Bytes = std::span<const std::uint8_t>;

inline constexpr std::string_view AUTH_POLICY = "host-local";
inline constexpr std::string_view ACCESS_SHARING = "access-only-v1";
inline constexpr std::int64_t ACCESS_RENEW_MARGIN_MS = 15 * 60'000;
inline constexpr std::size_t MAX_ACCESS_REQUEST_BYTES = 256 * 1024;
inline constexpr std::string_view LEGACY_CREDENTIAL_REFUSAL =
    "host-local authentication policy: credential transfer and adoption are disabled";

enum class AccessOwnerHost { vps, mac, pi };
enum class SharedProfile { primary };
enum class AccessOperation { export_profile, import_profile, adopt, gateway_pool_repair };
enum class AuthMode { chatgpt_auth_tokens };
enum class CredentialMode { chatgpt, chatgpt_auth_tokens };

[[nodiscard]] std::string_view as_str(AccessOwnerHost host) noexcept;
[[nodiscard]] std::string_view as_str(SharedProfile profile) noexcept;
[[nodiscard]] std::string_view as_str(AccessOperation operation) noexcept;
[[nodiscard]] std::string_view as_str(CredentialMode mode) noexcept;
[[nodiscard]] std::optional<SharedProfile> shared_profile(const core::ProfileId& profile) noexcept;
[[nodiscard]] std::optional<AccessOperation> access_operation_for(core::Verb verb) noexcept;

struct AccessBinding {
    AccessOwnerHost owner_host;
    SharedProfile owner_profile;
    std::string source_sha256;
    std::string leaf_sha256;
    std::string account_id_hash;
    std::string user_id_hash;
    core::JsonObject extra;
    [[nodiscard]] bool has_valid_shape() const noexcept;
    bool operator==(const AccessBinding&) const = default;
};

struct ExternalTokens {
    std::string id_token;
    std::string access_token;
    std::string refresh_token;
    std::string account_id;
    core::JsonObject extra;
    bool operator==(const ExternalTokens&) const = default;
};

struct ExternalAuth {
    AuthMode auth_mode;
    core::Json openai_api_key;
    ExternalTokens tokens;
    std::optional<std::string> last_refresh;
    core::JsonObject extra;
    [[nodiscard]] bool has_safe_shape() const noexcept;
    bool operator==(const ExternalAuth&) const = default;
};

struct AccessEnvelope {
    AccessBinding binding;
    std::string sharing;
    AccessOperation op;
    std::optional<ExternalAuth> auth;
    [[nodiscard]] bool has_valid_shape(AccessOperation expected) const noexcept;
    bool operator==(const AccessEnvelope&) const = default;
};

struct CredentialIdentity {
    CredentialMode mode;
    std::string access;
    std::string account;
    std::string user;
    std::int64_t expires_ms;
    std::optional<std::string> plan;
    bool operator==(const CredentialIdentity&) const = default;
};

[[nodiscard]] core::Json to_json(const AccessBinding& binding);
[[nodiscard]] core::Json to_json(const ExternalAuth& auth);
[[nodiscard]] core::Json to_json(const AccessEnvelope& envelope);

[[nodiscard]] std::string debug_string(const ExternalTokens& tokens);
[[nodiscard]] std::string debug_string(const ExternalAuth& auth);
[[nodiscard]] std::string debug_string(const AccessEnvelope& envelope);
[[nodiscard]] std::string debug_string(const CredentialIdentity& identity);

enum class AccessError { oversized, json, invalid_shape };

[[nodiscard]] std::string_view error_message(AccessError error) noexcept;
[[nodiscard]] core::Result<AccessEnvelope, AccessError> parse_access_only_request(
    Bytes bytes, AccessOperation expected);

struct LegacyAllowed {
    bool operator==(const LegacyAllowed&) const = default;
};
struct CredentialRefused {
    std::string_view detail;
    bool operator==(const CredentialRefused&) const = default;
};
using CredentialDispatch = std::variant<LegacyAllowed, AccessEnvelope, CredentialRefused>;

[[nodiscard]] bool credential_mutation_blocked(core::Verb verb) noexcept;
[[nodiscard]] CredentialDispatch classify_credential_request(
    core::Verb verb, std::optional<Bytes> stdin_bytes);
[[nodiscard]] bool helper_policy_blocks(core::Verb verb,
                                        std::optional<std::string_view> credential_policy,
                                        std::optional<Bytes> stdin_bytes);
[[nodiscard]] bool credential_is_stale(std::optional<std::int64_t> daemon_started_ms,
                                       std::optional<std::int64_t> credential_mtime_ms) noexcept;

[[nodiscard]] std::string sha256_hex(Bytes bytes);
[[nodiscard]] std::string sha256_hex(std::string_view bytes);
[[nodiscard]] std::string account_hash(std::string_view account_id);
[[nodiscard]] std::string user_hash(std::string_view user_id);
[[nodiscard]] bool is_lower_hex(std::string_view value, std::size_t length) noexcept;

[[nodiscard]] std::pair<std::optional<std::string>, std::optional<std::string>>
credential_tokens(Bytes bytes);
[[nodiscard]] std::optional<std::string> account_id_of(Bytes bytes);
[[nodiscard]] std::optional<std::string> auth_mode_of(Bytes bytes);
[[nodiscard]] bool has_refresh_token(Bytes bytes);
[[nodiscard]] std::optional<std::int64_t> parse_rfc3339_ms(std::string_view value);
[[nodiscard]] std::optional<std::int64_t> last_refresh_ms_of(Bytes bytes);

// Claim inspection does not verify the JWT signature or prove live access.
[[nodiscard]] std::optional<CredentialIdentity> access_identity(Bytes bytes);
[[nodiscard]] std::optional<ExternalAuth> external_auth_from_bytes(Bytes bytes, std::int64_t now_ms);
[[nodiscard]] std::vector<std::uint8_t> auth_bytes(const ExternalAuth& auth);
[[nodiscard]] std::optional<ExternalAuth> project_access(Bytes bytes, std::int64_t now_ms);
[[nodiscard]] bool valid_access_envelope(const AccessEnvelope& envelope, std::int64_t now_ms);
[[nodiscard]] core::ValidationClass classify_usage_status(std::uint16_t status) noexcept;
[[nodiscard]] bool usage_payload_looks_valid(const core::Json& value) noexcept;
[[nodiscard]] std::optional<std::string> parse_version_token(std::string_view text);

struct ProfileSummary {
    core::ProfileId profile;
    bool exists = false;
    std::optional<std::string> mode{};
    std::optional<std::uint64_t> size_bytes{};
    std::optional<std::string> sha256{};
    std::optional<std::string> account_id_hash{};
    bool has_refresh_token = false;
    std::optional<std::int64_t> access_expires_ms{};
    std::optional<std::int64_t> last_refresh_ms{};
    std::optional<std::string> auth_mode{};
    std::optional<std::string> user_id_hash{};
    std::optional<std::string> leaf_sha256{};
    std::optional<AccessBinding> access_owner{};
    bool operator==(const ProfileSummary&) const = default;
};

[[nodiscard]] core::Json to_json(const ProfileSummary& summary);
[[nodiscard]] ProfileSummary inspect_profile(const std::filesystem::path& home,
                                               const core::ProfileId& profile);
[[nodiscard]] ProfileSummary inspect_profile(const std::filesystem::path& home,
                                               const accounts::Profile& profile);
[[nodiscard]] core::Result<std::vector<std::uint8_t>, std::error_code> read_regular_bytes(
    const std::filesystem::path& path);
[[nodiscard]] core::Result<std::optional<std::vector<std::uint8_t>>, std::error_code>
read_regular_optional(const std::filesystem::path& path);
[[nodiscard]] core::Result<std::string, std::error_code> read_config_text(
    const accounts::Profile& profile);
[[nodiscard]] std::optional<std::int64_t> file_mtime_ms(const std::filesystem::path& path);
[[nodiscard]] std::optional<AccessBinding> read_access_binding(const std::filesystem::path& home,
                                                               const core::ProfileId& profile,
                                                               bool pending);
[[nodiscard]] std::optional<AccessBinding> inspect_access_binding(
    const std::filesystem::path& home, const core::ProfileId& profile, Bytes credential_bytes);
[[nodiscard]] core::Result<void, std::error_code> write_access_binding(
    const std::filesystem::path& home, const core::ProfileId& profile, const AccessBinding& binding,
    bool pending);

enum class PromoteCode {
    promoted, cas_mismatch, symlink_rejected, payload_invalid, account_mismatch, write_failed,
};

struct PromoteResult {
    PromoteCode code;
    std::optional<std::string> sha256;
    std::optional<std::string> previous_sha256;
    std::optional<std::string> backup;
    std::optional<std::string> detail;
    bool operator==(const PromoteResult&) const = default;
};

[[nodiscard]] core::Json to_json(const PromoteResult& result);
[[nodiscard]] PromoteResult promote_bytes(const std::filesystem::path& base_dir,
                                           const core::ProfileId& profile,
                                           const std::filesystem::path& destination,
                                           std::optional<std::string_view> expected_sha256,
                                           std::string_view expected_account_id_hash, Bytes bytes);

}  // namespace watchdog::credentials
