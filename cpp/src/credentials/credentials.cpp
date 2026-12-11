#include "detail.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <stdexcept>

#if defined(WATCHDOG_CREDENTIALS_USE_OPENSSL)
#include <openssl/evp.h>
#else
#include <CommonCrypto/CommonDigest.h>
#endif

namespace watchdog::credentials {
namespace {

using namespace std::string_view_literals;
using core::Json;
using core::JsonObject;

constexpr std::array operation_names{
    std::pair{AccessOperation::export_profile, "export"sv},
    std::pair{AccessOperation::import_profile, "import"sv},
    std::pair{AccessOperation::adopt, "adopt"sv},
    std::pair{AccessOperation::gateway_pool_repair, "gateway-pool-repair"sv},
};
constexpr auto binding_keys = std::to_array({
    "ownerHost"sv, "ownerProfile"sv, "sourceSha256"sv, "leafSha256"sv,
    "accountIdHash"sv, "userIdHash"sv,
});
constexpr auto envelope_keys = std::to_array({"sharing"sv, "op"sv, "auth"sv, "handover"sv});
constexpr auto auth_keys = std::to_array({"auth_mode"sv, "OPENAI_API_KEY"sv, "tokens"sv, "last_refresh"sv});
constexpr auto token_keys = std::to_array({"id_token"sv, "access_token"sv, "refresh_token"sv, "account_id"sv});

template <typename T, std::size_t N>
std::string_view enum_name(const std::array<std::pair<T, std::string_view>, N>& names,
                           T value) noexcept {
    const auto entry = std::ranges::find(names, value, &std::pair<T, std::string_view>::first);
    return entry == names.end() ? std::string_view{} : entry->second;
}

template <typename T, std::size_t N>
std::optional<T> parse_enum(const std::array<std::pair<T, std::string_view>, N>& names,
                            const std::string* value) noexcept {
    if (!value) {
        return std::nullopt;
    }
    const auto entry = std::ranges::find(names, *value, &std::pair<T, std::string_view>::second);
    return entry == names.end() ? std::nullopt : std::optional{entry->first};
}

bool has_duplicate_fields(const Json& value, std::span<const std::string_view> keys) noexcept {
    return std::ranges::any_of(keys, [&](std::string_view key) {
        return detail::has_duplicate_field(value, key);
    });
}

JsonObject extra_fields(const Json& value, std::span<const std::string_view> keys,
                        std::span<const std::string_view> other_keys = {}) {
    JsonObject extra;
    for (const auto& [key, entry] : *value.as_object()) {
        if (std::ranges::find(keys, key) == keys.end()
            && std::ranges::find(other_keys, key) == other_keys.end()) {
            extra.emplace_back(key, entry);
        }
    }
    auto sorted = core::sorted_json(Json(std::move(extra)));
    return std::move(*sorted.as_object());
}

void append_extra(JsonObject& object, const JsonObject& extra) {
    auto sorted = core::sorted_json(Json(extra));
    for (auto& entry : *sorted.as_object()) {
        object.push_back(std::move(entry));
    }
}

std::optional<ExternalTokens> decode_tokens(const Json& value) {
    const auto* id = detail::string_field(value, "id_token");
    const auto* access = detail::string_field(value, "access_token");
    const auto* refresh = detail::string_field(value, "refresh_token");
    const auto* account = detail::string_field(value, "account_id");
    if (!id || !access || !refresh || !account || has_duplicate_fields(value, token_keys)) {
        return std::nullopt;
    }
    return ExternalTokens{*id, *access, *refresh, *account, extra_fields(value, token_keys)};
}

Json tokens_json(const ExternalTokens& tokens) {
    JsonObject fields{
        {"id_token", tokens.id_token}, {"access_token", tokens.access_token},
        {"refresh_token", tokens.refresh_token}, {"account_id", tokens.account_id},
    };
    append_extra(fields, tokens.extra);
    return fields;
}

std::optional<AccessBinding> decode_binding(const Json& value) {
    const auto* owner = detail::string_field(value, "ownerHost");
    const auto host = owner ? parse_owner_host(*owner) : std::nullopt;
    const auto* profile = detail::string_field(value, "ownerProfile");
    const auto* source = detail::string_field(value, "sourceSha256");
    const auto* leaf = detail::string_field(value, "leafSha256");
    const auto* account = detail::string_field(value, "accountIdHash");
    const auto* user = detail::string_field(value, "userIdHash");
    if (!host || !profile || *profile != as_str(SharedProfile::primary) || !source || !leaf || !account || !user
        || has_duplicate_fields(value, binding_keys)) {
        return std::nullopt;
    }
    return AccessBinding{*host, SharedProfile::primary, *source, *leaf, *account, *user,
                         extra_fields(value, binding_keys, envelope_keys)};
}

std::optional<AccessEnvelope> decode_envelope(const Json& value) {
    auto binding = decode_binding(value);
    const auto* sharing = detail::string_field(value, "sharing");
    const auto operation = parse_enum(operation_names, detail::string_field(value, "op"));
    if (!binding || !sharing || !operation || has_duplicate_fields(value, envelope_keys)) {
        return std::nullopt;
    }

    std::optional<ExternalAuth> auth;
    if (const auto* raw = value.get("auth"); raw && !raw->is_null()) {
        auth = detail::decode_external_auth(*raw);
        if (!auth) {
            return std::nullopt;
        }
    }
    std::optional<OwnerHandover> handover;
    if (const auto* raw = value.get("handover"); raw && !raw->is_null()) {
        handover = decode_owner_handover(*raw);
        if (!handover) {
            return std::nullopt;
        }
    }
    return AccessEnvelope{std::move(*binding), *sharing, *operation, std::move(auth),
                          std::move(handover)};
}

std::array<std::uint8_t, 32> sha256(Bytes bytes) {
    std::array<std::uint8_t, 32> digest{};
#if defined(WATCHDOG_CREDENTIALS_USE_OPENSSL)
    unsigned int size = 0;
    if (EVP_Digest(bytes.data(), bytes.size(), digest.data(), &size, EVP_sha256(), nullptr) != 1
        || size != digest.size()) {
        throw std::runtime_error("credential digest unavailable");
    }
#else
    CC_SHA256_CTX context;
    if (CC_SHA256_Init(&context) != 1) {
        throw std::runtime_error("credential digest unavailable");
    }
    while (!bytes.empty()) {
        const auto count = std::min(bytes.size(),
                                    static_cast<std::size_t>(std::numeric_limits<CC_LONG>::max()));
        if (CC_SHA256_Update(&context, bytes.data(), static_cast<CC_LONG>(count)) != 1) {
            throw std::runtime_error("credential digest unavailable");
        }
        bytes = bytes.subspan(count);
    }
    if (CC_SHA256_Final(digest.data(), &context) != 1) {
        throw std::runtime_error("credential digest unavailable");
    }
#endif
    return digest;
}

}  // namespace

bool detail::has_duplicate_field(const Json& value, std::string_view key) noexcept {
    const auto* fields = value.as_object();
    return fields && std::ranges::count(*fields, key, &JsonObject::value_type::first) > 1;
}

std::optional<ExternalAuth> detail::decode_external_auth(const Json& value) {
    const auto* mode = string_field(value, "auth_mode");
    const auto* api_key = value.get("OPENAI_API_KEY");
    const auto* raw_tokens = value.get("tokens");
    if (!mode || *mode != "chatgptAuthTokens" || !api_key || !raw_tokens
        || has_duplicate_fields(value, auth_keys)) {
        return std::nullopt;
    }
    auto tokens = decode_tokens(*raw_tokens);
    if (!tokens) {
        return std::nullopt;
    }
    std::optional<std::string> last_refresh;
    if (const auto* raw = value.get("last_refresh"); raw && !raw->is_null()) {
        const auto* timestamp = raw->as_string();
        if (!timestamp) {
            return std::nullopt;
        }
        last_refresh = *timestamp;
    }
    return ExternalAuth{AuthMode::chatgpt_auth_tokens, core::sorted_json(*api_key), std::move(*tokens),
                        std::move(last_refresh), extra_fields(value, auth_keys)};
}

std::string_view as_str(AccessOperation operation) noexcept {
    return enum_name(operation_names, operation);
}

std::string_view as_str(CredentialMode mode) noexcept {
    switch (mode) {
        case CredentialMode::chatgpt: return "chatgpt";
        case CredentialMode::chatgpt_auth_tokens: return "chatgptAuthTokens";
    }
    return {};
}

std::optional<SharedProfile> shared_profile(const core::ProfileId& profile) noexcept {
    return profile.value() == as_str(SharedProfile::primary)
        ? std::optional{SharedProfile::primary} : std::nullopt;
}

std::optional<AccessOperation> access_operation_for(core::Verb verb) noexcept {
    switch (verb) {
        case core::Verb::export_profile: return AccessOperation::export_profile;
        case core::Verb::import_profile: return AccessOperation::import_profile;
        case core::Verb::adopt: return AccessOperation::adopt;
        case core::Verb::gateway_pool_repair: return AccessOperation::gateway_pool_repair;
        default: return std::nullopt;
    }
}

bool AccessBinding::has_valid_shape() const noexcept {
    return is_lower_hex(source_sha256, 64) && is_lower_hex(leaf_sha256, 64)
        && is_lower_hex(account_id_hash, 16) && is_lower_hex(user_id_hash, 16);
}

bool ExternalAuth::has_safe_shape() const noexcept {
    return auth_mode == AuthMode::chatgpt_auth_tokens && openai_api_key.is_null()
        && extra.empty() && tokens.extra.empty() && !tokens.access_token.empty()
        && tokens.id_token == tokens.access_token && tokens.refresh_token.empty()
        && !tokens.account_id.empty();
}

bool AccessEnvelope::has_valid_shape(AccessOperation expected) const noexcept {
    const bool auth_required = expected == AccessOperation::import_profile
        || expected == AccessOperation::adopt;
    return sharing == ACCESS_SHARING && op == expected && binding.has_valid_shape()
        && (!handover || (expected == AccessOperation::import_profile && handover->has_valid_shape()))
        && (!auth_required || (auth && auth->has_safe_shape()));
}

Json to_json(const AccessBinding& binding) {
    JsonObject fields{
        {"ownerHost", as_str(binding.owner_host)}, {"ownerProfile", as_str(binding.owner_profile)},
        {"sourceSha256", binding.source_sha256}, {"leafSha256", binding.leaf_sha256},
        {"accountIdHash", binding.account_id_hash}, {"userIdHash", binding.user_id_hash},
    };
    append_extra(fields, binding.extra);
    return fields;
}

Json to_json(const ExternalAuth& auth) {
    JsonObject fields{
        {"auth_mode", "chatgptAuthTokens"}, {"OPENAI_API_KEY", core::sorted_json(auth.openai_api_key)},
        {"tokens", tokens_json(auth.tokens)},
    };
    if (auth.last_refresh) {
        fields.emplace_back("last_refresh", *auth.last_refresh);
    }
    append_extra(fields, auth.extra);
    return fields;
}

Json to_json(const AccessEnvelope& envelope) {
    auto binding = to_json(envelope.binding);
    auto fields = std::move(*binding.as_object());
    fields.emplace_back("sharing", envelope.sharing);
    fields.emplace_back("op", as_str(envelope.op));
    if (envelope.auth) {
        fields.emplace_back("auth", to_json(*envelope.auth));
    }
    if (envelope.handover) {
        fields.emplace_back("handover", to_json(*envelope.handover));
    }
    return fields;
}

std::string debug_string(const ExternalTokens& tokens) {
    return "ExternalTokens { id_token: <redacted>, access_token: <redacted>, "
           "refresh_token: <redacted>, account_id: <redacted>, extra_fields: "
        + std::to_string(tokens.extra.size()) + " }";
}

std::string debug_string(const ExternalAuth& auth) {
    return "ExternalAuth { auth_mode: ChatgptAuthTokens, OPENAI_API_KEY: <redacted>, tokens: "
        + debug_string(auth.tokens) + ", extra_fields: " + std::to_string(auth.extra.size()) + " }";
}

std::string debug_string(const AccessEnvelope& envelope) {
    return "AccessEnvelope { binding: <redacted>, op: " + std::string(as_str(envelope.op))
        + ", auth: " + (envelope.auth ? "<redacted>" : "none")
        + ", handover: " + (envelope.handover ? "<redacted>" : "none") + " }";
}

std::string debug_string(const CredentialIdentity& identity) {
    return "CredentialIdentity { mode: " + std::string(as_str(identity.mode))
        + ", access: <redacted>, account: <redacted>, user: <redacted>, expires_ms: "
        + std::to_string(identity.expires_ms) + " }";
}

std::string_view error_message(AccessError error) noexcept {
    switch (error) {
        case AccessError::oversized: return "access request is oversized";
        case AccessError::json: return "access request is not JSON";
        case AccessError::invalid_shape: return "access request shape is invalid";
    }
    return {};
}

core::Result<AccessEnvelope, AccessError> parse_access_only_request(Bytes bytes,
                                                                    AccessOperation expected) {
    if (bytes.empty() || bytes.size() > MAX_ACCESS_REQUEST_BYTES) {
        return AccessError::oversized;
    }
    auto value = core::parse_json(detail::as_text(bytes));
    auto envelope = value ? decode_envelope(*value) : std::nullopt;
    if (!envelope) {
        return AccessError::json;
    }
    if (!envelope->has_valid_shape(expected)) {
        return AccessError::invalid_shape;
    }
    return std::move(*envelope);
}

bool credential_mutation_blocked(core::Verb verb) noexcept {
    return AUTH_POLICY == "host-local" && access_operation_for(verb).has_value();
}

CredentialDispatch classify_credential_request(core::Verb verb, std::optional<Bytes> stdin_bytes) {
    const auto expected = access_operation_for(verb);
    if (!expected || !credential_mutation_blocked(verb)) {
        return LegacyAllowed{};
    }
    if (stdin_bytes) {
        auto envelope = parse_access_only_request(*stdin_bytes, *expected);
        if (envelope) {
            return std::move(*envelope);
        }
    }
    return CredentialRefused{LEGACY_CREDENTIAL_REFUSAL};
}

bool helper_policy_blocks(core::Verb verb, std::optional<std::string_view> credential_policy,
                          std::optional<Bytes> stdin_bytes) {
    return (credential_mutation_blocked(verb)
            && !std::holds_alternative<AccessEnvelope>(classify_credential_request(verb, stdin_bytes)))
        || (AUTH_POLICY == "host-local" && verb == core::Verb::recover
            && credential_policy != AUTH_POLICY);
}

bool credential_is_stale(std::optional<std::int64_t> daemon_started_ms,
                         std::optional<std::int64_t> credential_mtime_ms) noexcept {
    return daemon_started_ms && credential_mtime_ms && *daemon_started_ms < *credential_mtime_ms;
}

std::string sha256_hex(Bytes bytes) {
    constexpr std::string_view hex = "0123456789abcdef";
    auto digest = sha256(bytes);
    std::string result;
    result.reserve(digest.size() * 2);
    for (const auto byte : digest) {
        result += hex[byte >> 4U];
        result += hex[byte & 0xFU];
    }
    return result;
}

std::string sha256_hex(std::string_view bytes) {
    return sha256_hex(detail::as_bytes(bytes));
}

std::string account_hash(std::string_view account_id) {
    return sha256_hex(account_id).substr(0, 16);
}

std::string user_hash(std::string_view user_id) {
    return sha256_hex(user_id).substr(0, 16);
}

}  // namespace watchdog::credentials
