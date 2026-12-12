#include "sharing_wire.hpp"

#include "digest.hpp"
#include "watchdog/controller/sharing.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>

namespace watchdog::controller {
namespace {

using core::Json;
using core::JsonObject;
using state::AccessBinding;

const std::string* text(const Json* object, std::string_view key) {
    const auto* field = object ? object->get(key) : nullptr;
    return field ? field->as_string() : nullptr;
}

std::string_view access_operation_text(AccessOperation op) {
    switch (op) {
        case AccessOperation::export_access: return "export";
        case AccessOperation::import_access: return "import";
        case AccessOperation::adopt: return "adopt";
        case AccessOperation::gateway_pool_repair: return "gateway-pool-repair";
    }
    return "";
}

JsonObject binding_fields(const AccessBinding& binding) {
    JsonObject fields{
        {"ownerHost", state::as_str(binding.owner_host)},
        {"ownerProfile", binding.owner_profile.value()},
        {"sourceSha256", binding.source_sha256},
        {"leafSha256", binding.leaf_sha256},
        {"accountIdHash", binding.account_id_hash},
        {"userIdHash", binding.user_id_hash},
    };
    const auto extra = core::sorted_json(Json{binding.extra});
    fields.insert(fields.end(), extra.as_object()->begin(), extra.as_object()->end());
    return fields;
}

std::optional<AccessBinding> export_binding(const JsonObject& fields) {
    JsonObject actual;
    for (const auto& entry : fields) {
        if (entry.first != "auth" && entry.first != "sharing" && entry.first != "op" &&
            entry.first != "handover") {
            actual.push_back(entry);
        }
    }
    return decode_access_binding(Json{std::move(actual)});
}

bool valid_export_handover(const Json& access) {
    const auto* handover = access.get("handover");
    if (!handover || handover->is_null()) {
        return true;
    }
    const auto witness = credentials::decode_owner_handover(*handover);
    return witness && witness->has_valid_shape();
}

std::optional<ExternalAuth> decode_external_auth(const Json* auth) {
    const auto* fields = auth ? auth->as_object() : nullptr;
    if (!fields || std::ranges::any_of(*fields, [](const auto& entry) {
            const auto& key = entry.first;
            return key != "auth_mode" && key != "OPENAI_API_KEY" && key != "tokens" &&
                   key != "last_refresh";
        })) {
        return std::nullopt;
    }
    const auto* mode = text(auth, "auth_mode");
    const auto* api_key = auth->get("OPENAI_API_KEY");
    const auto* raw_tokens = auth->get("tokens");
    const auto* tokens = raw_tokens ? raw_tokens->as_object() : nullptr;
    if (!mode || *mode != "chatgptAuthTokens" || !api_key || !api_key->is_null() ||
        !tokens || tokens->size() != 4) {
        return std::nullopt;
    }
    const auto* id = text(raw_tokens, "id_token");
    const auto* access = text(raw_tokens, "access_token");
    const auto* refresh = text(raw_tokens, "refresh_token");
    const auto* account = text(raw_tokens, "account_id");
    if (!id || !access || access->empty() || *id != *access || !refresh || !refresh->empty() ||
        !account || account->empty()) {
        return std::nullopt;
    }
    std::optional<std::string> last_refresh;
    if (const auto* last = auth->get("last_refresh"); last && !last->is_null()) {
        const auto* timestamp = last->as_string();
        if (!timestamp) {
            return std::nullopt;
        }
        last_refresh = *timestamp;
    }
    return ExternalAuth{*access, *account, std::move(last_refresh)};
}

std::optional<std::string> decode_jwt_payload(std::string_view access) {
    const auto header_end = access.find('.');
    if (header_end == std::string_view::npos) {
        return std::nullopt;
    }
    auto payload = access.substr(header_end + 1);
    const auto payload_end = payload.find('.');
    if (payload_end == std::string_view::npos || payload_end == 0 ||
        payload.find('.', payload_end + 1) != std::string_view::npos) {
        return std::nullopt;
    }
    payload = payload.substr(0, payload_end);
    while (payload.ends_with('=')) {
        payload.remove_suffix(1);
    }
    if (payload.size() % 4 == 1) {
        return std::nullopt;
    }

    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string decoded;
    decoded.reserve(payload.size() / 4 * 3);
    std::uint32_t group = 0;
    unsigned int bits = 0;
    for (const char byte : payload) {
        const auto value = alphabet.find(byte);
        if (value == std::string_view::npos) {
            return std::nullopt;
        }
        group = (group << 6U) | static_cast<std::uint32_t>(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            decoded.push_back(static_cast<char>((group >> bits) & 0xFFU));
        }
    }
    if ((group & ((1U << bits) - 1U)) != 0) {
        return std::nullopt;
    }
    return decoded;
}

bool identity_matches(const ExternalAuth& auth, const AccessBinding& binding) {
    const auto payload = decode_jwt_payload(auth.access_token);
    if (!payload) {
        return false;
    }
    const auto claims = core::parse_json(*payload);
    if (!claims || !claims->as_object()) {
        return false;
    }
    constexpr std::string_view auth_claim = "https://api.openai.com/auth";
    const auto* object = claims->as_object();
    if (std::ranges::count(*object, "exp", &JsonObject::value_type::first) > 1 ||
        std::ranges::count(*object, auth_claim, &JsonObject::value_type::first) > 1) {
        return false;
    }
    const auto* expiry = claims->get("exp");
    const auto exp = expiry ? expiry->as_f64() : std::nullopt;
    const auto* identity = claims->get(auth_claim);
    const auto* account = text(identity, "chatgpt_account_id");
    const auto* user = text(identity, "chatgpt_user_id");
    if (!exp || !std::isfinite(*exp) || *exp * 1'000.0 < 1.0 || !account ||
        *account != auth.account_id || !user || user->empty()) {
        return false;
    }
    const auto account_hash = sha256_hex(*account);
    const auto user_hash = sha256_hex(*user);
    return account_hash && account_hash->substr(0, 16) == binding.account_id_hash &&
           user_hash && user_hash->substr(0, 16) == binding.user_id_hash;
}

}  // namespace

Json encode_external_auth(const ExternalAuth& auth) {
    JsonObject object{
        {"auth_mode", "chatgptAuthTokens"},
        {"OPENAI_API_KEY", nullptr},
        {"tokens", JsonObject{
            {"id_token", auth.access_token},
            {"access_token", auth.access_token},
            {"refresh_token", ""},
            {"account_id", auth.account_id},
        }},
    };
    if (auth.last_refresh) {
        object.emplace_back("last_refresh", *auth.last_refresh);
    }
    return object;
}

std::optional<OwnerHandover> make_owner_handover(const AccessBinding& previous,
                                                const std::string& previous_sha256) {
    const auto host = credentials::parse_owner_host(state::as_str(previous.owner_host));
    if (!host || previous.owner_profile.value() != "primary") {
        return std::nullopt;
    }
    return OwnerHandover{*host, credentials::SharedProfile::primary, previous_sha256};
}

std::vector<std::uint8_t> access_request_bytes(const AccessBinding& binding,
                                               AccessOperation operation, const ExternalAuth* auth,
                                               const OwnerHandover* handover) {
    auto fields = binding_fields(binding);
    fields.emplace_back("sharing", ACCESS_SHARING);
    fields.emplace_back("op", access_operation_text(operation));
    if (auth) {
        fields.emplace_back("auth", encode_external_auth(*auth));
    }
    if (handover) {
        fields.emplace_back("handover", credentials::to_json(*handover));
    }
    const auto wire = core::serialize_json(Json{std::move(fields)});
    return {wire.begin(), wire.end()};
}

std::optional<ExternalAuth> export_owner(core::RuntimePort& runtime, core::ExecutionTarget owner,
                                        const core::ProfileId& profile, const AccessBinding& binding) {
    using core::Verb;
    const auto run = invoke(runtime, owner, core::HelperInvocation::make(Verb::export_profile, profile),
                            std::chrono::milliseconds{core::SSH_DEADLINE_MS},
                            access_request_bytes(binding, AccessOperation::export_access));
    if (!run || !response_ok_true(*run, Verb::export_profile)) {
        return std::nullopt;
    }
    const auto response = envelope_of(*run);
    if (!response || response->op != "export") {
        return std::nullopt;
    }
    const auto* response_profile = core::find(response->fields, "profile");
    const auto* sharing = core::find(response->fields, "sharing");
    const auto* access = core::find(response->fields, "access");
    if (!response_profile || response_profile->as_string() == nullptr ||
        *response_profile->as_string() != profile.value() || !sharing ||
        sharing->as_string() == nullptr || *sharing->as_string() != ACCESS_SHARING ||
        !access || !access->as_object() || !binding.has_valid_shape()) {
        return std::nullopt;
    }
    const auto normalized = core::sorted_json(*access);
    const auto* sharing_mode = text(&normalized, "sharing");
    const auto* operation = text(&normalized, "op");
    if (!sharing_mode || *sharing_mode != ACCESS_SHARING || !operation || *operation != "import" ||
        !valid_export_handover(normalized) || export_binding(*normalized.as_object()) != binding) {
        return std::nullopt;
    }
    auto auth = decode_external_auth(normalized.get("auth"));
    if (!auth) {
        return std::nullopt;
    }
    // Reconstruct the exact leaf serialization before binding it to the
    // source generation, account and user selected by the controller.
    const auto serialized = core::serialize_json(encode_external_auth(*auth));
    if (sha256_hex(serialized) != binding.leaf_sha256 || !identity_matches(*auth, binding)) {
        return std::nullopt;
    }
    return auth;
}

}  // namespace watchdog::controller
