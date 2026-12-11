#include "watchdog/platform/home.hpp"

#include "home_detail.hpp"
#include "wire_detail.hpp"
#include "watchdog/credentials/owner_handover.hpp"
#include "watchdog/platform/digest.hpp"

#include <toml++/toml.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <fstream>
#include <iterator>
#include <limits>
#include <span>

namespace watchdog::platform {
namespace {

using core::Json;
using core::JsonObject;
using core::RuntimeError;
using core::Result;
constexpr std::string_view SHARING = "access-only-v1";
constexpr std::size_t ACCESS_ENVELOPE_MAX_BYTES = 256 * 1024;

const std::string* string_at(const Json& value, std::string_view field) {
    const auto* member = value.get(field);
    return member ? member->as_string() : nullptr;
}

bool no_controls(std::string_view text) {
    return std::ranges::none_of(text, [](unsigned char byte) { return byte < 0x20 || byte == 0x7f; });
}

std::span<const std::uint8_t> bytes_of(std::string_view text) {
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

Result<std::string, RuntimeError> digest(std::string_view text) {
    auto hash = sha256_bytes(bytes_of(text));
    if (!hash) {
        return RuntimeError::invalid_request;
    }
    return std::move(*hash);
}

bool is_lower_hex(std::string_view text, std::size_t length) {
    return text.size() == length && std::ranges::all_of(text, [](char byte) {
        return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f');
    });
}

bool has_read_root(const WorkerGrant& grant, const std::filesystem::path& root) {
    return std::ranges::find(grant.read_roots(), root) != grant.read_roots().end();
}

std::optional<std::string> decode_base64url(std::string_view input) {
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string decoded;
    decoded.reserve(input.size() / 4 * 3 + 2);
    std::uint32_t window = 0;
    unsigned bits = 0;
    for (const auto symbol : input) {
        const auto value = alphabet.find(symbol);
        if (value == std::string_view::npos) {
            return std::nullopt;
        }
        window = (window << 6) | static_cast<std::uint32_t>(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            decoded.push_back(static_cast<char>((window >> bits) & 0xff));
        }
    }
    if (bits == 6 || (window & ((1U << bits) - 1)) != 0) {
        return std::nullopt;
    }
    return decoded;
}

std::optional<Json> jwt_claims(std::string_view token) {
    const auto start = token.find('.');
    if (start == std::string_view::npos) {
        return std::nullopt;
    }
    const auto end = token.find('.', start + 1);
    if (end == std::string_view::npos || token.find('.', end + 1) != std::string_view::npos
        || end == start + 1) {
        return std::nullopt;
    }
    auto payload = token.substr(start + 1, end - start - 1);
    const auto last = payload.find_last_not_of('=');
    payload = last == std::string_view::npos ? std::string_view{} : payload.substr(0, last + 1);
    const auto decoded = decode_base64url(payload);
    if (!decoded) {
        return std::nullopt;
    }
    auto parsed = core::parse_json(*decoded);
    const auto* object = parsed ? parsed->as_object() : nullptr;
    if (!object) {
        return std::nullopt;
    }
    for (const auto key : {"exp", "https://api.openai.com/auth"}) {
        if (std::ranges::count(*object, key, &JsonObject::value_type::first) > 1) {
            return std::nullopt;
        }
    }
    return std::move(*parsed);
}

struct AccessIdentity {
    std::string access;
    std::string account;
    std::string user;
    bool external;
    std::int64_t expires_ms;
};

std::optional<AccessIdentity> access_identity(const Json& credential) {
    const auto* tokens = credential.get("tokens");
    if (!tokens) {
        return std::nullopt;
    }
    const auto* access = string_at(*tokens, "access_token");
    const auto* account = string_at(*tokens, "account_id");
    if (!access || access->empty() || !account || account->empty()) {
        return std::nullopt;
    }
    const auto claims = jwt_claims(*access);
    const auto* auth = claims ? claims->get("https://api.openai.com/auth") : nullptr;
    const auto* exp_field = claims ? claims->get("exp") : nullptr;
    if (!auth || !exp_field) {
        return std::nullopt;
    }
    const auto* user = string_at(*auth, "chatgpt_user_id");
    const auto* claimed_account = string_at(*auth, "chatgpt_account_id");
    const auto exp = exp_field->as_f64();
    const auto* mode = string_at(credential, "auth_mode");
    if (!user || user->empty() || !claimed_account || *claimed_account != *account
        || !exp || !std::isfinite(*exp) || *exp <= 0
        || (mode && *mode != "chatgpt" && *mode != "chatgptAuthTokens")) {
        return std::nullopt;
    }
    const auto millis = *exp * 1000.0;
    const auto maximum = std::numeric_limits<std::int64_t>::max();
    const auto expires = millis >= static_cast<double>(maximum) ? maximum
        : static_cast<std::int64_t>(millis);
    if (expires <= 0) {
        return std::nullopt;
    }
    return AccessIdentity{*access, *account, *user, mode && *mode == "chatgptAuthTokens", expires};
}

std::optional<int> decimal(std::string_view text, std::size_t start, std::size_t count) {
    const auto field = text.substr(start, count);
    if (field.size() != count || !std::ranges::all_of(field, [](char byte) {
        return byte >= '0' && byte <= '9';
    })) {
        return std::nullopt;
    }
    int value = 0;
    if (std::from_chars(field.data(), field.data() + field.size(), value).ec != std::errc{}) {
        return std::nullopt;
    }
    return value;
}

bool rfc3339(std::string_view text) {
    if (text.size() < 20 || text[4] != '-' || text[7] != '-'
        || (text[10] != 'T' && text[10] != 't') || text[13] != ':' || text[16] != ':') {
        return false;
    }
    const auto year = decimal(text, 0, 4);
    const auto month = decimal(text, 5, 2);
    const auto day = decimal(text, 8, 2);
    const auto hour = decimal(text, 11, 2);
    const auto minute = decimal(text, 14, 2);
    const auto second = decimal(text, 17, 2);
    if (!year || !month || !day || !hour || !minute || !second
        || *hour > 23 || *minute > 59 || *second > 60) {
        return false;
    }
    const auto date = std::chrono::year(*year) / *month / *day;
    if (!date.ok()) {
        return false;
    }
    auto zone = text.substr(19);
    if (zone.starts_with('.')) {
        zone.remove_prefix(1);
        const auto end = zone.find_first_not_of("0123456789");
        if (end == 0 || end == std::string_view::npos) {
            return false;
        }
        zone.remove_prefix(end);
    }
    int offset_minutes = 0;
    if (zone != "Z" && zone != "z") {
        if (zone.size() != 6 || (zone[0] != '+' && zone[0] != '-') || zone[3] != ':') {
            return false;
        }
        const auto zone_hour = decimal(zone, 1, 2);
        const auto zone_minute = decimal(zone, 4, 2);
        if (!zone_hour || !zone_minute || *zone_hour > 23 || *zone_minute > 59) {
            return false;
        }
        offset_minutes = (*zone_hour * 60 + *zone_minute) * (zone[0] == '-' ? -1 : 1);
    }
    if (*second == 60) {
        const auto utc = std::chrono::sys_days(date)
            + std::chrono::minutes(*hour * 60 + *minute - offset_minutes);
        const auto utc_day = std::chrono::floor<std::chrono::days>(utc);
        const auto civil = std::chrono::year_month_day(utc_day);
        const auto last = civil.year() / civil.month() / std::chrono::last;
        return utc - utc_day == std::chrono::minutes(23 * 60 + 59) && last.day() == civil.day();
    }
    return true;
}

struct AccessBinding {
    std::string owner_host;
    std::string owner_profile;
    std::string leaf;
    std::string account;
    std::string user;
    std::optional<credentials::OwnerHandover> handover;
};

std::optional<AccessBinding> access_binding(const Json& envelope, std::string_view expected_op) {
    const auto* sharing = string_at(envelope, "sharing");
    const auto* op = string_at(envelope, "op");
    const auto* host = string_at(envelope, "ownerHost");
    const auto* profile = string_at(envelope, "ownerProfile");
    const auto* source = string_at(envelope, "sourceSha256");
    const auto* leaf = string_at(envelope, "leafSha256");
    const auto* account = string_at(envelope, "accountIdHash");
    const auto* user = string_at(envelope, "userIdHash");
    if (!sharing || *sharing != SHARING || !op || *op != expected_op
        || !host || (*host != "pi" && !core::parse_host_id(*host)) || !profile || *profile != "primary"
        || !source || !is_lower_hex(*source, 64) || !leaf || !is_lower_hex(*leaf, 64)
        || !account || !is_lower_hex(*account, 16) || !user || !is_lower_hex(*user, 16)) {
        return std::nullopt;
    }
    std::optional<credentials::OwnerHandover> handover;
    if (const auto* value = envelope.get("handover"); value && !value->is_null()) {
        handover = credentials::decode_owner_handover(*value);
        if (expected_op != "import" || !handover || !handover->has_valid_shape()) {
            return std::nullopt;
        }
    }
    return AccessBinding{*host, *profile, *leaf, *account, *user, std::move(handover)};
}

std::optional<std::string> safe_auth_bytes(const Json& value) {
    const auto* object = value.as_object();
    const auto* mode = string_at(value, "auth_mode");
    const auto* key = value.get("OPENAI_API_KEY");
    const auto* tokens = value.get("tokens");
    const auto* refresh = value.get("last_refresh");
    if (!object || object->size() != (refresh ? 4U : 3U)
        || !mode || *mode != "chatgptAuthTokens" || !key || !key->is_null()
        || !tokens || !tokens->as_object() || tokens->as_object()->size() != 4) {
        return std::nullopt;
    }
    const auto* id = string_at(*tokens, "id_token");
    const auto* access = string_at(*tokens, "access_token");
    const auto* refresh_token = string_at(*tokens, "refresh_token");
    const auto* account = string_at(*tokens, "account_id");
    if (!id || !access || access->empty() || *id != *access
        || !refresh_token || !refresh_token->empty() || !account || account->empty()) {
        return std::nullopt;
    }
    JsonObject typed{{"auth_mode", *mode}, {"OPENAI_API_KEY", {}},
        {"tokens", JsonObject{{"id_token", *id}, {"access_token", *access},
                              {"refresh_token", *refresh_token}, {"account_id", *account}}}};
    if (refresh) {
        const auto* value_text = refresh->as_string();
        if (!value_text || !rfc3339(*value_text)) {
            return std::nullopt;
        }
        typed.emplace_back("last_refresh", *value_text);
    }
    return core::serialize_json(typed);
}

bool matches_identity(const AccessBinding& binding, const AccessIdentity& identity,
                      std::string_view bytes) {
    const auto leaf = digest(bytes);
    const auto account = digest(identity.account);
    const auto user = digest(identity.user);
    return leaf && *leaf == binding.leaf && account && account->substr(0, 16) == binding.account
        && user && user->substr(0, 16) == binding.user;
}

bool file_backend(const std::filesystem::path& profile_home) {
    const auto config = home_detail::read_regular_optional(profile_home / "config.toml");
    if (!config || !*config || !core::valid_utf8(**config)) {
        return false;
    }
    try {
        const auto table = toml::parse(std::string_view(**config));
        return table["cli_auth_credentials_store"].value<std::string_view>() == "file";
    } catch (const toml::parse_error&) {
        return false;
    }
}

std::optional<AccessBinding> current_binding(const std::filesystem::path& home, std::string_view bytes,
                                             const AccessIdentity& identity) {
    for (const auto filename : {"access-primary.json", "access-primary.pending.json"}) {
        const auto input = home_detail::read_regular_optional(core::state_root(home) / filename);
        if (!input || !*input || (*input)->size() > ACCESS_ENVELOPE_MAX_BYTES) {
            continue;
        }
        const auto value = core::parse_json(**input);
        if (!value) {
            continue;
        }
        const auto envelope = wire_detail::access_envelope(*value);
        const auto binding = envelope ? access_binding(*envelope, "export") : std::nullopt;
        if (binding && matches_identity(*binding, identity, bytes)) {
            return binding;
        }
    }
    return std::nullopt;
}

std::string_view trim(std::string_view value) {
    constexpr std::array whitespace{
        std::string_view(" "), std::string_view("\t"), std::string_view("\r"), std::string_view("\n"),
        std::string_view("\f"), std::string_view("\v"), std::string_view("\xc2\x85"),
        std::string_view("\xc2\xa0"), std::string_view("\xe1\x9a\x80"),
        std::string_view("\xe2\x80\x80"), std::string_view("\xe2\x80\x81"),
        std::string_view("\xe2\x80\x82"), std::string_view("\xe2\x80\x83"),
        std::string_view("\xe2\x80\x84"), std::string_view("\xe2\x80\x85"),
        std::string_view("\xe2\x80\x86"), std::string_view("\xe2\x80\x87"),
        std::string_view("\xe2\x80\x88"), std::string_view("\xe2\x80\x89"),
        std::string_view("\xe2\x80\x8a"), std::string_view("\xe2\x80\xa8"),
        std::string_view("\xe2\x80\xa9"), std::string_view("\xe2\x80\xaf"),
        std::string_view("\xe2\x81\x9f"), std::string_view("\xe3\x80\x80")};
    auto prefix = std::ranges::find_if(whitespace, [value](auto item) { return value.starts_with(item); });
    while (prefix != whitespace.end()) {
        value.remove_prefix(prefix->size());
        prefix = std::ranges::find_if(whitespace, [value](auto item) { return value.starts_with(item); });
    }
    auto suffix = std::ranges::find_if(whitespace, [value](auto item) { return value.ends_with(item); });
    while (suffix != whitespace.end()) {
        value.remove_suffix(suffix->size());
        suffix = std::ranges::find_if(whitespace, [value](auto item) { return value.ends_with(item); });
    }
    return value;
}

std::string_view trim_quotes(std::string_view value, char quote) {
    while (value.starts_with(quote)) {
        value.remove_prefix(1);
    }
    while (value.ends_with(quote)) {
        value.remove_suffix(1);
    }
    return value;
}

}  // namespace

Result<std::string, RuntimeError> usage_account_from_profile(
    const WorkerGrant& grant, const core::ProfileId& profile, std::string_view expected_sha256,
    std::string_view access_token) {
    const auto home = grant.profile_config_home(profile);
    if (!has_read_root(grant, home)) {
        return RuntimeError::denied;
    }
    const auto snapshot = home_detail::read_regular_optional(grant.profile_auth_path(profile));
    if (!snapshot || !*snapshot) {
        return RuntimeError::invalid_request;
    }
    const auto sha = digest(**snapshot);
    if (!sha || *sha != expected_sha256) {
        return RuntimeError::invalid_request;
    }
    const auto stored = core::parse_json(**snapshot);
    const auto* tokens = stored ? stored->get("tokens") : nullptr;
    if (!tokens) {
        return RuntimeError::invalid_request;
    }
    const auto* access = string_at(*tokens, "access_token");
    const auto* account = string_at(*tokens, "account_id");
    if (!access || *access != access_token || !account || account->empty() || !no_controls(*account)) {
        return RuntimeError::invalid_request;
    }
    return *account;
}

Result<std::pair<std::string, std::string>, RuntimeError> usage_candidate_from_import(
    const WorkerGrant& grant, const core::ProfileId& profile, const Json& envelope) {
    const auto& invocation = grant.invocation();
    if (!invocation || invocation->verb() != core::Verb::import_profile) {
        return RuntimeError::denied;
    }
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    if (now < 0) {
        return RuntimeError::invalid_request;
    }
    const auto profile_home = grant.profile_config_home(profile);
    const auto binding = access_binding(envelope, "import");
    if (invocation->profile() != profile || !has_read_root(grant, profile_home)
        || profile.value() != "primary" || !binding || invocation->account_hash() != binding->account) {
        return RuntimeError::denied;
    }
    const auto* auth = envelope.get("auth");
    const auto auth_bytes = auth ? safe_auth_bytes(*auth) : std::nullopt;
    const auto candidate = auth ? access_identity(*auth) : std::nullopt;
    if (!candidate || !auth_bytes || !candidate->external || candidate->expires_ms <= now
        || !matches_identity(*binding, *candidate, *auth_bytes) || !file_backend(profile_home)) {
        return RuntimeError::denied;
    }

    const auto current = home_detail::read_regular_optional(grant.profile_auth_path(profile));
    if (!current) {
        return current.error();
    }
    const auto& expected = invocation->expected_sha256();
    if (current->has_value() != expected.has_value()) {
        return RuntimeError::denied;
    }
    if (*current) {
        const auto sha = digest(**current);
        if (!sha || *sha != *expected) {
            return RuntimeError::denied;
        }
        const auto credential = core::parse_json(**current);
        const auto identity = credential ? access_identity(*credential) : std::nullopt;
        if (!identity) {
            return RuntimeError::denied;
        }
        const auto account = digest(identity->account);
        const auto user = digest(identity->user);
        if (!account || account->substr(0, 16) != binding->account
            || !user || user->substr(0, 16) != binding->user) {
            return RuntimeError::denied;
        }
        if (identity->external) {
            const auto owner = current_binding(grant.home(), **current, *identity);
            if (!owner || owner->owner_host != binding->owner_host || owner->owner_profile != binding->owner_profile) {
                return RuntimeError::denied;
            }
        } else if (const auto& handover = binding->handover;
                   !handover || as_str(handover->previous_owner_host) != core::as_str(grant.target())
                   || as_str(handover->previous_owner_profile) != binding->owner_profile
                   || handover->previous_sha256 != *sha || binding->owner_host == as_str(handover->previous_owner_host)) {
            return RuntimeError::denied;
        }
    }
    if (!no_controls(candidate->account)) {
        return RuntimeError::invalid_request;
    }
    return std::pair(candidate->access, candidate->account);
}

std::optional<std::string> read_gateway_admin_token(core::HostId host) {
    const auto path = std::filesystem::path(core::host_config(host).gateway_repo) / ".env";
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        return std::nullopt;
    }
    const std::string contents{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    if (file.bad() || !core::valid_utf8(contents)) {
        return std::nullopt;
    }
    constexpr std::string_view key = "DENO_DEPLOY_TOKEN=";
    auto remaining = std::string_view(contents);
    while (!remaining.empty()) {
        const auto end = remaining.find('\n');
        auto line = trim(remaining.substr(0, end));
        if (line.starts_with(key)) {
            line.remove_prefix(key.size());
            const auto value = trim_quotes(trim_quotes(trim(line), '"'), '\'');
            if (!value.empty() && no_controls(value)) {
                return std::string(value);
            }
        }
        if (end == std::string_view::npos) {
            break;
        }
        remaining.remove_prefix(end + 1);
    }
    return std::nullopt;
}

}  // namespace watchdog::platform
