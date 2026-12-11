#include "detail.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <limits>

namespace watchdog::credentials {
namespace {

using core::Json;

bool ascii_digit(char byte) noexcept {
    return byte >= '0' && byte <= '9';
}

std::optional<int> decimal(std::string_view digits) {
    int result = 0;
    for (const char digit : digits) {
        if (!ascii_digit(digit)) {
            return std::nullopt;
        }
        result = result * 10 + (digit - '0');
    }
    return result;
}

std::optional<std::chrono::minutes> parse_offset(std::string_view offset) {
    using namespace std::chrono;
    if (offset == "Z" || offset == "z") {
        return minutes{0};
    }
    if (offset.size() != 6 || (offset[0] != '+' && offset[0] != '-') || offset[3] != ':') {
        return std::nullopt;
    }
    const auto hour = decimal(offset.substr(1, 2));
    const auto minute = decimal(offset.substr(4, 2));
    if (!hour || !minute || *hour > 23 || *minute > 59) {
        return std::nullopt;
    }
    const auto minutes_from_utc = hours{*hour} + minutes{*minute};
    return offset[0] == '+' ? minutes_from_utc : -minutes_from_utc;
}

std::optional<std::string> decode_url_base64(std::string_view encoded) {
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    while (encoded.ends_with('=')) {
        encoded.remove_suffix(1);
    }
    if ((encoded.size() % 4) == 1) {
        return std::nullopt;
    }

    std::string decoded;
    decoded.reserve((encoded.size() / 4) * 3 + (encoded.size() % 4));
    unsigned int bits = 0;
    unsigned int count = 0;
    for (const auto character : encoded) {
        const auto digit = alphabet.find(character);
        if (digit == std::string_view::npos) {
            return std::nullopt;
        }
        bits = (bits << 6U) | static_cast<unsigned int>(digit);
        count += 6;
        if (count >= 8) {
            count -= 8;
            decoded.push_back(static_cast<char>((bits >> count) & 0xFFU));
        }
        bits &= (1U << count) - 1U;
    }
    if (bits != 0) {
        return std::nullopt;
    }
    return decoded;
}

std::optional<Json> decode_jwt_payload(std::string_view access) {
    const auto first = access.find('.');
    if (first == std::string_view::npos) {
        return std::nullopt;
    }
    const auto second = access.find('.', first + 1);
    if (second == std::string_view::npos || second == first + 1
        || access.find('.', second + 1) != std::string_view::npos) {
        return std::nullopt;
    }
    auto decoded = decode_url_base64(access.substr(first + 1, second - first - 1));
    if (!decoded) {
        return std::nullopt;
    }
    auto value = core::parse_json(*decoded);
    if (!value) {
        return std::nullopt;
    }
    return std::move(*value);
}

std::pair<const Json*, const Json*> jwt_fields(const Json& claims) {
    constexpr std::string_view identity = "https://api.openai.com/auth";
    if (const auto* fields = claims.as_array(); fields && fields->size() == 2) {
        return {&(*fields)[0], &(*fields)[1]};
    }
    if (detail::has_duplicate_field(claims, "exp")
        || detail::has_duplicate_field(claims, identity)) {
        return {nullptr, nullptr};
    }
    return {claims.get("exp"), claims.get(identity)};
}

std::int64_t expiry_ms(const Json& value) {
    const auto expiration = value.as_f64();
    if (!expiration || !std::isfinite(*expiration) || *expiration <= 0) {
        return 0;
    }
    const auto millis = *expiration * 1'000.0;
    constexpr auto limit = std::numeric_limits<std::int64_t>::max();
    return millis >= static_cast<double>(limit) ? limit : static_cast<std::int64_t>(millis);
}

std::optional<std::string> copy_field(const Json& object, std::string_view key) {
    const auto* value = detail::string_field(object, key);
    return value ? std::optional{*value} : std::nullopt;
}

bool version_character(char byte) {
    return ascii_digit(byte) || (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z')
        || byte == '.' || byte == '-' || byte == '+';
}

bool version_core(std::string_view text) {
    for (int segment = 0; segment < 3; ++segment) {
        const auto dot = text.find('.');
        const auto digits = text.substr(0, dot);
        if (digits.empty() || !std::ranges::all_of(digits, ascii_digit)) {
            return false;
        }
        if (dot == std::string_view::npos) {
            return segment == 2;
        }
        text.remove_prefix(dot + 1);
    }
    return false;
}

}  // namespace

std::pair<std::optional<std::string>, std::optional<std::string>> credential_tokens(Bytes bytes) {
    const auto value = core::parse_json(detail::as_text(bytes));
    const auto* tokens = value ? value->get("tokens") : nullptr;
    return tokens ? std::pair{copy_field(*tokens, "account_id"), copy_field(*tokens, "access_token")}
                  : std::pair<std::optional<std::string>, std::optional<std::string>>{};
}

std::optional<std::string> account_id_of(Bytes bytes) {
    return credential_tokens(bytes).first;
}

bool has_refresh_token(Bytes bytes) {
    const auto value = core::parse_json(detail::as_text(bytes));
    const auto* tokens = value ? value->get("tokens") : nullptr;
    const auto* refresh = tokens ? detail::string_field(*tokens, "refresh_token") : nullptr;
    return refresh && !refresh->empty();
}

std::optional<std::int64_t> parse_rfc3339_ms(std::string_view value) {
    using namespace std::chrono;

    // The pinned time crate consumes one separator byte between date and clock.
    if (value.size() < 20 || value[4] != '-' || value[7] != '-'
        || value[13] != ':' || value[16] != ':') {
        return std::nullopt;
    }
    const auto year_number = decimal(value.substr(0, 4));
    const auto month_number = decimal(value.substr(5, 2));
    const auto day_number = decimal(value.substr(8, 2));
    const auto hour = decimal(value.substr(11, 2));
    const auto minute = decimal(value.substr(14, 2));
    const auto second = decimal(value.substr(17, 2));
    if (!year_number || !month_number || !day_number || !hour || !minute || !second
        || *hour > 23 || *minute > 59 || *second > 60) {
        return std::nullopt;
    }
    const year_month_day date = year{*year_number} / month{static_cast<unsigned>(*month_number)}
        / day{static_cast<unsigned>(*day_number)};
    if (!date.ok()) {
        return std::nullopt;
    }

    value.remove_prefix(19);
    int millis = 0;
    if (value.starts_with('.')) {
        value.remove_prefix(1);
        if (value.empty() || !ascii_digit(value.front())) {
            return std::nullopt;
        }
        int multiplier = 100;
        while (!value.empty() && ascii_digit(value.front())) {
            millis += (value.front() - '0') * multiplier;
            multiplier /= 10;
            value.remove_prefix(1);
        }
    }
    const auto offset = parse_offset(value);
    if (!offset) {
        return std::nullopt;
    }

    const auto utc = sys_days{date} + hours{*hour} + minutes{*minute}
        + seconds{std::min(*second, 59)} - *offset;
    if (*second == 60) {
        const auto today = floor<days>(utc);
        const year_month_day utc_date{today};
        if (utc - today != days{1} - seconds{1} || utc_date.year() < year{-9999}
            || utc_date.year() > year{9999}
            || utc_date.month() == year_month_day{today + days{1}}.month()) {
            return std::nullopt;
        }
        millis = 999;
    }
    return duration_cast<milliseconds>(utc.time_since_epoch()).count() + millis;
}

std::optional<std::int64_t> last_refresh_ms_of(Bytes bytes) {
    const auto value = core::parse_json(detail::as_text(bytes));
    const auto* last = value ? detail::string_field(*value, "last_refresh") : nullptr;
    return last ? parse_rfc3339_ms(*last) : std::nullopt;
}

std::optional<CredentialIdentity> access_identity(Bytes bytes) {
    const auto value = core::parse_json(detail::as_text(bytes));
    const auto* tokens = value ? value->get("tokens") : nullptr;
    if (!tokens) {
        return std::nullopt;
    }
    const auto* access = detail::string_field(*tokens, "access_token");
    const auto* account = detail::string_field(*tokens, "account_id");
    if (!access || access->empty() || !account || account->empty()) {
        return std::nullopt;
    }
    const auto claims = decode_jwt_payload(*access);
    if (!claims) {
        return std::nullopt;
    }
    const auto [exp, auth] = jwt_fields(*claims);
    if (!exp || !auth) {
        return std::nullopt;
    }
    const auto* user = detail::string_field(*auth, "chatgpt_user_id");
    const auto* claim_account = detail::string_field(*auth, "chatgpt_account_id");
    const auto expires_ms = expiry_ms(*exp);
    if (!user || user->empty() || !claim_account || *claim_account != *account || expires_ms <= 0) {
        return std::nullopt;
    }
    const auto* raw_mode = detail::string_field(*value, "auth_mode");
    auto mode = CredentialMode::chatgpt;
    if (raw_mode && *raw_mode != "chatgpt") {
        if (*raw_mode != "chatgptAuthTokens") {
            return std::nullopt;
        }
        mode = CredentialMode::chatgpt_auth_tokens;
    }
    return CredentialIdentity{mode, *access, *account, *user, expires_ms,
                              copy_field(*auth, "chatgpt_plan_type")};
}

std::optional<ExternalAuth> external_auth_from_bytes(Bytes bytes, std::int64_t now_ms) {
    const auto value = core::parse_json(detail::as_text(bytes));
    if (!value) {
        return std::nullopt;
    }
    const auto* last_refresh = value->get("last_refresh");
    if (last_refresh && last_refresh->is_null()) {
        return std::nullopt;
    }
    auto auth = detail::decode_external_auth(core::sorted_json(*value));
    if (!auth || !auth->has_safe_shape()
        || (auth->last_refresh && !parse_rfc3339_ms(*auth->last_refresh))) {
        return std::nullopt;
    }
    const auto identity = access_identity(bytes);
    if (!identity || identity->mode != CredentialMode::chatgpt_auth_tokens
        || identity->expires_ms <= now_ms || identity->access != auth->tokens.access_token
        || identity->account != auth->tokens.account_id) {
        return std::nullopt;
    }
    return auth;
}

std::vector<std::uint8_t> auth_bytes(const ExternalAuth& auth) {
    const auto text = core::serialize_json(to_json(auth));
    const auto bytes = detail::as_bytes(text);
    return {bytes.begin(), bytes.end()};
}

std::optional<ExternalAuth> project_access(Bytes bytes, std::int64_t now_ms) {
    auto identity = access_identity(bytes);
    if (!identity || identity->mode != CredentialMode::chatgpt || identity->expires_ms <= now_ms
        || !has_refresh_token(bytes)) {
        return std::nullopt;
    }
    const auto original = core::parse_json(detail::as_text(bytes));
    auto last_refresh = copy_field(*original, "last_refresh");
    if (last_refresh && !parse_rfc3339_ms(*last_refresh)) {
        last_refresh.reset();
    }
    return ExternalAuth{
        AuthMode::chatgpt_auth_tokens, {},
        {identity->access, std::move(identity->access), {}, std::move(identity->account), {}},
        std::move(last_refresh), {},
    };
}

bool valid_access_envelope(const AccessEnvelope& envelope, std::int64_t now_ms) {
    if (envelope.sharing != ACCESS_SHARING || !envelope.auth) {
        return false;
    }
    const auto bytes = auth_bytes(*envelope.auth);
    const auto identity = access_identity(bytes);
    return identity && external_auth_from_bytes(bytes, now_ms)
        && envelope.binding.leaf_sha256 == sha256_hex(bytes)
        && envelope.binding.account_id_hash == account_hash(identity->account)
        && envelope.binding.user_id_hash == user_hash(identity->user);
}

core::ValidationClass classify_usage_status(std::uint16_t status) noexcept {
    switch (status) {
        case 200: return core::ValidationClass::valid;
        case 401: return core::ValidationClass::invalid;
        default: return core::ValidationClass::unknown;
    }
}

bool usage_payload_looks_valid(const Json& value) noexcept {
    const auto* plan = detail::string_field(value, "plan_type");
    const auto* rate_limit = value.get("rate_limit");
    return plan && !plan->empty() && rate_limit && rate_limit->as_object();
}

std::optional<std::string> parse_version_token(std::string_view text) {
    for (std::size_t position = 0; position < text.size(); ++position) {
        if (!ascii_digit(text[position])) {
            continue;
        }
        const auto tail = text.substr(position);
        const auto end = std::ranges::find_if_not(tail, version_character);
        const auto candidate = tail.substr(0, static_cast<std::size_t>(end - tail.begin()));
        if (version_core(candidate.substr(0, candidate.find_first_of("-+")))) {
            return std::string(candidate);
        }
    }
    return std::nullopt;
}

}  // namespace watchdog::credentials
