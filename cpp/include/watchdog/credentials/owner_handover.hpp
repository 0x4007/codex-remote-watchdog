#pragma once

#include "watchdog/core/json.hpp"

#include <algorithm>
#include <array>

namespace watchdog::credentials {

enum class AccessOwnerHost { vps, mac, pi };
enum class SharedProfile { primary };

namespace detail {

using OwnerName = std::pair<AccessOwnerHost, std::string_view>;
inline constexpr std::array access_owner_names{
    OwnerName{AccessOwnerHost::vps, "vps"},
    OwnerName{AccessOwnerHost::mac, "mac"},
    OwnerName{AccessOwnerHost::pi, "pi"},
};

}  // namespace detail

[[nodiscard]] constexpr std::string_view as_str(AccessOwnerHost host) noexcept {
    const auto& names = detail::access_owner_names;
    const auto entry = std::ranges::find(names, host, &detail::OwnerName::first);
    return entry == names.end() ? std::string_view{} : entry->second;
}

[[nodiscard]] constexpr std::optional<AccessOwnerHost> parse_owner_host(std::string_view name) noexcept {
    const auto& names = detail::access_owner_names;
    const auto entry = std::ranges::find(names, name, &detail::OwnerName::second);
    return entry == names.end() ? std::nullopt : std::optional{entry->first};
}

[[nodiscard]] constexpr std::string_view as_str(SharedProfile profile) noexcept {
    return profile == SharedProfile::primary ? "primary" : std::string_view{};
}

[[nodiscard]] constexpr bool is_lower_hex(std::string_view value, std::size_t length) noexcept {
    return value.size() == length && std::ranges::all_of(value, [](char byte) {
        return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f');
    });
}

// The previous owner and destination generation required for a replacement.
struct OwnerHandover {
    AccessOwnerHost previous_owner_host;
    SharedProfile previous_owner_profile;
    std::string previous_sha256;

    [[nodiscard]] bool has_valid_shape() const noexcept {
        return is_lower_hex(previous_sha256, 64);
    }

    bool operator==(const OwnerHandover&) const = default;
};

[[nodiscard]] inline std::optional<OwnerHandover> decode_owner_handover(const core::Json& value) {
    const auto* fields = value.as_object();
    if (!fields) {
        return std::nullopt;
    }
    const auto read_string = [&](std::string_view field) -> const std::string* {
        const auto* entry = value.get(field);
        return entry && std::ranges::count(*fields, field, &core::JsonObject::value_type::first) == 1
            ? entry->as_string() : nullptr;
    };
    const auto* owner = read_string("previousOwnerHost");
    const auto host = owner ? parse_owner_host(*owner) : std::nullopt;
    const auto* profile = read_string("previousOwnerProfile");
    const auto* sha256 = read_string("previousSha256");
    if (!host || !profile || *profile != as_str(SharedProfile::primary) || !sha256) {
        return std::nullopt;
    }
    return OwnerHandover{*host, SharedProfile::primary, *sha256};
}

[[nodiscard]] inline core::Json to_json(const OwnerHandover& handover) {
    return core::JsonObject{
        {"previousOwnerHost", as_str(handover.previous_owner_host)},
        {"previousOwnerProfile", as_str(handover.previous_owner_profile)},
        {"previousSha256", handover.previous_sha256},
    };
}

}  // namespace watchdog::credentials
