#pragma once

#include "watchdog/core/json.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <optional>
#include <string>
#include <string_view>

namespace watchdog::gateway::detail {

// Unicode White_Space, as used by Rust str::trim and str::split_whitespace.
inline constexpr std::array<std::string_view, 25> whitespace{
    "\t", "\n", "\v", "\f", "\r", " ", "\xC2\x85", "\xC2\xA0", "\xE1\x9A\x80",
    "\xE2\x80\x80", "\xE2\x80\x81", "\xE2\x80\x82", "\xE2\x80\x83", "\xE2\x80\x84",
    "\xE2\x80\x85", "\xE2\x80\x86", "\xE2\x80\x87", "\xE2\x80\x88", "\xE2\x80\x89",
    "\xE2\x80\x8A", "\xE2\x80\xA8", "\xE2\x80\xA9", "\xE2\x80\xAF", "\xE2\x81\x9F",
    "\xE3\x80\x80",
};

inline std::string_view trim_start(std::string_view text) {
    for (;;) {
        const auto space = std::ranges::find_if(whitespace, [text](auto c) { return text.starts_with(c); });
        if (space == whitespace.end()) {
            return text;
        }
        text.remove_prefix(space->size());
    }
}

inline std::string_view trim_end(std::string_view text) {
    for (;;) {
        const auto space = std::ranges::find_if(whitespace, [text](auto c) { return text.ends_with(c); });
        if (space == whitespace.end()) {
            return text;
        }
        text.remove_suffix(space->size());
    }
}

inline std::string_view trim(std::string_view text) {
    return trim_end(trim_start(text));
}

inline std::string_view first_word(std::string_view text) {
    text = trim_start(text);
    std::size_t first_space = text.size();
    for (const auto space : whitespace) {
        first_space = std::min(first_space, text.find(space));
    }
    return text.substr(0, first_space);
}

inline std::string_view last_word(std::string_view text) {
    text = trim_end(text);
    std::size_t last_space_end = 0;
    for (const auto space : whitespace) {
        if (const auto at = text.rfind(space); at != std::string_view::npos) {
            last_space_end = std::max(last_space_end, at + space.size());
        }
    }
    return text.substr(last_space_end);
}

inline std::optional<std::string_view> next_line(std::string_view& text) {
    if (text.empty()) {
        return std::nullopt;
    }
    const auto newline = text.find('\n');
    auto line = text.substr(0, newline);
    if (newline == std::string_view::npos) {
        text = {};
    } else {
        text.remove_prefix(newline + 1);
        if (line.ends_with('\r')) {
            line.remove_suffix(1);
        }
    }
    return line;
}

template <typename Integer>
std::optional<Integer> parse_integer(std::string_view text, int base = 10) {
    if (text.starts_with('+')) {
        text.remove_prefix(1);
        if (text.starts_with('-')) {
            return std::nullopt;
        }
    }
    if (text.empty()) {
        return std::nullopt;
    }
    Integer output{};
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, output, base);
    return result.ec == std::errc{} && result.ptr == end ? std::optional(output) : std::nullopt;
}

inline bool lower_hex(std::string_view text) {
    return std::ranges::all_of(text, [](char byte) {
        return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f');
    });
}

template <typename T>
core::Json nullable(const std::optional<T>& value) {
    return value ? core::Json(*value) : core::Json(nullptr);
}

template <typename Range, typename Convert>
core::JsonArray json_array(const Range& values, Convert convert) {
    core::JsonArray result;
    result.reserve(values.size());
    for (const auto& value : values) {
        result.push_back(convert(value));
    }
    return result;
}

inline const std::string* string_at(const core::Json* value) {
    return value ? value->as_string() : nullptr;
}

inline bool text_is(const core::Json* value, std::string_view text) {
    const auto* string = string_at(value);
    return string && *string == text;
}

}  // namespace watchdog::gateway::detail
