#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <string_view>

namespace watchdog::controller {
namespace text_detail {

// Unicode White_Space as used by Rust's str::trim and split_whitespace.
inline constexpr std::array<std::string_view, 25> WHITESPACE{
    "\t", "\n", "\v", "\f", "\r", " ", "\xC2\x85", "\xC2\xA0", "\xE1\x9A\x80",
    "\xE2\x80\x80", "\xE2\x80\x81", "\xE2\x80\x82", "\xE2\x80\x83", "\xE2\x80\x84",
    "\xE2\x80\x85", "\xE2\x80\x86", "\xE2\x80\x87", "\xE2\x80\x88", "\xE2\x80\x89",
    "\xE2\x80\x8A", "\xE2\x80\xA8", "\xE2\x80\xA9", "\xE2\x80\xAF", "\xE2\x81\x9F",
    "\xE3\x80\x80",
};

}  // namespace text_detail

[[nodiscard]] inline std::size_t whitespace_prefix_bytes(std::string_view text) {
    const auto& spaces = text_detail::WHITESPACE;
    const auto prefix = std::ranges::find_if(spaces, [text](std::string_view space) {
        return text.starts_with(space);
    });
    return prefix == spaces.end() ? 0 : prefix->size();
}

[[nodiscard]] inline std::string_view trim_whitespace(std::string_view text) {
    while (const std::size_t size = whitespace_prefix_bytes(text)) {
        text.remove_prefix(size);
    }
    const auto& spaces = text_detail::WHITESPACE;
    for (;;) {
        const auto suffix = std::ranges::find_if(spaces, [text](std::string_view space) {
            return text.ends_with(space);
        });
        if (suffix == spaces.end()) {
            return text;
        }
        text.remove_suffix(suffix->size());
    }
}

}  // namespace watchdog::controller
