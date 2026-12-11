#pragma once

#include <array>
#include <string_view>

namespace watchdog::platform::detail {

// Rust's str::trim/split_whitespace use the Unicode White_Space property.
inline std::size_t whitespace_prefix(std::string_view text) {
    if (text.empty()) {
        return 0;
    }
    const auto byte = static_cast<unsigned char>(text.front());
    if (byte == ' ' || (byte >= '\t' && byte <= '\r')) {
        return 1;
    }
    if (byte < 0x80) {
        return 0;
    }
    constexpr std::array<std::string_view, 19> unicode_space{
        "\xc2\x85", "\xc2\xa0", "\xe1\x9a\x80", "\xe2\x80\x80", "\xe2\x80\x81",
        "\xe2\x80\x82", "\xe2\x80\x83", "\xe2\x80\x84", "\xe2\x80\x85", "\xe2\x80\x86",
        "\xe2\x80\x87", "\xe2\x80\x88", "\xe2\x80\x89", "\xe2\x80\x8a", "\xe2\x80\xa8",
        "\xe2\x80\xa9", "\xe2\x80\xaf", "\xe2\x81\x9f", "\xe3\x80\x80",
    };
    for (const auto space : unicode_space) {
        if (text.starts_with(space)) {
            return space.size();
        }
    }
    return 0;
}

inline std::string_view trim_space(std::string_view text) {
    while (const auto count = whitespace_prefix(text)) {
        text.remove_prefix(count);
    }
    while (!text.empty()) {
        auto start = text.size() - 1;
        while (start > 0 && (static_cast<unsigned char>(text[start]) & 0xc0U) == 0x80U) {
            --start;
        }
        if (whitespace_prefix(text.substr(start)) == 0) {
            break;
        }
        text = text.substr(0, start);
    }
    return text;
}

inline std::string_view take_word(std::string_view& text) {
    while (const auto count = whitespace_prefix(text)) {
        text.remove_prefix(count);
    }
    std::size_t end = 0;
    while (end < text.size() && whitespace_prefix(text.substr(end)) == 0) {
        ++end;
    }
    const auto word = text.substr(0, end);
    text.remove_prefix(end);
    return word;
}

inline std::string_view take_line(std::string_view& text) {
    const auto end = text.find('\n');
    auto line = text.substr(0, end);
    if (end != std::string_view::npos && line.ends_with('\r')) {
        line.remove_suffix(1);
    }
    text = end == std::string_view::npos ? std::string_view{} : text.substr(end + 1);
    return line;
}

}  // namespace watchdog::platform::detail
