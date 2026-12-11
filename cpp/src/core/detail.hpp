#pragma once

#include <algorithm>
#include <cstddef>
#include <string_view>

namespace watchdog::core::detail {

[[nodiscard]] inline bool is_lower_hex(std::string_view value) {
    return std::ranges::all_of(value, [](char byte) {
        return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f');
    });
}

[[nodiscard]] inline bool is_lower_hex(std::string_view value, std::size_t length) {
    return value.size() == length && is_lower_hex(value);
}

}  // namespace watchdog::core::detail
