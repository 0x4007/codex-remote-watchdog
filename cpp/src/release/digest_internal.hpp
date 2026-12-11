#pragma once

#include "watchdog/platform/digest.hpp"

namespace watchdog::platform::release_detail {

core::Result<std::string, std::error_code> sha256_parts(
    std::span<const std::span<const std::uint8_t>> parts);

}  // namespace watchdog::platform::release_detail
