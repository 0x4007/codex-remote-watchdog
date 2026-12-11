#pragma once

#include "watchdog/core/result.hpp"

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <system_error>

namespace watchdog::platform {

[[nodiscard]] core::Result<std::string, std::error_code> sha256_bytes(
    std::span<const std::uint8_t> bytes);
[[nodiscard]] core::Result<std::string, std::error_code> sha256_path(
    const std::filesystem::path& path);

}  // namespace watchdog::platform
