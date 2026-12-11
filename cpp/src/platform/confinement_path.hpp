#pragma once

#include "watchdog/core/result.hpp"

#include <filesystem>
#include <string>
#include <string_view>

namespace watchdog::platform::detail {

inline core::Result<std::filesystem::path, std::string> canonical_object(
    const std::filesystem::path& path, std::filesystem::file_type expected,
    std::string_view mismatch) {
    if (path.native().find('\0') != std::string::npos) {
        return std::string("file name contained an unexpected NUL byte");
    }
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path, error);
    if (error) {
        return error.message();
    }
    if (status.type() != expected) {
        return std::string(mismatch);
    }
    auto canonical = std::filesystem::canonical(path, error);
    if (error) {
        return error.message();
    }
    return canonical;
}

}  // namespace watchdog::platform::detail
