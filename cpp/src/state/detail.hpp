#pragma once

#include "watchdog/core/json.hpp"

#include <cmath>
#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <limits>
#include <locale>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace watchdog::state::detail {

template <typename Value>
using IoResult = core::Result<Value, std::error_code>;

class Descriptor {
public:
    explicit Descriptor(int fd) noexcept : fd_(fd) {}
    ~Descriptor();
    Descriptor(Descriptor&& other) noexcept : fd_(other.release()) {}
    Descriptor& operator=(Descriptor&&) = delete;
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] int release() noexcept { return std::exchange(fd_, -1); }

private:
    int fd_;
};

[[nodiscard]] std::error_code last_error();
[[nodiscard]] std::filesystem::path parent_directory(const std::filesystem::path& path);
[[nodiscard]] IoResult<void> create_private_directory(const std::filesystem::path& path);
[[nodiscard]] IoResult<std::string> read_file(const std::filesystem::path& path, bool require_utf8);
[[nodiscard]] IoResult<void> atomic_write(const std::filesystem::path& path, std::string_view bytes,
                                          std::string_view temp_name, bool sync_parent);
[[nodiscard]] IoResult<Descriptor> lock_ledger(const std::filesystem::path& path);

// A typed serde field is required to occur at most once.
[[nodiscard]] inline const core::Json* unique_field(const core::JsonObject& object, std::string_view key) {
    const core::Json* found = nullptr;
    for (const auto& [name, value] : object) {
        if (name == key) {
            if (found) {
                return nullptr;
            }
            found = &value;
        }
    }
    return found;
}

[[nodiscard]] inline std::int64_t saturating_sub(std::int64_t left, std::int64_t right) noexcept {
    if (right > 0 && left < std::numeric_limits<std::int64_t>::min() + right) {
        return std::numeric_limits<std::int64_t>::min();
    }
    if (right < 0 && left > std::numeric_limits<std::int64_t>::max() + right) {
        return std::numeric_limits<std::int64_t>::max();
    }
    return left - right;
}

[[nodiscard]] inline std::int64_t add_nonnegative(std::int64_t value, std::int64_t increment) noexcept {
    return value > std::numeric_limits<std::int64_t>::max() - increment
        ? std::numeric_limits<std::int64_t>::max()
        : value + increment;
}

[[nodiscard]] inline std::string fixed_decimal(double value, int precision) {
    if (std::isnan(value)) {
        return "NaN";
    }
    std::ostringstream text;
    text.imbue(std::locale::classic());
    text << std::fixed << std::setprecision(precision) << value;
    return text.str();
}

}  // namespace watchdog::state::detail
