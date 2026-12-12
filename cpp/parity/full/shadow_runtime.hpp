#pragma once

#include "watchdog/core/runtime.hpp"

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace shadow {

namespace core = watchdog::core;

inline constexpr std::size_t max_calls_per_cycle = 128;

class Divergence final {
public:
    // Paths contain only fixed schema keys and numeric array indices.
    Divergence(std::string path, std::string_view reason)
        : path_(std::move(path)), reason_(reason) {}

    [[nodiscard]] const std::string& path() const noexcept { return path_; }
    [[nodiscard]] std::string_view reason() const noexcept { return reason_; }

private:
    std::string path_;
    std::string_view reason_;
};

void validate_runtime_record(const core::JsonArray& calls, const core::JsonArray& attempted_effects);

// The arrays must outlive the runtime. No observation can be returned twice.
[[nodiscard]] std::unique_ptr<core::RuntimePort> make_runtime(
    const core::JsonArray& calls, const core::JsonArray& attempted_effects);

void finish_runtime(const core::RuntimePort& runtime);

}  // namespace shadow
