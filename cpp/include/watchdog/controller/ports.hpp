#pragma once

#include "watchdog/core/runtime.hpp"

#include <limits>

namespace watchdog::controller {

// The platform binds these fixed operations to its broker. The controller
// cannot specify an executable, endpoint, notification topic or account store.
class ControllerServices {
public:
    virtual ~ControllerServices() = default;
    virtual core::Result<core::HelperRun, core::RuntimeError> helper(
        core::ExecutionTarget target, const core::HelperRequest& request,
        std::chrono::milliseconds deadline) = 0;
    virtual core::Result<core::HttpReply, core::RuntimeError> latest_stable_release() = 0;
    virtual core::Result<core::HttpReply, core::RuntimeError> repair_decision(
        const core::SystemOneRequest& request) = 0;
    virtual core::Result<core::HttpReply, core::RuntimeError> notify(
        const core::NotifyRequest& request) = 0;
    virtual core::Result<core::ProcessOutput, core::RuntimeError> local_cli_version() = 0;
};

[[nodiscard]] core::Result<core::HelperRun, core::RuntimeError> invoke(
    core::RuntimePort& runtime, core::ExecutionTarget target,
    core::Result<core::HelperInvocation, core::InvocationError> invocation,
    std::chrono::milliseconds deadline,
    std::optional<std::vector<std::uint8_t>> input = std::nullopt);

// Persisted timestamps may come from an older clock, including a future
// reservation. Preserve the sign without overflowing on a damaged timestamp.
[[nodiscard]] constexpr std::int64_t elapsed_ms(std::int64_t now, std::int64_t previous) noexcept {
    constexpr auto low = std::numeric_limits<std::int64_t>::min();
    constexpr auto high = std::numeric_limits<std::int64_t>::max();
    if (previous > 0 && now < low + previous) return low;
    if (previous < 0 && now > high + previous) return high;
    return now - previous;
}

constexpr void increment(std::uint32_t& value) noexcept {
    if (value != std::numeric_limits<std::uint32_t>::max()) ++value;
}

}  // namespace watchdog::controller
