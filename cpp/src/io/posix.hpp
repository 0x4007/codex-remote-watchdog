#pragma once

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <system_error>

namespace watchdog::io::detail {

using SteadyClock = std::chrono::steady_clock;
using Deadline = SteadyClock::time_point;

inline Deadline deadline_after(Deadline start, std::chrono::milliseconds budget) noexcept {
    if (budget <= std::chrono::milliseconds::zero()) {
        return start;
    }
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(Deadline::max() - start);
    return budget >= remaining ? Deadline::max() : start + budget;
}

inline int poll_timeout(Deadline deadline) noexcept {
    const auto now = SteadyClock::now();
    if (deadline <= now) {
        return 0;
    }
    const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - now).count();
    return static_cast<int>(std::min<std::chrono::milliseconds::rep>(remaining, INT_MAX));
}

inline std::error_code os_error(int error = errno) noexcept {
    return {error, std::generic_category()};
}

}  // namespace watchdog::io::detail
