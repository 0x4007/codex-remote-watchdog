#pragma once

#include "watchdog/controller/maintenance.hpp"
#include "watchdog/controller/ports.hpp"
#include "watchdog/state/router.hpp"

#include <limits>
#include <span>

namespace watchdog::controller::maintenance_detail {

[[nodiscard]] inline std::int64_t retry_at(std::int64_t now_ms, std::int64_t delay_ms) {
    constexpr auto maximum = std::numeric_limits<std::int64_t>::max();
    return now_ms > maximum - delay_ms ? maximum : now_ms + delay_ms;
}

[[nodiscard]] inline std::string join_slots(std::span<const std::uint64_t> slots) {
    std::string result;
    for (const auto slot : slots) {
        if (!result.empty()) {
            result += ',';
        }
        result += std::to_string(slot);
    }
    return result;
}

[[nodiscard]] inline state::NotificationResult deliver_and_count(
    core::RuntimePort& runtime, const state::NotificationCooldown& cooldown,
    const core::NotifyRequest& request, std::int64_t now_ms,
    std::uint32_t& sent, std::uint32_t& suppressed) {
    const auto delivery = state::deliver_notification(runtime, cooldown, request, now_ms);
    if (!delivery) {
        return state::NotificationResult::failed;
    }
    if (*delivery == state::NotificationResult::sent) {
        increment(sent);
    } else if (*delivery == state::NotificationResult::cooldown) {
        increment(suppressed);
    }
    return *delivery;
}

[[nodiscard]] inline std::string_view delivery_text(state::NotificationResult result) {
    switch (result) {
        case state::NotificationResult::sent: return "sent";
        case state::NotificationResult::cooldown: return "cooldown";
        case state::NotificationResult::failed: return "failed";
    }
    return "failed";
}

struct RepairNeed {
    core::HostId host;
    std::string reason;
    state::FixedRepairFault fault;
};

[[nodiscard]] std::vector<RepairNeed> collect_repair_needs(
    const state::WatchdogState& watchdog, const Observations& observations, CycleLog& log);
[[nodiscard]] std::optional<core::Verb> repair_verb(state::RepairAction action);

}  // namespace watchdog::controller::maintenance_detail
