#pragma once

#include "watchdog/controller/controller.hpp"

namespace watchdog::parity {

[[nodiscard]] inline core::Json summarize(const controller::CycleSummary& summary) {
    core::JsonArray hosts;
    for (const auto host : summary.hosts_checked) hosts.emplace_back(core::as_str(host));
    core::JsonArray events;
    for (const auto& event : summary.events) events.push_back(controller::to_json(event));
    return core::JsonObject{
        {"startedMs", summary.started_ms},
        {"finishedMs", summary.finished_ms},
        {"hostsChecked", std::move(hosts)},
        {"overallStatus", summary.overall_status},
        {"notificationsSent", summary.notifications_sent},
        {"notificationsSuppressed", summary.notifications_suppressed},
        {"repairsAttempted", summary.repairs_attempted},
        {"repairsDeferred", summary.repairs_deferred},
        {"sharesApplied", summary.shares_applied},
        {"poolFailures", summary.pool_failures},
        {"events", std::move(events)},
    };
}

}  // namespace watchdog::parity
