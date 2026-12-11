#pragma once

#include "watchdog/controller/controller.hpp"
#include "watchdog/controller/model.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace watchdog::controller {

enum class HostUpdateKind { none, update, reload, update_reload };

struct HostUpdateAction {
    HostUpdateKind kind;
    std::string_view reason;

    bool operator==(const HostUpdateAction&) const = default;
};

struct HostUpdateFacts {
    bool reachable;
    std::optional<std::string_view> latest;
    std::optional<std::string_view> cli_version;
    std::optional<std::string_view> app_server_version;
    std::optional<std::string_view> managed_codex_version;
    std::optional<std::int64_t> last_update_ms;
    std::uint32_t update_failures;
    std::int64_t now_ms;
};

[[nodiscard]] std::int64_t update_retry_delay_ms(std::uint32_t update_failures);
[[nodiscard]] HostUpdateAction plan_host_update(const HostUpdateFacts& facts);
[[nodiscard]] std::optional<std::string> stable_version_from_release_location(
    std::optional<std::string_view> location);
[[nodiscard]] bool installed_reaches_release(std::optional<std::string_view> installed,
                                              std::optional<std::string_view> latest);
[[nodiscard]] bool serves_stale_version(std::optional<std::string_view> managed_codex_version,
                                        std::optional<std::string_view> app_server_version);

void maybe_check_release(core::RuntimePort& runtime, const core::Clock& clock,
                         state::WatchdogState& watchdog, CycleLog& log);
void log_fleet_versions(core::RuntimePort& runtime, const state::WatchdogState& watchdog,
                        const Observations& observations, CycleLog& log);
[[nodiscard]] core::Result<void, ControllerError> maybe_update_host(
    const state::StateStorePort& store, core::RuntimePort& runtime, core::HostId host,
    const Observation& observation, state::WatchdogState& watchdog, const core::Clock& clock,
    const state::NotificationCooldown* cooldown, CycleLog& log,
    std::uint32_t& notifications_sent, std::uint32_t& notifications_suppressed);

struct RepairReport {
    std::uint32_t attempted = 0;
    std::uint32_t applied = 0;
    std::uint32_t failed = 0;
    std::uint32_t deferred = 0;
};

[[nodiscard]] core::Result<RepairReport, ControllerError> escalate_repair_needs(
    const state::StateStorePort& store, state::WatchdogState& watchdog,
    const Observations& observations, core::RuntimePort& runtime, const core::Clock& clock,
    const state::NotificationCooldown* cooldown, CycleLog& log,
    std::uint32_t& notifications_sent, std::uint32_t& notifications_suppressed);

void report_host_local_credentials(
    core::RuntimePort& runtime, const core::Clock& clock, state::WatchdogState& watchdog,
    const Observations& observations, std::vector<CredentialFailure> extra_failures,
    const state::NotificationCooldown* cooldown, CycleLog& log,
    std::uint32_t& notifications_sent, std::uint32_t& notifications_suppressed);
[[nodiscard]] std::string fingerprint(std::string_view value);

[[nodiscard]] std::string_view report_gateway_auth(
    core::RuntimePort& runtime, const core::Clock& clock, const Observations& observations,
    const state::NotificationCooldown* cooldown, CycleLog& log,
    std::uint32_t& notifications_sent, std::uint32_t& notifications_suppressed);
[[nodiscard]] std::string_view report_gateway_outage(
    const state::StateStorePort& store, core::RuntimePort& runtime, const core::Clock& clock,
    state::WatchdogState& watchdog, const Observations& observations,
    const state::NotificationCooldown* cooldown, CycleLog& log,
    std::uint32_t& notifications_sent, std::uint32_t& notifications_suppressed);

}  // namespace watchdog::controller
