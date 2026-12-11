#include "watchdog/controller/maintenance.hpp"

#include "maintenance_detail.hpp"

#include <algorithm>

namespace watchdog::controller {
namespace {

// Diagnose only the helper's sanitized health and the controller's validated
// native profile facts. The gateway helper owns capacity and identity parsing.
GatewayAuthDiagnostic diagnose_account_health(const GatewayAccountHealth& health,
                                              const Observation& observation) {
    GatewayAuthDiagnostic diagnostic{"unknown", {}, {}, std::nullopt};
    for (const auto& slot : health.slots) {
        if (slot.state != AccountSlotState::unauthorized) {
            continue;
        }
        diagnostic.failed_slots.push_back(slot.slot);
        if (!slot.native_owner_known || slot.native_owner_codex_home || !slot.account_id_hash) {
            continue;
        }
        const bool has_native_login = std::ranges::any_of(observation.profiles, [&](const auto& profile) {
            const auto* verdict = observation.validation(profile.profile);
            return profile.account_id_hash == slot.account_id_hash && profile.exists &&
                   profile.auth_mode == ProfileAuthMode::chatgpt && profile.has_refresh_token &&
                   !profile.access_owner && verdict && verdict->classification == core::ValidationClass::valid;
        });
        if (has_native_login) {
            diagnostic.drift_slots.push_back(slot.slot);
        }
    }
    if (!diagnostic.drift_slots.empty()) {
        diagnostic.state = "auth_drift";
        diagnostic.detail = "gateway account returned HTTP 401 despite a valid same-account host-local native login; "
                            "verify the gateway native-owner binding on this host";
    } else if (!diagnostic.failed_slots.empty() || health.state == AccountHealthState::auth_failed) {
        diagnostic.state = "auth_failed";
        diagnostic.detail = "gateway account returned HTTP 401; inspect this host's gateway account authorization "
                            "and native-owner binding";
    } else if (health.state == AccountHealthState::ok) {
        diagnostic.state = "ok";
    } else {
        diagnostic.detail = "gateway account health is unverified; native login and Remote connectivity "
                            "do not prove gateway authorization";
    }
    return diagnostic;
}

GatewayAuthDiagnostic gateway_auth_diagnostic(const Observation& observation) {
    if (observation.gateway_auth) {
        return *observation.gateway_auth;
    }
    if (observation.pool && observation.pool->auth_health) {
        return diagnose_account_health(*observation.pool->auth_health, observation);
    }
    GatewayAuthDiagnostic diagnostic{"unknown", {}, {}, std::nullopt};
    if (observation.gateway && observation.gateway->status == GatewayStatus::auth_mismatch) {
        diagnostic.state = "auth_failed";
        diagnostic.detail = observation.gateway->detail.value_or("gateway authorization expectation did not match");
    } else if (observation.gateway && observation.gateway->auth) {
        switch (observation.gateway->auth->state) {
            case GatewayAuthState::ok: diagnostic.state = "ok"; break;
            case GatewayAuthState::mismatch: diagnostic.state = "auth_failed"; break;
            case GatewayAuthState::unknown: break;
        }
    }
    return diagnostic;
}

}  // namespace

std::string_view report_gateway_auth(
    core::RuntimePort& runtime, const core::Clock& clock, const Observations& observations,
    const state::NotificationCooldown* cooldown, CycleLog& log,
    std::uint32_t& notifications_sent, std::uint32_t& notifications_suppressed) {
    std::string_view result = "ok";
    for (const auto host : core::HOST_ORDER) {
        const auto found = observations.find(core::ExecutionTarget::remote(host));
        if (found == observations.end()) {
            continue;
        }
        const auto& observation = found->second;
        const auto diagnostic = gateway_auth_diagnostic(observation);
        const bool failed = diagnostic.state == "auth_drift" || diagnostic.state == "auth_failed";
        if (failed) {
            result = "degraded";
        } else if (diagnostic.state == "unknown" && result == "ok") {
            result = "unknown";
        }
        const auto slots = maintenance_detail::join_slots(diagnostic.failed_slots);
        const auto name = std::string(core::as_str(host));
        const auto source = observation.pool ? observation.pool->source.value_or("unknown") : "unknown";
        log.push(CycleEvent("gateway-auth").with_host(name).with_result(diagnostic.state)
            .field("slots", slots)
            .field("driftSlots", maintenance_detail::join_slots(diagnostic.drift_slots))
            .field("source", source)
            .with_detail(diagnostic.detail.value_or("")));
        if (diagnostic.failed_slots.empty() && !failed) {
            continue;
        }

        auto alert = CycleEvent("gateway-auth-alert").with_host(name);
        if (!cooldown) {
            log.push(alert.with_result("ledger-unavailable"));
            continue;
        }
        const core::NotifyRequest request{
            "fault:" + name + ":gateway_auth",
            "codex watchdog: " + name + " gateway authorization",
            "Host " + name + " gateway slot(s) " + slots + ": " +
                diagnostic.detail.value_or("gateway authorization is unverified") +
                ". Check this host's configured gateway account and native-owner binding before choosing a recovery action.",
            core::NotifyPriority::high,
            {"warning", "codex"},
        };
        const auto delivery = maintenance_detail::deliver_and_count(runtime, *cooldown, request, clock.wall_ms(),
                                                                    notifications_sent, notifications_suppressed);
        log.push(alert.with_result(maintenance_detail::delivery_text(delivery)));
    }
    return result;
}

std::string_view report_gateway_outage(
    const state::StateStorePort& store, core::RuntimePort& runtime, const core::Clock& clock,
    state::WatchdogState& watchdog, const Observations& observations,
    const state::NotificationCooldown* cooldown, CycleLog& log,
    std::uint32_t& notifications_sent, std::uint32_t& notifications_suppressed) {
    std::string_view result = "ok";
    for (const auto host : core::HOST_ORDER) {
        const auto found = observations.find(core::ExecutionTarget::remote(host));
        if (found == observations.end() || !found->second.gateway) {
            continue;
        }
        const auto& observation = found->second;
        const auto& gateway = *observation.gateway;
        const auto name = std::string(core::as_str(host));
        auto& host_state = watchdog.hosts.at(host);
        if (gateway.status == GatewayStatus::ok || gateway.status == GatewayStatus::not_applicable) {
            if (host_state.gateway_outage_since_ms || host_state.gateway_outage_alerted == true) {
                host_state.gateway_outage_since_ms.reset();
                host_state.gateway_outage_alerted.reset();
                watchdog.updated_ms = clock.wall_ms();
                static_cast<void>(store.save(watchdog));
                log.push(CycleEvent("gateway-outage").with_host(name).with_result("recovered"));
            }
            continue;
        }
        if (gateway.status == GatewayStatus::unknown) {
            if (result == "ok") {
                result = "unknown";
            }
            continue;
        }
        result = "degraded";
        if (gateway.status == GatewayStatus::auth_mismatch) {
            continue;
        }

        const auto now = clock.wall_ms();
        if (!host_state.gateway_outage_since_ms) {
            host_state.gateway_outage_since_ms = now;
            host_state.gateway_outage_alerted = false;
            watchdog.updated_ms = now;
            if (!store.save(watchdog)) {
                log.push(CycleEvent("gateway-outage").with_host(name).with_result("persistence-failed"));
            }
            log.push(CycleEvent("gateway-outage").with_host(name).with_result("grace")
                .field("status", as_str(gateway.status))
                .with_detail("one-cycle deployment grace recorded before alerting"));
        }
        const bool due = elapsed_ms(now, *host_state.gateway_outage_since_ms) >=
                         static_cast<std::int64_t>(core::due_ms(host));
        if (!due || host_state.gateway_outage_alerted == true) {
            continue;
        }
        auto alert = CycleEvent("gateway-outage-alert").with_host(name);
        if (!cooldown) {
            log.push(alert.with_result("ledger-unavailable"));
            continue;
        }
        const auto status = std::string(as_str(gateway.status));
        const auto generic = state::build_repair_alert(
            host, "gateway=" + status,
            "No gateway restart was attempted; inspect this host's gateway service and deployment state.",
            std::nullopt);
        const core::NotifyRequest request{
            "fault:" + name + ":gateway",
            "codex watchdog: " + name + " gateway outage",
            "Host " + name + " gateway has been unavailable for at least one watchdog cycle. Status: " +
                status + "; listener: " + std::string(as_str(gateway.listener)) + "; remote control: " +
                std::string(observation.relay_status().value_or("unknown")) + ". " + generic.message,
            core::NotifyPriority::high,
            {"warning", "codex"},
        };
        const auto delivery = maintenance_detail::deliver_and_count(runtime, *cooldown, request, now,
                                                                    notifications_sent, notifications_suppressed);
        const bool delivered = delivery == state::NotificationResult::sent;
        host_state.gateway_outage_alerted = delivered;
        watchdog.updated_ms = now;
        const bool persisted = static_cast<bool>(store.save(watchdog));
        log.push(alert.with_result(delivered ? "delivered" : maintenance_detail::delivery_text(delivery))
            .field("persisted", persisted ? "true" : "false"));
    }
    return result;
}

}  // namespace watchdog::controller
