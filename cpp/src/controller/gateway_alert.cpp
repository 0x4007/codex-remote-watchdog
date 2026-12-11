#include "watchdog/controller/maintenance.hpp"

#include "maintenance_detail.hpp"

#include <algorithm>
#include <utility>

namespace watchdog::controller {
namespace {

using namespace std::chrono_literals;

constexpr std::int64_t GATEWAY_ENSURE_COOLDOWN_MS = 60 * 60'000;
constexpr std::int64_t GATEWAY_RESTART_COOLDOWN_MS = 6 * 60 * 60'000;
constexpr auto GATEWAY_EFFECT_DEADLINE = 120s;

std::string_view gateway_unit(std::string_view state) {
    if (state == "active") return "active";
    if (state == "inactive") return "inactive";
    return "unknown";
}

bool gateway_down(const GatewayEvaluation& gateway) {
    // Loopback-only, auth failures and unsafe or stale definitions are
    // report-only for gateway service recovery, even with a health failure.
    switch (gateway.status) {
        case GatewayStatus::unavailable:
        case GatewayStatus::job_unknown:
            return true;
        case GatewayStatus::ok:
            return gateway.health && gateway.health != 200;
        default:
            return false;
    }
}

std::optional<core::Verb> gateway_repair(
    const Observation& observation, const state::HostState& host, std::string_view unit,
    std::int64_t now, bool grace) {
    if (grace || host.gateway_unhealthy_cycles < 2) return std::nullopt;

    const auto supports = [&](core::Verb verb) {
        return observation.verbs &&
            std::ranges::find(*observation.verbs, core::as_str(verb)) != observation.verbs->end();
    };
    if (unit == "inactive" && supports(core::Verb::gateway_ensure) &&
        (!host.gateway_ensure_attempt_ms ||
         elapsed_ms(now, *host.gateway_ensure_attempt_ms) >= GATEWAY_ENSURE_COOLDOWN_MS)) {
        return core::Verb::gateway_ensure;
    }
    if (unit == "active" && host.gateway_unhealthy_cycles >= 3 && supports(core::Verb::gateway_restart) &&
        (!host.gateway_restart_attempt_ms ||
         elapsed_ms(now, *host.gateway_restart_attempt_ms) >= GATEWAY_RESTART_COOLDOWN_MS)) {
        return core::Verb::gateway_restart;
    }
    return std::nullopt;
}

std::string bounded_detail(std::string_view text) {
    constexpr std::size_t limit = 180;
    std::string sanitized;
    for (const char character : text) {
        if (character >= ' ' && character <= '~') {
            sanitized.push_back(character);
            if (sanitized.size() == limit) break;
        }
    }
    return sanitized;
}

std::string alert_detail(const std::optional<std::string>& detail) {
    auto text = bounded_detail(detail.value_or(""));
    return text.empty() ? "unknown" : text;
}

struct GatewayEffect {
    std::string result = "helper-error";
    std::string action = "none";
    std::string_view unit = "unknown";
    std::optional<std::string> detail;
};

bool valid_gateway_reply(core::Verb verb, bool ok, std::string_view result,
                         std::string_view action, std::string_view unit) {
    if (unit != gateway_unit(unit)) return false;
    if (result == "state-unknown" || result == "not-eligible") {
        return !ok && action == "none" && unit == "unknown";
    }
    const bool start = verb == core::Verb::gateway_ensure;
    if (action == "none") {
        return start ? ok && result == "running" && unit == "active"
                     : !ok && result == "not-active" && unit == "inactive";
    }
    if (action != (start ? "start" : "restart")) return false;
    if (!ok) return result == (start ? "start-failed" : "restart-failed");
    return unit == "active" && result == (start ? "started" : "restarted");
}

GatewayEffect run_gateway_effect(core::RuntimePort& runtime, core::HostId host, core::Verb verb) {
    const auto run = invoke(runtime, core::ExecutionTarget::remote(host),
                            core::HelperInvocation::make(verb), GATEWAY_EFFECT_DEADLINE);
    GatewayEffect effect;
    if (!run) return effect;
    if (run->process.timed_out) effect.result = "timeout";
    if (!process_success(*run)) return effect;
    const auto envelope = envelope_of(*run);
    if (!envelope || envelope->op != core::as_str(verb) || !envelope->ok) return effect;

    const auto field = [&](std::string_view key) -> std::string_view {
        const auto* value = core::find(envelope->fields, key);
        if (value && value->as_string()) return *value->as_string();
        return {};
    };
    const auto result = field("result");
    const auto action = field("action");
    const auto unit = field("activeState");
    if (field("host") != core::as_str(host) ||
        !valid_gateway_reply(verb, *envelope->ok, result, action, unit)) return effect;
    effect.result = result;
    effect.action = action;
    effect.unit = gateway_unit(unit);
    if (envelope->detail) effect.detail = bounded_detail(*envelope->detail);
    return effect;
}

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
        if (found == observations.end()) continue;

        auto& host_state = watchdog.hosts.at(host);
        const auto& observation = found->second;
        if (!observation.gateway) {
            host_state.gateway_unhealthy_cycles = 0;
            host_state.gateway_unit_state.reset();
            continue;
        }
        const auto& gateway = *observation.gateway;
        const auto name = std::string(core::as_str(host));
        const auto now = clock.wall_ms();
        const auto persist = [&] {
            watchdog.updated_ms = now;
            return static_cast<bool>(store.save(watchdog));
        };
        const auto repair_alert = [&](std::string_view kind, std::string_view subject, std::string message) {
            const auto issue = "gateway-" + std::string(kind);
            auto alert = CycleEvent(issue + "-alert").with_host(name);
            if (!cooldown) {
                log.push(alert.with_result("ledger-unavailable"));
                return false;
            }
            const core::NotifyRequest request{
                "fault:" + name + ":" + issue,
                "codex watchdog: " + name + " gateway " + std::string(subject),
                std::move(message), core::NotifyPriority::high, {"warning", "codex"},
            };
            const auto delivery = maintenance_detail::deliver_and_count(
                runtime, *cooldown, request, now, notifications_sent, notifications_suppressed);
            log.push(alert.with_result(maintenance_detail::delivery_text(delivery)));
            return delivery == state::NotificationResult::sent;
        };
        if (gateway.status == GatewayStatus::not_applicable || gateway.applicable == false) {
            host_state.gateway_unhealthy_cycles = 0;
            host_state.gateway_outage_since_ms.reset();
            host_state.gateway_outage_alerted.reset();
            host_state.gateway_ensure_pending.reset();
            host_state.gateway_ensure_detail.reset();
            host_state.gateway_unit_state.reset();
            continue;
        }

        const auto unit = gateway_unit(gateway.unit_state.value_or(""));
        if (unit == "unknown" || host_state.gateway_unit_state != unit) {
            host_state.gateway_unhealthy_cycles = 0;
        }
        host_state.gateway_unit_state = unit;
        if (gateway.status == GatewayStatus::ok && gateway.health.value_or(200) == 200) {
            if (host_state.gateway_ensure_pending && gateway.health != 200) {
                log.push(CycleEvent("gateway-ensure-alert").with_host(name).with_result("health-unknown")
                    .with_detail("listener is present but /health is not yet 200"));
                continue;
            }
            auto pending = std::exchange(host_state.gateway_ensure_pending, std::nullopt);
            auto pending_detail = std::exchange(host_state.gateway_ensure_detail, std::nullopt);
            const bool had_outage = host_state.gateway_outage_since_ms || host_state.gateway_outage_alerted;
            host_state.gateway_unhealthy_cycles = 0;
            host_state.gateway_outage_since_ms.reset();
            host_state.gateway_outage_alerted.reset();
            if (had_outage || pending) {
                const bool persisted = persist();
                if (had_outage) {
                    log.push(CycleEvent("gateway-outage").with_host(name).with_result("recovered")
                        .field("persisted", persisted ? "true" : "false"));
                }
            }
            if (pending == "started") {
                repair_alert("ensure", "started", "The " + name +
                    " gateway was down; gateway-ensure started it. The listener is present and /health returned 200.");
            } else if (pending) {
                repair_alert("ensure", "start failed",
                    "gateway-ensure reported " + bounded_detail(*pending) + ": " + alert_detail(pending_detail) +
                    ". The gateway is now healthy, so it recovered before verification.");
            } else {
                std::string_view status = "state-unknown";
                if (unit == "active") status = "running";
                if (unit == "inactive") status = "inactive";
                log.push(CycleEvent("gateway-ensure").with_host(name).with_result(status)
                    .field("action", "none").field("activeState", unit));
            }
            continue;
        }

        if (gateway.status == GatewayStatus::unknown) {
            host_state.gateway_unhealthy_cycles = 0;
            host_state.gateway_unit_state = "unknown";
            if (result == "ok") result = "unknown";
            continue;
        }
        result = "degraded";
        if (gateway.status == GatewayStatus::auth_mismatch) {
            host_state.gateway_unhealthy_cycles = 0;
            if (gateway.health == 200 && host_state.gateway_ensure_pending) {
                auto pending = std::exchange(host_state.gateway_ensure_pending, std::nullopt);
                auto pending_detail = std::exchange(host_state.gateway_ensure_detail, std::nullopt);
                if (pending == "started") {
                    repair_alert("ensure", "started", "The " + name +
                        " gateway was down; gateway-ensure started it. The listener answers, "
                        "but gateway authorization still needs attention.");
                } else {
                    repair_alert("ensure", "start failed",
                        "gateway-ensure reported " + bounded_detail(*pending) + ": " + alert_detail(pending_detail) +
                        ". The listener answers, but gateway authorization still needs attention.");
                }
                static_cast<void>(persist());
            }
            continue;
        }

        const bool newly_seen = !host_state.gateway_outage_since_ms;
        if (newly_seen) {
            host_state.gateway_outage_since_ms = now;
            host_state.gateway_outage_alerted = false;
        }
        const bool down = gateway_down(gateway);
        if (down && unit != "unknown") increment(host_state.gateway_unhealthy_cycles);
        else host_state.gateway_unhealthy_cycles = 0;
        const bool grace = elapsed_ms(now, *host_state.gateway_outage_since_ms) <
                           static_cast<std::int64_t>(core::due_ms(host));
        const bool persisted = persist();
        if (newly_seen) {
            log.push(CycleEvent("gateway-outage").with_host(name).with_result("grace")
                .field("status", as_str(gateway.status))
                .field("persisted", persisted ? "true" : "false")
                .with_detail("one-cycle deployment grace recorded before alerting or repair"));
        }

        if (down && host_state.gateway_ensure_pending) {
            const bool delivered = host_state.gateway_ensure_pending == "started"
                ? repair_alert("ensure", "still down", "The " + name +
                    " gateway was down; gateway-ensure started it but the next cycle still reports "
                    "the listener absent or /health failing.")
                : repair_alert("ensure", "start failed", "gateway-ensure start failed: " +
                    alert_detail(host_state.gateway_ensure_detail) + ".");
            host_state.gateway_ensure_pending.reset();
            host_state.gateway_ensure_detail.reset();
            host_state.gateway_outage_alerted = delivered;
            static_cast<void>(persist());
            log.push(CycleEvent("gateway-ensure-alert").with_host(name)
                .with_result(delivered ? "delivered" : "not-delivered"));
            continue;
        }

        const auto verb = down ? gateway_repair(observation, host_state, unit, now, grace) : std::nullopt;
        if (verb) {
            const bool ensure = *verb == core::Verb::gateway_ensure;
            auto& reservation = ensure ? host_state.gateway_ensure_attempt_ms : host_state.gateway_restart_attempt_ms;
            reservation = now;
            auto event = CycleEvent(core::as_str(*verb)).with_host(name);
            if (!persist()) {
                log.push(event.with_result("deferred").field("action", ensure ? "start" : "restart")
                    .with_detail("reservation could not be persisted before the effect"));
                continue;
            }

            const auto effect = run_gateway_effect(runtime, host, *verb);
            host_state.gateway_unit_state = effect.unit;
            if (ensure) {
                if (effect.result == "started" || effect.result == "start-failed" || effect.result == "state-unknown") {
                    host_state.gateway_ensure_pending = effect.result;
                    host_state.gateway_ensure_detail = effect.detail;
                }
            } else {
                host_state.gateway_outage_alerted = effect.result == "restarted"
                    ? repair_alert("restart", "restarted", "The " + name +
                        " gateway unit was active but the listener/health failed for three consecutive cycles; "
                        "gateway-restart restarted it.")
                    : repair_alert("restart", "restart failed", "gateway-restart failed: " +
                        alert_detail(effect.detail) + ".");
            }
            static_cast<void>(persist());
            log.push(event.with_result(bounded_detail(effect.result)).field("action", bounded_detail(effect.action))
                .field("activeState", effect.unit).with_detail(effect.detail.value_or("")));
            if (!ensure || host_state.gateway_ensure_pending) continue;
        }

        if (grace || host_state.gateway_outage_alerted == true) {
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
            "The watchdog evaluated the gateway service; no start or restart was applied on this cycle.",
            std::nullopt);
        const core::NotifyRequest request{
            "fault:" + name + ":gateway",
            "codex watchdog: " + name + " gateway outage",
            "Host " + name + " gateway has been unavailable for at least one watchdog cycle. Status: " +
                status + "; listener: " + std::string(as_str(gateway.listener)) + "; health: " +
                (gateway.health ? std::to_string(*gateway.health) : "unknown") + "; remote control: " +
                bounded_detail(observation.relay_status().value_or("unknown")) + ". " + generic.message,
            core::NotifyPriority::high,
            {"warning", "codex"},
        };
        const auto delivery = maintenance_detail::deliver_and_count(runtime, *cooldown, request, now,
                                                                    notifications_sent, notifications_suppressed);
        const bool delivered = delivery == state::NotificationResult::sent;
        host_state.gateway_outage_alerted = delivered;
        const bool alert_persisted = persist();
        log.push(alert.with_result(delivered ? "delivered" : maintenance_detail::delivery_text(delivery))
            .field("persisted", alert_persisted ? "true" : "false"));
    }
    return result;
}

}  // namespace watchdog::controller
