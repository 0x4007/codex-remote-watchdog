#include "watchdog/controller/maintenance.hpp"

#include "maintenance_detail.hpp"

#include <chrono>
#include <iomanip>
#include <locale>
#include <sstream>

namespace watchdog::controller {
namespace {

using maintenance_detail::RepairNeed;

constexpr std::chrono::milliseconds REPAIR_DEADLINE{120'000};

struct ObservedFaults {
    bool catalog_missing_model;
    bool pool_dead_slot;
    bool relay_errored;
};

ObservedFaults observed_faults(const Observation& observation) {
    const auto& report = observation.report;
    const auto* catalog = report && report->catalog && *report->catalog ? &**report->catalog : nullptr;
    return {
        catalog && catalog->status == core::CatalogStatus::catalog_missing_model,
        observation.pool && observation.pool->state == PoolState::dead_slot,
        observation.relay_status() == "errored",
    };
}

bool decision_failure_cleared(state::FixedRepairFault fault, ObservedFaults faults,
                              std::uint64_t consecutive_failures) {
    switch (fault) {
        case state::FixedRepairFault::relay_errored: return !faults.relay_errored;
        case state::FixedRepairFault::config_missing_catalog: return !faults.catalog_missing_model;
        case state::FixedRepairFault::pool_dead_slot: return !faults.pool_dead_slot;
        case state::FixedRepairFault::repeated_probe_failure:
            return !faults.pool_dead_slot && !faults.relay_errored && consecutive_failures < 3;
        case state::FixedRepairFault::helper_error: return true;
    }
    return false;
}

void reset_cleared_decision_failures(state::WatchdogState& watchdog, const Observations& observations) {
    for (const auto host : core::HOST_ORDER) {
        const auto found = observations.find(core::ExecutionTarget::remote(host));
        if (found == observations.end() || !found->second.report || !found->second.report->is_success()) {
            continue;
        }
        const auto faults = observed_faults(found->second);
        const auto consecutive_failures = watchdog.hosts.at(host).consecutive_failures;
        for (const auto fault : state::FIXED_REPAIR_FAULTS) {
            if (decision_failure_cleared(fault, faults, consecutive_failures)) {
                state::reset_decision_failure(watchdog, host, fault);
            }
        }
    }
}

core::RepairStateFacts repair_facts(const RepairNeed& need, const Observation& observation) {
    const auto& report = observation.report;
    const auto* credential = report && report->daemon_credential && *report->daemon_credential
        ? &**report->daemon_credential : nullptr;
    return {
        need.host,
        need.reason,
        std::optional<std::string>(observation.relay_status()),
        credential ? std::optional(credential->stale) : std::nullopt,
        report ? report->app_server_version : std::nullopt,
        report ? report->codex_version : std::nullopt,
        std::nullopt,
        observation.pool ? std::optional<std::string>(as_str(observation.pool->state)) : std::nullopt,
        0,
    };
}

bool credential_op_blocked(core::Verb verb, const Observation& observation) {
    switch (verb) {
        case core::Verb::adopt:
        case core::Verb::gateway_pool_repair:
        case core::Verb::export_profile:
        case core::Verb::import_profile: return true;
        case core::Verb::recover: return observation.credential_policy != "host-local";
        default: return false;
    }
}

std::optional<std::string> defer_reason(const state::RepairDecision& decision,
                                        const core::RepairStateFacts& facts,
                                        std::optional<core::Verb> verb, const Observation& observation) {
    if (decision.action == state::RepairAction::host_restart_daemon && facts.daemon_credential_stale != true) {
        return std::string("restart-daemon refused: no proven stale credential; daemonCredentialStale=") +
               (facts.daemon_credential_stale.has_value() ? "false" : "unknown");
    }
    if (decision.action == state::RepairAction::host_restart_daemon ||
        (verb && credential_op_blocked(*verb, observation))) {
        return "host-local authentication requires operator authorization; no credential copy or refresh requested";
    }
    if (!verb) {
        return decision.detail;
    }
    return std::nullopt;
}

std::string confidence_text(double confidence) {
    std::ostringstream output;
    output.imbue(std::locale::classic());
    output << std::fixed << std::setprecision(2) << confidence;
    return output.str();
}

std::string_view runtime_error_text(core::RuntimeError error) {
    switch (error) {
        case core::RuntimeError::deadline: return "timeout";
        case core::RuntimeError::denied:
        case core::RuntimeError::unresolved: return "unavailable";
        default: return "error";
    }
}

struct RoutedRepair {
    state::RepairDecision decision;
    std::optional<state::GatewayDecisionFailure> failure;
};

RoutedRepair route_model(core::RuntimePort& runtime, const core::RepairStateFacts& facts, CycleLog& log) {
    using Failure = state::GatewayDecisionFailure;
    using Kind = state::GatewayDecisionFailureKind;

    const auto reply = runtime.network(core::network::SystemOne{core::SystemOneRequest{facts}});
    auto event = CycleEvent("elephant").with_host(core::as_str(facts.host))
        .field("model", state::REPAIR_DECISION_MODEL);
    if (!reply) {
        log.push(event.with_result(runtime_error_text(reply.error())));
        return {state::resolve_repair(facts), Failure::from_runtime(reply.error())};
    }
    const bool success = reply->status >= 200 && reply->status < 300;
    if (!success || reply->truncated) {
        log.push(event.with_result("http-error"));
        return {state::resolve_repair(facts),
                Failure{success ? Kind::truncated_response : Kind::http_error, reply->status, reply->truncated}};
    }
    const auto value = reply_json(*reply);
    const auto parsed = value ? state::parse_model_decision(*value) : std::nullopt;
    if (!parsed) {
        log.push(event.with_result("unparsed"));
        return {state::resolve_repair(facts), Failure{Kind::invalid_response, reply->status, false}};
    }
    if (parsed->confidence < state::MODEL_ACTION_CONFIDENCE) {
        event.with_result("low-confidence");
    } else {
        event.with_result("routed").field("chosen", state::as_str(parsed->action));
    }
    log.push(event.field("confidence", confidence_text(parsed->confidence)));
    return {state::resolve_repair(facts, &*value), std::nullopt};
}

void log_routing_failure(core::HostId host, state::GatewayDecisionFailure failure,
                         std::int64_t now, CycleLog& log) {
    auto event = CycleEvent("gateway-decision").with_host(core::as_str(host)).with_result("failed")
        .field("model", state::REPAIR_DECISION_MODEL)
        .field("failure", state::as_str(failure.kind))
        .field("truncated", failure.truncated ? "true" : "false")
        .field("outcome", "deferred")
        .field("retry_at_ms", std::to_string(maintenance_detail::retry_at(now, state::REPAIR_ATTEMPT_COOLDOWN_MS)));
    if (failure.http_status) {
        event.field("http_status", std::to_string(*failure.http_status));
    }
    log.push(std::move(event));
}

void report_deferred(
    core::RuntimePort& runtime, state::WatchdogState& watchdog, const RepairNeed& need,
    std::string_view detail, std::optional<double> confidence,
    std::optional<state::GatewayDecisionFailure> routing_failure, std::uint32_t failure_count,
    std::int64_t now, const state::NotificationCooldown* cooldown, CycleLog& log,
    std::uint32_t& sent, std::uint32_t& suppressed) {
    const auto host = core::as_str(need.host);
    log.push(CycleEvent("repair").with_host(host).with_result("deferred")
        .field("reason", need.reason).with_detail(detail));
    state::record_repair_attempt(watchdog, need.host, need.fault, now, std::string(host), "deferred");

    auto alert = CycleEvent("gateway-decision-alert").with_host(host)
        .field("consecutive", std::to_string(failure_count));
    if (routing_failure) {
        if (failure_count == 1) {
            log.push(alert.with_result("pending").with_detail("first consecutive failed decision is logged only"));
            return;
        }
        const auto& attempt = watchdog.repair_attempts->at(state::repair_attempt_key(need.host, need.fault));
        if (attempt.decision_failure_alerted) {
            log.push(alert.with_result("already-alerted"));
            return;
        }
    }

    std::string_view delivery_text = "ledger-unavailable";
    if (cooldown) {
        const auto request = routing_failure
            ? state::build_gateway_decision_failure_alert(need.host, *routing_failure, now)
            : state::build_repair_alert(need.host, need.reason, detail, confidence);
        const auto delivery = maintenance_detail::deliver_and_count(runtime, *cooldown, request, now,
                                                                    sent, suppressed);
        delivery_text = maintenance_detail::delivery_text(delivery);
        if (routing_failure && delivery == state::NotificationResult::sent) {
            state::mark_decision_failure_alerted(watchdog, need.host, need.fault);
        }
    }
    log.push(CycleEvent("notify").with_host(host).with_result(delivery_text));
    if (routing_failure) {
        log.push(alert.with_result(delivery_text));
    }
}

}  // namespace

std::vector<RepairNeed> maintenance_detail::collect_repair_needs(
    const state::WatchdogState& watchdog, const Observations& observations, CycleLog& log) {
    using Fault = state::FixedRepairFault;
    std::vector<RepairNeed> needs;
    for (const auto host : core::HOST_ORDER) {
        const auto found = observations.find(core::ExecutionTarget::remote(host));
        if (found == observations.end() || core::is_graceful_skip(found->second.status)) {
            continue;
        }
        const auto& observation = found->second;
        const auto faults = observed_faults(observation);
        const auto& host_state = watchdog.hosts.at(host);
        if (faults.catalog_missing_model) {
            needs.push_back({host, "catalog_missing_model", Fault::config_missing_catalog});
        }
        if (faults.pool_dead_slot) {
            const auto& pool = *observation.pool;
            const auto slots = pool.dead_slots.empty() ? "unknown" : join_slots(pool.dead_slots);
            const auto accounts = pool.account_count ? std::to_string(*pool.account_count) : "unknown";
            needs.push_back({host, "codexPool=dead_slot slots=" + slots + " accounts=" + accounts +
                                      " repair=host_repair_pool", Fault::pool_dead_slot});
            continue;
        }
        if (faults.relay_errored) {
            if (!faults.catalog_missing_model && host_state.consecutive_relay_errored < 2) {
                log.push(CycleEvent("repair").with_host(core::as_str(host)).with_result("awaiting-confirmation")
                    .field("reason", "relay=errored")
                    .field("consecutive", std::to_string(host_state.consecutive_relay_errored))
                    .with_detail("first observation is log-only; a repair decision requires a second consecutive errored relay"));
            } else {
                needs.push_back({host, "relay=errored", Fault::relay_errored});
            }
            continue;
        }
        if (host_state.consecutive_failures >= 3) {
            needs.push_back({host, "consecutiveFailures=" + std::to_string(host_state.consecutive_failures),
                             Fault::repeated_probe_failure});
        }
    }
    return needs;
}

std::optional<core::Verb> maintenance_detail::repair_verb(state::RepairAction action) {
    switch (action) {
        case state::RepairAction::host_repair_pool: return core::Verb::gateway_pool_repair;
        case state::RepairAction::host_restart_daemon: return core::Verb::restart_daemon;
        case state::RepairAction::host_adopt_credential: return core::Verb::adopt;
        case state::RepairAction::host_ensure_config: return core::Verb::config_ensure;
        case state::RepairAction::host_recover: return core::Verb::recover;
        case state::RepairAction::needs_human: return std::nullopt;
    }
    return std::nullopt;
}

core::Result<RepairReport, ControllerError> escalate_repair_needs(
    const state::StateStorePort& store, state::WatchdogState& watchdog,
    const Observations& observations, core::RuntimePort& runtime, const core::Clock& clock,
    const state::NotificationCooldown* cooldown, CycleLog& log,
    std::uint32_t& notifications_sent, std::uint32_t& notifications_suppressed) {
    const auto needs = maintenance_detail::collect_repair_needs(watchdog, observations, log);
    reset_cleared_decision_failures(watchdog, observations);
    const auto now = clock.wall_ms();
    RepairReport report;
    for (const auto& need : needs) {
        const auto name = core::as_str(need.host);
        if (!state::repair_attempt_due(watchdog, need.host, need.fault, now)) {
            log.push(CycleEvent("repair").with_host(name).with_result("cooldown").field("reason", need.reason));
            continue;
        }
        ++report.attempted;
        state::record_repair_attempt(watchdog, need.host, need.fault, now, std::string(name), "requested");
        if (!store.save(watchdog)) {
            return ControllerError::persistence;
        }

        const auto target = core::ExecutionTarget::remote(need.host);
        const auto& observation = observations.at(target);
        const auto facts = repair_facts(need, observation);
        const bool model_attempt = need.fault == state::FixedRepairFault::relay_errored && !state::rule_action(need.reason);
        const auto routed = model_attempt ? route_model(runtime, facts, log)
                                          : RoutedRepair{state::resolve_repair(facts), std::nullopt};
        std::uint32_t failure_count = 0;
        if (routed.failure) {
            failure_count = state::record_decision_failure(watchdog, need.host, need.fault);
            log_routing_failure(need.host, *routed.failure, now, log);
        } else if (model_attempt) {
            state::reset_decision_failure(watchdog, need.host, need.fault);
        }

        const auto& decision = routed.decision;
        const auto confidence = decision.source == state::RepairDecisionSource::model
            ? std::optional(decision.confidence) : std::nullopt;
        const auto verb = maintenance_detail::repair_verb(decision.action);
        if (const auto detail = defer_reason(decision, facts, verb, observation)) {
            ++report.deferred;
            report_deferred(runtime, watchdog, need, *detail, confidence, routed.failure, failure_count,
                            now, cooldown, log, notifications_sent, notifications_suppressed);
            continue;
        }
        const auto run = invoke(runtime, target, core::HelperInvocation::make(*verb), REPAIR_DEADLINE);
        const bool ok = run && response_ok_true(*run, *verb);
        if (ok) {
            ++report.applied;
        } else {
            ++report.failed;
        }
        const auto outcome = ok ? "applied" : "failed";
        state::record_repair_attempt(watchdog, need.host, need.fault, now, std::string(name), outcome);
        log.push(CycleEvent("repair").with_host(name).with_result(outcome)
            .field("op", state::as_str(decision.action))
            .field("source", state::as_str(decision.source))
            .field("confidence", confidence ? confidence_text(*confidence) : "rule")
            .with_detail(ok ? "" : "repair helper refused the operation"));
    }
    return report;
}

}  // namespace watchdog::controller
