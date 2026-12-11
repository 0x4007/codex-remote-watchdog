//! Typed repair escalation.
//!
//! Fixed reasons are mapped in code and never reach a model. The open
//! `relay=errored` case is the only one allowed to consume a System One answer,
//! and a below-threshold answer defers instead of acting. Every due attempt is
//! recorded before the decision or effect, so applied, failed and deferred
//! attempts all consume their own host/fault window.

use super::model::{self, Observation};
use super::{ControllerError, ControllerStatePort, CycleEvent, CycleLog};
use crate::host::{ExecutionTarget, HostId};
use crate::notifications::{
    build_gateway_decision_failure_alert, build_repair_alert, deliver_notification,
    GatewayDecisionFailure, GatewayDecisionFailureKind, NotificationCooldown, NotificationResult,
};
use crate::router::{
    parse_model_decision, resolve_repair, rule_action, RepairAction, RepairDecisionSource,
    RepairStateFacts,
};
use crate::runtime::{Clock, NetworkRequest, RuntimeError, RuntimePort, SystemOneRequest};
use crate::state::{
    mark_decision_failure_alerted, record_decision_failure, record_repair_attempt,
    repair_attempt_due, repair_attempt_key, reset_decision_failure, FixedRepairFault,
    WatchdogState,
};
use crate::verb::{HelperInvocation, Verb};
use std::collections::HashMap;
use std::time::Duration;

const REPAIR_DEADLINE: Duration = Duration::from_millis(120_000);

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct RepairReport {
    pub attempted: u32,
    pub applied: u32,
    pub failed: u32,
    pub deferred: u32,
}

struct Need {
    host: HostId,
    reason: String,
    fault: FixedRepairFault,
}

pub(crate) async fn escalate_repair_needs<S, R, C>(
    store: &S,
    state: &mut WatchdogState,
    observations: &HashMap<ExecutionTarget, Observation>,
    runtime: &mut R,
    clock: &C,
    cooldown: Option<&NotificationCooldown>,
    log: &mut CycleLog,
    notifications_sent: &mut u32,
    notifications_suppressed: &mut u32,
) -> Result<RepairReport, ControllerError>
where
    S: ControllerStatePort,
    R: RuntimePort,
    C: Clock,
{
    let mut report = RepairReport::default();
    let needs = collect_needs(state, observations, log);
    reset_cleared_decision_failures(state, observations);
    let now = clock.wall_ms();
    for need in needs {
        if !repair_attempt_due(state, need.host, need.fault, now) {
            log.push(
                CycleEvent::new("repair")
                    .host(need.host.as_str())
                    .result("cooldown")
                    .field("reason", &need.reason),
            );
            continue;
        }
        report.attempted += 1;
        record_repair_attempt(
            state,
            need.host,
            need.fault,
            now,
            need.host.as_str(),
            "requested",
        );
        // Reserve the entire attempt before inference, a helper or notification.
        store
            .save(state)
            .map_err(|_| ControllerError::Persistence)?;
        let observation = observations.get(&ExecutionTarget::Remote(need.host));
        let facts = repair_facts(&need, observation);
        let mut model_confidence = None;
        let mut routing_failure = None;
        let model_attempt = rule_action(&need.reason).is_none();
        let decision = if !model_attempt {
            resolve_repair(&facts, None)
        } else {
            let request = NetworkRequest::SystemOne {
                typed_request: SystemOneRequest {
                    facts: facts.clone(),
                },
            };
            match runtime.network(request).await {
                Ok(reply) if (200..300).contains(&reply.status) && !reply.truncated => {
                    let value = model::reply_json(&reply);
                    let parsed = value.as_ref().and_then(parse_model_decision);
                    if let Some(parsed) = &parsed {
                        if parsed.confidence < crate::router::MODEL_ACTION_CONFIDENCE {
                            log.push(
                                CycleEvent::new("elephant")
                                    .field("model", crate::router::REPAIR_DECISION_MODEL)
                                    .host(need.host.as_str())
                                    .result("low-confidence")
                                    .field("confidence", format!("{:.2}", parsed.confidence)),
                            );
                        } else {
                            log.push(
                                CycleEvent::new("elephant")
                                    .field("model", crate::router::REPAIR_DECISION_MODEL)
                                    .host(need.host.as_str())
                                    .result("routed")
                                    .field("chosen", parsed.action.as_str())
                                    .field("confidence", format!("{:.2}", parsed.confidence)),
                            );
                        }
                    } else {
                        routing_failure = Some(GatewayDecisionFailure {
                            kind: GatewayDecisionFailureKind::InvalidResponse,
                            http_status: Some(reply.status),
                            truncated: false,
                        });
                        log.push(
                            CycleEvent::new("elephant")
                                .field("model", crate::router::REPAIR_DECISION_MODEL)
                                .host(need.host.as_str())
                                .result("unparsed"),
                        );
                    }
                    resolve_repair(&facts, value.as_ref())
                }
                Ok(reply) => {
                    routing_failure = Some(GatewayDecisionFailure {
                        kind: if !(200..300).contains(&reply.status) {
                            GatewayDecisionFailureKind::HttpError
                        } else {
                            GatewayDecisionFailureKind::TruncatedResponse
                        },
                        http_status: Some(reply.status),
                        truncated: reply.truncated,
                    });
                    log.push(
                        CycleEvent::new("elephant")
                            .field("model", crate::router::REPAIR_DECISION_MODEL)
                            .host(need.host.as_str())
                            .result("http-error"),
                    );
                    resolve_repair(&facts, None)
                }
                Err(error) => {
                    routing_failure = Some(GatewayDecisionFailure::from_runtime(error));
                    log.push(
                        CycleEvent::new("elephant")
                            .field("model", crate::router::REPAIR_DECISION_MODEL)
                            .host(need.host.as_str())
                            .result(runtime_error_text(error)),
                    );
                    resolve_repair(&facts, None)
                }
            }
        };
        let decision_failure_count = if model_attempt {
            if routing_failure.is_some() {
                Some(record_decision_failure(state, need.host, need.fault))
            } else {
                reset_decision_failure(state, need.host, need.fault);
                None
            }
        } else {
            None
        };
        let decision_failure_alerted = state
            .repair_attempts
            .as_ref()
            .and_then(|attempts| attempts.get(&repair_attempt_key(need.host, need.fault)))
            .is_some_and(|attempt| attempt.decision_failure_alerted);
        if let Some(failure) = routing_failure {
            let mut event = CycleEvent::new("gateway-decision")
                .host(need.host.as_str())
                .result("failed")
                .field("model", crate::router::REPAIR_DECISION_MODEL)
                .field("failure", failure.kind.as_str())
                .field("truncated", failure.truncated.to_string())
                .field("outcome", "deferred")
                .field(
                    "retry_at_ms",
                    now.saturating_add(crate::state::REPAIR_ATTEMPT_COOLDOWN_MS)
                        .to_string(),
                );
            if let Some(status) = failure.http_status {
                event = event.field("http_status", status.to_string());
            }
            log.push(event);
        }
        if decision.source == RepairDecisionSource::Model {
            model_confidence = Some(decision.confidence);
        }
        let restart_unproven = decision.action == RepairAction::HostRestartDaemon
            && facts.daemon_credential_stale != Some(true);
        let auth_blocked = decision.action == RepairAction::HostRestartDaemon
            || repair_verb(decision.action)
                .is_some_and(|verb| credential_op_blocked(verb, observation));
        if decision.action == RepairAction::NeedsHuman || restart_unproven || auth_blocked {
            let detail = if auth_blocked && decision.action == RepairAction::HostRestartDaemon {
                "host-local authentication requires operator authorization; no credential copy or refresh requested".to_owned()
            } else if auth_blocked {
                "host-local authentication requires operator authorization; no credential copy or refresh requested".to_owned()
            } else if restart_unproven {
                format!(
                    "restart-daemon refused: no proven stale credential; daemonCredentialStale={}",
                    facts
                        .daemon_credential_stale
                        .map(|value| value.to_string())
                        .unwrap_or_else(|| "unknown".to_owned())
                )
            } else {
                decision.detail.clone()
            };
            report.deferred += 1;
            log.push(
                CycleEvent::new("repair")
                    .host(need.host.as_str())
                    .result("deferred")
                    .field("reason", &need.reason)
                    .detail(&detail),
            );
            record_repair_attempt(
                state,
                need.host,
                need.fault,
                now,
                need.host.as_str(),
                "deferred",
            );
            let delivery = if routing_failure.is_some() {
                let count = decision_failure_count.unwrap_or_default();
                if count == 1 {
                    log.push(
                        CycleEvent::new("gateway-decision-alert")
                            .host(need.host.as_str())
                            .result("pending")
                            .field("consecutive", count.to_string())
                            .detail("first consecutive failed decision is logged only"),
                    );
                    None
                } else if decision_failure_alerted {
                    log.push(
                        CycleEvent::new("gateway-decision-alert")
                            .host(need.host.as_str())
                            .result("already-alerted")
                            .field("consecutive", count.to_string()),
                    );
                    None
                } else {
                    Some(
                        notify_deferred(
                            runtime,
                            cooldown,
                            &need,
                            &detail,
                            model_confidence,
                            routing_failure,
                            now,
                            log,
                            notifications_sent,
                            notifications_suppressed,
                        )
                        .await,
                    )
                }
            } else {
                Some(
                    notify_deferred(
                        runtime,
                        cooldown,
                        &need,
                        &detail,
                        model_confidence,
                        routing_failure,
                        now,
                        log,
                        notifications_sent,
                        notifications_suppressed,
                    )
                    .await,
                )
            };
            if let Some(delivery) = delivery {
                if routing_failure.is_some() {
                    if delivery == DeferredDelivery::Sent {
                        mark_decision_failure_alerted(state, need.host, need.fault);
                    }
                    let mut event = CycleEvent::new("gateway-decision-alert")
                        .host(need.host.as_str())
                        .result(delivery.as_str());
                    if let Some(count) = decision_failure_count {
                        event = event.field("consecutive", count.to_string());
                    }
                    log.push(event);
                }
            }
            continue;
        }
        let verb = repair_verb(decision.action).expect("non-person action has a verb");
        let run = runtime
            .run_helper(
                ExecutionTarget::Remote(need.host),
                invocation(verb),
                None,
                REPAIR_DEADLINE,
            )
            .await;
        let ok = run
            .as_ref()
            .map(|run| model::response_ok_true(run, verb))
            .unwrap_or(false);
        let outcome = if ok { "applied" } else { "failed" };
        if ok {
            report.applied += 1;
        } else {
            report.failed += 1;
        }
        record_repair_attempt(
            state,
            need.host,
            need.fault,
            now,
            need.host.as_str(),
            outcome,
        );
        log.push(
            CycleEvent::new("repair")
                .host(need.host.as_str())
                .result(if ok { "applied" } else { "failed" })
                .field("op", decision.action.as_str())
                .field(
                    "source",
                    match decision.source {
                        RepairDecisionSource::Rule => "rule",
                        RepairDecisionSource::Model => "model",
                        RepairDecisionSource::Defer => "defer",
                    },
                )
                .field(
                    "confidence",
                    model_confidence
                        .map(|value| format!("{value:.2}"))
                        .unwrap_or_else(|| "rule".to_owned()),
                )
                .detail(if ok {
                    String::new()
                } else {
                    "repair helper refused the operation".to_owned()
                }),
        );
    }
    Ok(report)
}

/// Faults that can be read from one observation. `collect_needs` and the
/// decision-failure reset share these predicates so the repair needs and the
/// cleared-key state cannot drift.
#[derive(Clone, Copy)]
struct ObservedFaults {
    catalog_missing_model: bool,
    pool_dead_slot: bool,
    relay_errored: bool,
}

fn observed_faults(observation: &Observation) -> ObservedFaults {
    ObservedFaults {
        catalog_missing_model: observation
            .report
            .as_ref()
            .and_then(|report| report.catalog.as_ref())
            .and_then(|value| value.as_ref())
            .is_some_and(|catalog| {
                catalog.status == crate::protocol::CatalogStatus::CatalogMissingModel
            }),
        pool_dead_slot: observation
            .pool
            .as_ref()
            .is_some_and(|pool| pool.state == super::model::PoolState::DeadSlot),
        relay_errored: observation.relay_status() == Some("errored"),
    }
}

fn collect_needs(
    state: &WatchdogState,
    observations: &HashMap<ExecutionTarget, Observation>,
    log: &mut CycleLog,
) -> Vec<Need> {
    let mut needs = Vec::new();
    for host in [HostId::Vps, HostId::Mac] {
        let Some(observation) = observations.get(&ExecutionTarget::Remote(host)) else {
            continue;
        };
        let host_needs_start = needs.len();
        if crate::protocol::is_graceful_skip(observation.status) {
            continue;
        }
        let faults = observed_faults(observation);
        if faults.catalog_missing_model {
            needs.push(Need {
                host,
                reason: "catalog_missing_model".to_owned(),
                fault: FixedRepairFault::ConfigMissingCatalog,
            });
        }
        if faults.pool_dead_slot {
            let Some(pool) = observation.pool.as_ref() else {
                continue;
            };
            let slots = if pool.dead_slots.is_empty() {
                "unknown".to_owned()
            } else {
                pool.dead_slots
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            };
            needs.push(Need {
                host,
                reason: format!(
                    "codexPool=dead_slot slots={slots} accounts={} repair=host_repair_pool",
                    pool.account_count
                        .map(|count| count.to_string())
                        .unwrap_or_else(|| "unknown".to_owned())
                ),
                fault: FixedRepairFault::PoolDeadSlot,
            });
            continue;
        }
        if faults.relay_errored {
            let host_state = match host {
                HostId::Vps => &state.hosts.vps,
                HostId::Mac => &state.hosts.mac,
            };
            let only_fault = needs.len() == host_needs_start;
            if only_fault && host_state.consecutive_relay_errored < 2 {
                log.push(
                    CycleEvent::new("repair")
                        .host(host.as_str())
                        .result("awaiting-confirmation")
                        .field("reason", "relay=errored")
                        .field(
                            "consecutive",
                            host_state.consecutive_relay_errored.to_string(),
                        )
                        .detail(
                            "first observation is log-only; a repair decision requires a second consecutive errored relay",
                        ),
                );
            } else {
                needs.push(Need {
                    host,
                    reason: "relay=errored".to_owned(),
                    fault: FixedRepairFault::RelayErrored,
                });
            }
            continue;
        }
        let failures = match host {
            HostId::Vps => state.hosts.vps.consecutive_failures,
            HostId::Mac => state.hosts.mac.consecutive_failures,
        };
        if failures >= 3 {
            needs.push(Need {
                host,
                reason: format!("consecutiveFailures={failures}"),
                fault: FixedRepairFault::RepeatedProbeFailure,
            });
        }
    }
    needs
}

/// Whether this cycle proves the fault behind one stored key has cleared.
/// A key keeps its run unless its own fault is absent from a successful
/// report; an unrelated need must not preserve a stale alerted flag.
fn decision_failure_cleared(
    fault: FixedRepairFault,
    faults: ObservedFaults,
    consecutive_failures: u64,
) -> bool {
    match fault {
        // Read directly from the report: an unrelated pool or catalog need
        // cannot hide a recovered relay.
        FixedRepairFault::RelayErrored => !faults.relay_errored,
        FixedRepairFault::ConfigMissingCatalog => !faults.catalog_missing_model,
        FixedRepairFault::PoolDeadSlot => !faults.pool_dead_slot,
        // The probe-failure count is not in the report, and `collect_needs`
        // returns before reading it when a pool or relay fault is active.
        FixedRepairFault::RepeatedProbeFailure => {
            !faults.pool_dead_slot && !faults.relay_errored && consecutive_failures < 3
        }
        // A successful report is never a helper-error observation, and
        // `collect_needs` has no helper-error branch to mask it.
        FixedRepairFault::HelperError => true,
    }
}

fn reset_cleared_decision_failures(
    state: &mut WatchdogState,
    observations: &HashMap<ExecutionTarget, Observation>,
) {
    for host in [HostId::Vps, HostId::Mac] {
        let Some(observation) = observations.get(&ExecutionTarget::Remote(host)) else {
            continue;
        };
        let Some(report) = observation.report.as_ref() else {
            continue;
        };
        if !report.is_success() {
            continue;
        }
        let faults = observed_faults(observation);
        let consecutive_failures = match host {
            HostId::Vps => state.hosts.vps.consecutive_failures,
            HostId::Mac => state.hosts.mac.consecutive_failures,
        };
        for fault in crate::state::FIXED_REPAIR_FAULTS {
            if decision_failure_cleared(fault, faults, consecutive_failures) {
                reset_decision_failure(state, host, fault);
            }
        }
    }
}

fn repair_facts(need: &Need, observation: Option<&Observation>) -> RepairStateFacts {
    let report = observation.and_then(|observation| observation.report.as_ref());
    let daemon_credential_stale = report
        .and_then(|report| report.daemon_credential.as_ref())
        .and_then(|value| value.as_ref())
        .map(|credential| credential.stale);
    RepairStateFacts {
        host: need.host.as_str().to_owned(),
        reason: need.reason.clone(),
        relay_status: report
            .and_then(|report| report.remote_control.as_ref())
            .map(|facts| facts.status.clone()),
        daemon_credential_stale,
        app_server_version: report.and_then(|report| report.app_server_version.clone()),
        codex_version: report.and_then(|report| report.codex_version.clone()),
        daemon_log_tail: None,
        pool_state: observation
            .and_then(|observation| observation.pool.as_ref())
            .map(|pool| pool.state.as_str().to_owned()),
        recovery_attempts: 0,
    }
}

fn repair_verb(action: RepairAction) -> Option<Verb> {
    match action {
        RepairAction::HostRepairPool => Some(Verb::GatewayPoolRepair),
        RepairAction::HostRestartDaemon => Some(Verb::RestartDaemon),
        RepairAction::HostAdoptCredential => Some(Verb::Adopt),
        RepairAction::HostEnsureConfig => Some(Verb::ConfigEnsure),
        RepairAction::HostRecover => Some(Verb::Recover),
        RepairAction::NeedsHuman => None,
    }
}

fn invocation(verb: Verb) -> HelperInvocation {
    match verb {
        Verb::GatewayPoolRepair => HelperInvocation::GatewayPoolRepair,
        Verb::RestartDaemon => HelperInvocation::RestartDaemon,
        Verb::Adopt => HelperInvocation::Adopt,
        Verb::Recover => HelperInvocation::Recover,
        Verb::Inspect => HelperInvocation::Inspect,
        Verb::Probe => HelperInvocation::Probe,
        Verb::Cycle => HelperInvocation::Cycle,
        Verb::ValidateAll => HelperInvocation::ValidateAll,
        Verb::Logs => HelperInvocation::Logs { lines: 40 },
        Verb::Update => HelperInvocation::Update,
        Verb::ConfigEnsure => HelperInvocation::ConfigEnsure,
        Verb::GatewayReload => HelperInvocation::GatewayReload,
        Verb::GatewayPool => HelperInvocation::GatewayPool,
        Verb::GatewayEnsure | Verb::GatewayRestart => {
            unreachable!("gateway service verbs are not repair-router actions")
        }
        Verb::Validate | Verb::RefreshProfile | Verb::Export | Verb::Import => {
            unreachable!("parameterized verb is not a fixed repair action")
        }
    }
}

fn credential_op_blocked(verb: Verb, observation: Option<&Observation>) -> bool {
    match verb {
        Verb::Adopt | Verb::GatewayPoolRepair | Verb::Export | Verb::Import => true,
        Verb::Recover => {
            observation.and_then(|observation| observation.credential_policy.as_deref())
                != Some("host-local")
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeferredDelivery {
    Sent,
    Cooldown,
    Failed,
    LedgerUnavailable,
}

impl DeferredDelivery {
    fn as_str(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Cooldown => "cooldown",
            Self::Failed => "failed",
            Self::LedgerUnavailable => "ledger-unavailable",
        }
    }
}

async fn notify_deferred<R: RuntimePort>(
    runtime: &mut R,
    cooldown: Option<&NotificationCooldown>,
    need: &Need,
    detail: &str,
    confidence: Option<f64>,
    routing_failure: Option<GatewayDecisionFailure>,
    now_ms: i64,
    log: &mut CycleLog,
    notifications_sent: &mut u32,
    notifications_suppressed: &mut u32,
) -> DeferredDelivery {
    let Some(cooldown) = cooldown else {
        log.push(
            CycleEvent::new("notify")
                .host(need.host.as_str())
                .result("ledger-unavailable"),
        );
        return DeferredDelivery::LedgerUnavailable;
    };
    let request = match routing_failure {
        Some(failure) => build_gateway_decision_failure_alert(need.host.as_str(), failure, now_ms),
        None => build_repair_alert(need.host.as_str(), &need.reason, detail, confidence),
    };
    match deliver_notification(runtime, cooldown, request, now_ms).await {
        Ok(NotificationResult::Sent) => {
            *notifications_sent += 1;
            log.push(
                CycleEvent::new("notify")
                    .host(need.host.as_str())
                    .result("sent"),
            );
            DeferredDelivery::Sent
        }
        Ok(NotificationResult::Cooldown) => {
            *notifications_suppressed += 1;
            log.push(
                CycleEvent::new("notify")
                    .host(need.host.as_str())
                    .result("cooldown"),
            );
            DeferredDelivery::Cooldown
        }
        Ok(NotificationResult::Failed) | Err(_) => {
            log.push(
                CycleEvent::new("notify")
                    .host(need.host.as_str())
                    .result("failed"),
            );
            DeferredDelivery::Failed
        }
    }
}

fn runtime_error_text(error: RuntimeError) -> &'static str {
    match error {
        RuntimeError::Deadline => "timeout",
        RuntimeError::Denied => "unavailable",
        RuntimeError::Unresolved => "unavailable",
        _ => "error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{CatalogReport, CatalogStatus, ProbeReport, ProbeStatus};
    use std::collections::HashMap;

    fn catalog_missing_observation() -> Observation {
        Observation {
            target: ExecutionTarget::Remote(HostId::Vps),
            status: ProbeStatus::Ok,
            report: Some(ProbeReport {
                status: ProbeStatus::Ok,
                socket_present: true,
                codex_path: Some("/fixture/codex".to_owned()),
                codex_version: Some("0.163.0".to_owned()),
                app_server_version: Some("0.163.0".to_owned()),
                managed_codex_version: None,
                initialize_ms: Some(1),
                remote_control: None,
                account: None,
                rate_limits: None,
                threads: None,
                daemon_credential: None,
                catalog: Some(Some(CatalogReport {
                    status: CatalogStatus::CatalogMissingModel,
                    active_provider: Some("uos".to_owned()),
                    configured_model: Some("fixture".to_owned()),
                    configured_model_present: Some(false),
                    model_count: Some(1),
                    provider_catalog_url_set: Some(false),
                    provider_catalog_url_is_gateway: None,
                    api_key_model_discovery: Some(false),
                    detail: Some("fixture".to_owned()),
                    extra: Default::default(),
                })),
                detail: None,
                extra: Default::default(),
            }),
            profiles: Vec::new(),
            validations: Default::default(),
            gateway: None,
            pool: None,
            pool_lineage: Vec::new(),
            verbs: None,
            credential_policy: None,
            access_sharing: None,
            gateway_auth: None,
        }
    }

    #[test]
    fn catalog_missing_model_is_a_fixed_config_repair() {
        let mut observations = HashMap::new();
        observations.insert(
            ExecutionTarget::Remote(HostId::Vps),
            catalog_missing_observation(),
        );
        let needs = collect_needs(
            &crate::state::fresh_state(0),
            &observations,
            &mut CycleLog::default(),
        );
        assert_eq!(needs.len(), 1);
        assert_eq!(needs[0].fault, FixedRepairFault::ConfigMissingCatalog);
        assert_eq!(needs[0].reason, "catalog_missing_model");
        assert_eq!(
            rule_action(&needs[0].reason),
            Some(RepairAction::HostEnsureConfig)
        );
        assert_eq!(
            repair_verb(RepairAction::HostEnsureConfig),
            Some(Verb::ConfigEnsure)
        );
    }
}
