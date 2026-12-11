//! Gateway outage/auth evidence and deduplicated alerting.
//!
//! Gateway outages are report-only: no restart verb exists on this path. A
//! first sighting persists one cadence of deployment grace before the single
//! actionable alert; recovery clears the state and sends nothing.

use super::model::{self, Observation, ProfileAuthMode};
use super::{CycleEvent, CycleLog};
use crate::controller::{update, ControllerStatePort};
use crate::gateway::{
    diagnose_gateway_auth, GatewayAccountHealth, GatewayAccountHealthSlot,
    GatewayAccountHealthState, GatewayAccountSlotState, GatewayAuthDiagnosisState,
    GatewayAuthState, GatewayNativeAuth, GatewayStatus,
};
use crate::host::{due_ms, ExecutionTarget, HostId, HOST_ORDER};
use crate::notifications::{
    build_repair_alert, deliver_notification, NotificationCooldown, NotificationResult,
};
use crate::protocol::ValidationClass;
use crate::runtime::{Clock, RuntimePort};
use crate::state::WatchdogState;
use crate::verb::HelperInvocation;
use std::collections::HashMap;

pub(crate) async fn report_gateway_auth<R, C>(
    runtime: &mut R,
    clock: &C,
    observations: &HashMap<ExecutionTarget, Observation>,
    cooldown: Option<&NotificationCooldown>,
    log: &mut CycleLog,
    notifications_sent: &mut u32,
    notifications_suppressed: &mut u32,
) -> &'static str
where
    R: RuntimePort,
    C: Clock,
{
    let mut result = "ok";
    for host in HOST_ORDER {
        let Some(observation) = observations.get(&ExecutionTarget::Remote(host)) else {
            continue;
        };
        let diagnostic = gateway_auth_diagnostic(observation);
        match diagnostic.state.as_str() {
            "auth_drift" | "auth_failed" => result = "degraded",
            "unknown" if result == "ok" => result = "unknown",
            _ => {}
        }
        log.push(
            CycleEvent::new("gateway-auth")
                .host(host.as_str())
                .result(&diagnostic.state)
                .field(
                    "slots",
                    diagnostic
                        .failed_slots
                        .iter()
                        .map(u64::to_string)
                        .collect::<Vec<_>>()
                        .join(","),
                )
                .field(
                    "driftSlots",
                    diagnostic
                        .drift_slots
                        .iter()
                        .map(u64::to_string)
                        .collect::<Vec<_>>()
                        .join(","),
                )
                .field(
                    "source",
                    observation
                        .pool
                        .as_ref()
                        .and_then(|pool| pool.source.as_deref())
                        .unwrap_or("unknown"),
                )
                .detail(diagnostic.detail.clone().unwrap_or_default()),
        );
        if diagnostic.failed_slots.is_empty()
            && !matches!(diagnostic.state.as_str(), "auth_drift" | "auth_failed")
        {
            continue;
        }
        let Some(cooldown) = cooldown else {
            log.push(
                CycleEvent::new("gateway-auth-alert")
                    .host(host.as_str())
                    .result("ledger-unavailable"),
            );
            continue;
        };
        let message = format!(
            "Host {} gateway slot(s) {}: {}. Check this host's configured gateway account and native-owner binding before choosing a recovery action.",
            host.as_str(),
            diagnostic
                .failed_slots
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(","),
            diagnostic
                .detail
                .as_deref()
                .unwrap_or("gateway authorization is unverified")
        );
        let request = crate::notifications::NotifyRequest {
            issue_key: format!("fault:{}:gateway_auth", host.as_str()),
            title: format!("codex watchdog: {} gateway authorization", host.as_str()),
            message,
            priority: crate::notifications::NotifyPriority::High,
            tags: vec!["warning".to_owned(), "codex".to_owned()],
        };
        let notification = deliver_notification(runtime, cooldown, request, clock.wall_ms()).await;
        match notification {
            Ok(NotificationResult::Sent) => {
                *notifications_sent += 1;
                log.push(
                    CycleEvent::new("gateway-auth-alert")
                        .host(host.as_str())
                        .result("sent"),
                );
            }
            Ok(NotificationResult::Cooldown) => {
                *notifications_suppressed += 1;
                log.push(
                    CycleEvent::new("gateway-auth-alert")
                        .host(host.as_str())
                        .result("cooldown"),
                );
            }
            Ok(NotificationResult::Failed) | Err(_) => {
                log.push(
                    CycleEvent::new("gateway-auth-alert")
                        .host(host.as_str())
                        .result("failed"),
                );
            }
        }
    }
    result
}

fn gateway_auth_diagnostic(observation: &Observation) -> model::GatewayAuthDiagnostic {
    if let Some(diagnostic) = &observation.gateway_auth {
        return diagnostic.clone();
    }
    if let Some(health) = observation
        .pool
        .as_ref()
        .and_then(|pool| pool.auth_health.as_ref())
    {
        let health = GatewayAccountHealth {
            state: match health.state {
                model::AccountHealthState::Ok => GatewayAccountHealthState::Ok,
                model::AccountHealthState::AuthFailed => GatewayAccountHealthState::AuthFailed,
                model::AccountHealthState::Unknown => GatewayAccountHealthState::Unknown,
            },
            slots: health
                .slots
                .iter()
                .map(|slot| GatewayAccountHealthSlot {
                    slot: slot.slot,
                    account_id_hash: slot.account_id_hash.clone(),
                    state: match slot.state {
                        model::AccountSlotState::Available => GatewayAccountSlotState::Available,
                        model::AccountSlotState::Unauthorized => {
                            GatewayAccountSlotState::Unauthorized
                        }
                        model::AccountSlotState::Unknown => GatewayAccountSlotState::Unknown,
                    },
                    native_owner_known: slot.native_owner_known,
                    native_owner_codex_home: slot.native_owner_codex_home.clone(),
                })
                .collect(),
            detail: health.detail.clone(),
        };
        let native_auth: Vec<_> = observation
            .profiles
            .iter()
            .map(|profile| GatewayNativeAuth {
                account_id_hash: profile.account_id_hash.clone(),
                native: profile.exists
                    && profile.auth_mode == Some(ProfileAuthMode::Chatgpt)
                    && profile.has_refresh_token
                    && profile.access_owner.is_none(),
                valid: observation
                    .validation(profile.profile)
                    .is_some_and(|verdict| verdict.class == ValidationClass::Valid),
            })
            .collect();
        let diagnostic = diagnose_gateway_auth(Some(&health), &native_auth);
        let state = match diagnostic.state {
            GatewayAuthDiagnosisState::Ok => "ok",
            GatewayAuthDiagnosisState::AuthDrift => "auth_drift",
            GatewayAuthDiagnosisState::AuthFailed => "auth_failed",
            GatewayAuthDiagnosisState::Unknown => "unknown",
        };
        return model::GatewayAuthDiagnostic {
            state: state.to_owned(),
            failed_slots: diagnostic.failed_slots,
            drift_slots: diagnostic.drift_slots,
            detail: diagnostic.detail,
        };
    }
    if observation
        .gateway
        .as_ref()
        .is_some_and(|gateway| gateway.status == GatewayStatus::AuthMismatch)
    {
        return model::GatewayAuthDiagnostic {
            state: "auth_failed".to_owned(),
            failed_slots: Vec::new(),
            drift_slots: Vec::new(),
            detail: observation
                .gateway
                .as_ref()
                .and_then(|gateway| gateway.detail.clone())
                .or_else(|| Some("gateway authorization expectation did not match".to_owned())),
        };
    }
    let state = observation
        .gateway
        .as_ref()
        .map(|gateway| gateways_auth_state(gateway))
        .unwrap_or("unknown");
    model::GatewayAuthDiagnostic {
        state: state.to_owned(),
        failed_slots: Vec::new(),
        drift_slots: Vec::new(),
        detail: None,
    }
}

fn gateways_auth_state(gateway: &crate::gateway::GatewayEvaluation) -> &'static str {
    match gateway.auth.as_ref().map(|auth| auth.state) {
        Some(GatewayAuthState::Ok) => "ok",
        Some(GatewayAuthState::Mismatch) => "auth_failed",
        Some(GatewayAuthState::Unknown) | None => "unknown",
    }
}

const GATEWAY_ENSURE_COOLDOWN_MS: i64 = 60 * 60_000;
const GATEWAY_RESTART_COOLDOWN_MS: i64 = 6 * 60 * 60_000;
const GATEWAY_EFFECT_DEADLINE: std::time::Duration = std::time::Duration::from_millis(120_000);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GatewayUnit {
    Active,
    Inactive,
    Unknown,
}

impl GatewayUnit {
    fn parse(value: Option<&str>) -> Self {
        match value {
            Some("active") => Self::Active,
            Some("inactive") => Self::Inactive,
            _ => Self::Unknown,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Inactive => "inactive",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GatewayRepair {
    None,
    Ensure,
    Restart,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GatewayEffect {
    ok: bool,
    result: String,
    action: String,
    unit: GatewayUnit,
    detail: Option<String>,
}

impl GatewayEffect {
    fn failed(result: &str) -> Self {
        Self {
            ok: false,
            result: result.to_owned(),
            action: "none".to_owned(),
            unit: GatewayUnit::Unknown,
            detail: None,
        }
    }
}

fn gateway_unobservable(gateway: &crate::gateway::GatewayEvaluation) -> bool {
    matches!(
        gateway.status,
        GatewayStatus::Unavailable | GatewayStatus::JobUnknown
    ) || gateway.health.is_some_and(|status| status != 200)
}

fn gateway_healthy(gateway: &crate::gateway::GatewayEvaluation) -> bool {
    gateway.status == GatewayStatus::Ok && gateway.health.is_none_or(|status| status == 200)
}

fn gateway_verified_healthy(gateway: &crate::gateway::GatewayEvaluation) -> bool {
    gateway.status == GatewayStatus::Ok && gateway.health == Some(200)
}

fn next_gateway_repair(
    cycles: u32,
    unit: GatewayUnit,
    ensure_due: bool,
    restart_due: bool,
    grace: bool,
) -> GatewayRepair {
    if grace || cycles < 2 {
        return GatewayRepair::None;
    }
    match unit {
        GatewayUnit::Inactive => {
            if ensure_due {
                GatewayRepair::Ensure
            } else {
                GatewayRepair::None
            }
        }
        GatewayUnit::Active => {
            if cycles >= 3 && restart_due {
                GatewayRepair::Restart
            } else {
                GatewayRepair::None
            }
        }
        GatewayUnit::Unknown => {
            if ensure_due {
                GatewayRepair::Ensure
            } else {
                GatewayRepair::None
            }
        }
    }
}

fn safe_detail(detail: Option<&str>) -> String {
    let value = detail.unwrap_or("unknown");
    let cleaned: String = value
        .chars()
        .filter(|character| character.is_ascii_graphic() || *character == ' ')
        .take(180)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_owned()
    } else {
        cleaned
    }
}

fn parse_gateway_effect(
    run: Result<crate::runtime::HelperRun, crate::runtime::RuntimeError>,
    verb: crate::verb::Verb,
) -> GatewayEffect {
    let Ok(run) = run else {
        return GatewayEffect::failed("helper-error");
    };
    let envelope = model::envelope_of(&run);
    let ok = model::response_ok_true(&run, verb);
    let field = |name: &str| {
        envelope
            .as_ref()
            .and_then(|envelope| envelope.fields.get(name))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let result = field("result").unwrap_or_else(|| {
        if run.process.timed_out {
            "timeout".to_owned()
        } else {
            "helper-error".to_owned()
        }
    });
    let action = field("action").unwrap_or_else(|| "none".to_owned());
    let unit = GatewayUnit::parse(field("activeState").as_deref());
    let detail = envelope.and_then(|envelope| envelope.detail);
    GatewayEffect {
        ok,
        result,
        action,
        unit,
        detail,
    }
}

async fn run_gateway_effect<R: RuntimePort>(
    runtime: &mut R,
    host: HostId,
    invocation: crate::verb::HelperInvocation,
) -> GatewayEffect {
    let verb = invocation.verb();
    let run = runtime
        .run_helper(
            ExecutionTarget::Remote(host),
            invocation,
            None,
            GATEWAY_EFFECT_DEADLINE,
        )
        .await;
    parse_gateway_effect(run, verb)
}

#[allow(clippy::too_many_arguments)]
async fn send_gateway_repair_alert<R: RuntimePort>(
    runtime: &mut R,
    cooldown: Option<&NotificationCooldown>,
    host: HostId,
    kind: &str,
    title: String,
    message: String,
    now_ms: i64,
    log: &mut CycleLog,
    notifications_sent: &mut u32,
    notifications_suppressed: &mut u32,
) -> bool {
    let event = format!("gateway-{kind}-alert");
    let Some(cooldown) = cooldown else {
        log.push(
            CycleEvent::new(event)
                .host(host.as_str())
                .result("ledger-unavailable"),
        );
        return false;
    };
    let request = crate::notifications::NotifyRequest {
        issue_key: format!("fault:{}:gateway-{kind}", host.as_str()),
        title,
        message,
        priority: crate::notifications::NotifyPriority::High,
        tags: vec!["warning".to_owned(), "codex".to_owned()],
    };
    match deliver_notification(runtime, cooldown, request, now_ms).await {
        Ok(NotificationResult::Sent) => {
            *notifications_sent = notifications_sent.saturating_add(1);
            log.push(CycleEvent::new(event).host(host.as_str()).result("sent"));
            true
        }
        Ok(NotificationResult::Cooldown) => {
            *notifications_suppressed = notifications_suppressed.saturating_add(1);
            log.push(
                CycleEvent::new(event)
                    .host(host.as_str())
                    .result("cooldown"),
            );
            false
        }
        Ok(NotificationResult::Failed) | Err(_) => {
            log.push(CycleEvent::new(event).host(host.as_str()).result("failed"));
            false
        }
    }
}

pub(crate) async fn report_gateway_outage<S, R, C>(
    state: &S,
    runtime: &mut R,
    clock: &C,
    watchdog: &mut WatchdogState,
    observations: &HashMap<ExecutionTarget, Observation>,
    cooldown: Option<&NotificationCooldown>,
    log: &mut CycleLog,
    notifications_sent: &mut u32,
    notifications_suppressed: &mut u32,
) -> &'static str
where
    S: ControllerStatePort,
    R: RuntimePort,
    C: Clock,
{
    let mut result = "ok";
    for host in HOST_ORDER {
        let Some(observation) = observations.get(&ExecutionTarget::Remote(host)) else {
            continue;
        };
        let Some(gateway) = observation.gateway.as_ref() else {
            continue;
        };
        let now = clock.wall_ms();

        if gateway_healthy(gateway) {
            let host_state = update::host_state_mut(watchdog, host);
            let pending = host_state.gateway_ensure_pending.take();
            let pending_detail = host_state.gateway_ensure_detail.take();
            if pending.is_some() && !gateway_verified_healthy(gateway) {
                let host_state = update::host_state_mut(watchdog, host);
                host_state.gateway_ensure_pending = pending;
                host_state.gateway_ensure_detail = pending_detail;
                log.push(
                    CycleEvent::new("gateway-ensure-alert")
                        .host(host.as_str())
                        .result("health-unknown")
                        .detail("listener is present but /health is not yet 200"),
                );
                continue;
            }
            let had_outage = host_state.gateway_outage_since_ms.is_some()
                || host_state.gateway_outage_alerted.is_some();
            host_state.gateway_unhealthy_cycles = 0;
            host_state.gateway_unit_state = Some(GatewayUnit::Active.as_str().to_owned());
            host_state.gateway_outage_since_ms = None;
            host_state.gateway_outage_alerted = None;
            watchdog.updated_ms = now;
            if had_outage || pending.is_some() {
                let persisted = state.save(watchdog).is_ok();
                if had_outage {
                    log.push(
                        CycleEvent::new("gateway-outage")
                            .host(host.as_str())
                            .result("recovered")
                            .field("persisted", persisted.to_string()),
                    );
                }
            }
            if let Some(pending) = pending {
                let started = pending == "started";
                let (title, message) = if started && gateway_verified_healthy(gateway) {
                    (
                        format!("codex watchdog: {} gateway started", host.as_str()),
                        format!(
                            "The {} gateway was down; gateway-ensure started it. The listener is present and /health returned 200.",
                            host.as_str()
                        ),
                    )
                } else if started {
                    (
                        format!("codex watchdog: {} gateway starting", host.as_str()),
                        format!(
                            "The {} gateway was down; gateway-ensure started it. The listener is present and the next cycle will confirm /health.",
                            host.as_str()
                        ),
                    )
                } else {
                    (
                        format!("codex watchdog: {} gateway start failed", host.as_str()),
                        format!(
                            "gateway-ensure reported {}: {}. The gateway is now healthy, so it recovered before verification.",
                            pending,
                            safe_detail(pending_detail.as_deref())
                        ),
                    )
                };
                send_gateway_repair_alert(
                    runtime,
                    cooldown,
                    host,
                    "ensure",
                    title,
                    message,
                    now,
                    log,
                    notifications_sent,
                    notifications_suppressed,
                )
                .await;
            } else {
                // The cycle already read the unit/job state without an effect.
                // Log the ensure decision as evaluated so a natural healthy
                // cycle proves the path runs and takes no action.
                let unit = GatewayUnit::parse(gateway.unit_state.as_deref());
                update::host_state_mut(watchdog, host).gateway_unit_state =
                    Some(unit.as_str().to_owned());
                let result = match unit {
                    GatewayUnit::Active => "running",
                    GatewayUnit::Inactive => "inactive",
                    GatewayUnit::Unknown => "state-unknown",
                };
                log.push(
                    CycleEvent::new("gateway-ensure")
                        .host(host.as_str())
                        .result(result)
                        .field("action", "none")
                        .field("activeState", unit.as_str()),
                );
            }
            continue;
        }

        let down = gateway_unobservable(gateway);
        if !down {
            if gateway.status == GatewayStatus::Unknown {
                let host_state = update::host_state_mut(watchdog, host);
                if host_state.gateway_unhealthy_cycles != 0 {
                    host_state.gateway_unhealthy_cycles = 0;
                    watchdog.updated_ms = now;
                    let _ = state.save(watchdog);
                }
                if result == "ok" {
                    result = "unknown";
                }
                continue;
            }
            if gateway.status == GatewayStatus::NotApplicable {
                let host_state = update::host_state_mut(watchdog, host);
                let changed = host_state.gateway_outage_since_ms.is_some()
                    || host_state.gateway_outage_alerted.is_some()
                    || host_state.gateway_ensure_pending.is_some()
                    || host_state.gateway_unhealthy_cycles != 0;
                host_state.gateway_unhealthy_cycles = 0;
                host_state.gateway_ensure_pending = None;
                host_state.gateway_ensure_detail = None;
                host_state.gateway_outage_since_ms = None;
                host_state.gateway_outage_alerted = None;
                host_state.gateway_unit_state = None;
                if changed {
                    watchdog.updated_ms = now;
                    let _ = state.save(watchdog);
                }
                continue;
            }
            if gateway.status == GatewayStatus::AuthMismatch {
                result = "degraded";
                let pending = update::host_state_mut(watchdog, host)
                    .gateway_ensure_pending
                    .take();
                let pending_detail = update::host_state_mut(watchdog, host)
                    .gateway_ensure_detail
                    .take();
                update::host_state_mut(watchdog, host).gateway_unhealthy_cycles = 0;
                if let Some(pending) = pending {
                    let started = pending == "started";
                    let (title, message) = if started {
                        (
                            format!("codex watchdog: {} gateway started", host.as_str()),
                            format!(
                                "The {} gateway was down; gateway-ensure started it. The listener answers, but gateway authorization still needs attention.",
                                host.as_str()
                            ),
                        )
                    } else {
                        (
                            format!("codex watchdog: {} gateway start failed", host.as_str()),
                            format!(
                                "gateway-ensure reported {}: {}. The listener answers, but gateway authorization still needs attention.",
                                pending,
                                safe_detail(pending_detail.as_deref())
                            ),
                        )
                    };
                    send_gateway_repair_alert(
                        runtime,
                        cooldown,
                        host,
                        "ensure",
                        title,
                        message,
                        now,
                        log,
                        notifications_sent,
                        notifications_suppressed,
                    )
                    .await;
                }
                watchdog.updated_ms = now;
                let _ = state.save(watchdog);
                continue;
            }
            // Unsafe plist or a stale Mac definition: no service action here;
            // the generic report below still surfaces the fault.
            result = "degraded";
        } else {
            result = "degraded";
        }

        let host_state = update::host_state_mut(watchdog, host);
        let (since, newly_seen) = match host_state.gateway_outage_since_ms {
            Some(since) => (since, false),
            None => {
                host_state.gateway_outage_since_ms = Some(now);
                host_state.gateway_outage_alerted = Some(false);
                (now, true)
            }
        };
        if down {
            host_state.gateway_unhealthy_cycles =
                host_state.gateway_unhealthy_cycles.saturating_add(1);
        }
        let cycles = host_state.gateway_unhealthy_cycles;
        let ensure_due = host_state
            .gateway_ensure_attempt_ms
            .is_none_or(|attempt| now.saturating_sub(attempt) >= GATEWAY_ENSURE_COOLDOWN_MS);
        let restart_due = host_state
            .gateway_restart_attempt_ms
            .is_none_or(|attempt| now.saturating_sub(attempt) >= GATEWAY_RESTART_COOLDOWN_MS);
        let unit = GatewayUnit::parse(host_state.gateway_unit_state.as_deref());
        let grace = now.saturating_sub(since) < due_ms(host) as i64;
        watchdog.updated_ms = now;
        let persisted = state.save(watchdog).is_ok();
        if newly_seen {
            log.push(
                CycleEvent::new("gateway-outage")
                    .host(host.as_str())
                    .result("grace")
                    .field("status", model::gateway_status_text(gateway.status))
                    .field("persisted", persisted.to_string())
                    .detail("one-cycle deployment grace recorded before alerting or repair"),
            );
        }

        if let Some(pending) = update::host_state_mut(watchdog, host)
            .gateway_ensure_pending
            .clone()
        {
            let pending_detail = update::host_state_mut(watchdog, host)
                .gateway_ensure_detail
                .clone();
            let (title, message) = if pending == "started" {
                (
                    format!("codex watchdog: {} gateway still down", host.as_str()),
                    format!(
                        "The {} gateway was down; gateway-ensure started it but the next cycle still reports the listener absent or /health failing.",
                        host.as_str()
                    ),
                )
            } else {
                (
                    format!("codex watchdog: {} gateway start failed", host.as_str()),
                    format!(
                        "gateway-ensure start failed: {}.",
                        safe_detail(pending_detail.as_deref())
                    ),
                )
            };
            let delivered = send_gateway_repair_alert(
                runtime,
                cooldown,
                host,
                "ensure",
                title,
                message,
                now,
                log,
                notifications_sent,
                notifications_suppressed,
            )
            .await;
            let host_state = update::host_state_mut(watchdog, host);
            host_state.gateway_ensure_pending = None;
            host_state.gateway_ensure_detail = None;
            host_state.gateway_outage_alerted = Some(delivered);
            watchdog.updated_ms = now;
            let _ = state.save(watchdog);
            log.push(
                CycleEvent::new("gateway-ensure-alert")
                    .host(host.as_str())
                    .result(if delivered {
                        "delivered"
                    } else {
                        "not-delivered"
                    }),
            );
            continue;
        }

        let action = if down {
            next_gateway_repair(cycles, unit, ensure_due, restart_due, grace)
        } else {
            GatewayRepair::None
        };
        if action == GatewayRepair::Ensure {
            let host_state = update::host_state_mut(watchdog, host);
            host_state.gateway_ensure_attempt_ms = Some(now);
            watchdog.updated_ms = now;
            if state.save(watchdog).is_err() {
                log.push(
                    CycleEvent::new("gateway-ensure")
                        .host(host.as_str())
                        .result("deferred")
                        .field("action", "start")
                        .detail("reservation could not be persisted before the effect"),
                );
                continue;
            }
            let effect = run_gateway_effect(runtime, host, HelperInvocation::GatewayEnsure).await;
            let host_state = update::host_state_mut(watchdog, host);
            host_state.gateway_unit_state = Some(effect.unit.as_str().to_owned());
            if effect.result == "started" {
                host_state.gateway_ensure_pending = Some("started".to_owned());
                host_state.gateway_ensure_detail = effect.detail.clone();
            } else if matches!(effect.result.as_str(), "start-failed" | "state-unknown") {
                host_state.gateway_ensure_pending = Some(effect.result.clone());
                host_state.gateway_ensure_detail = effect.detail.clone();
            }
            watchdog.updated_ms = now;
            let _ = state.save(watchdog);
            log.push(
                CycleEvent::new("gateway-ensure")
                    .host(host.as_str())
                    .result(&effect.result)
                    .field("action", &effect.action)
                    .field("activeState", effect.unit.as_str())
                    .detail(effect.detail.clone().unwrap_or_default()),
            );
            if matches!(
                effect.result.as_str(),
                "started" | "start-failed" | "state-unknown"
            ) {
                continue;
            }
        } else if action == GatewayRepair::Restart {
            let host_state = update::host_state_mut(watchdog, host);
            host_state.gateway_restart_attempt_ms = Some(now);
            watchdog.updated_ms = now;
            if state.save(watchdog).is_err() {
                log.push(
                    CycleEvent::new("gateway-restart")
                        .host(host.as_str())
                        .result("deferred")
                        .field("action", "restart")
                        .detail("reservation could not be persisted before the effect"),
                );
                continue;
            }
            let effect = run_gateway_effect(runtime, host, HelperInvocation::GatewayRestart).await;
            let host_state = update::host_state_mut(watchdog, host);
            host_state.gateway_unit_state = Some(effect.unit.as_str().to_owned());
            watchdog.updated_ms = now;
            let (title, message) = if effect.ok {
                (
                    format!("codex watchdog: {} gateway restarted", host.as_str()),
                    format!(
                        "The {} gateway unit was active but the listener/health failed for three consecutive cycles; gateway-restart restarted it.",
                        host.as_str()
                    ),
                )
            } else {
                (
                    format!("codex watchdog: {} gateway restart failed", host.as_str()),
                    format!(
                        "gateway-restart failed: {}.",
                        safe_detail(effect.detail.as_deref())
                    ),
                )
            };
            let delivered = send_gateway_repair_alert(
                runtime,
                cooldown,
                host,
                "restart",
                title,
                message,
                now,
                log,
                notifications_sent,
                notifications_suppressed,
            )
            .await;
            update::host_state_mut(watchdog, host).gateway_outage_alerted = Some(delivered);
            let _ = state.save(watchdog);
            log.push(
                CycleEvent::new("gateway-restart")
                    .host(host.as_str())
                    .result(&effect.result)
                    .field("action", &effect.action)
                    .field("activeState", effect.unit.as_str())
                    .detail(effect.detail.clone().unwrap_or_default()),
            );
            continue;
        }

        let due = now.saturating_sub(since) >= due_ms(host) as i64;
        let alerted = update::host_state_mut(watchdog, host)
            .gateway_outage_alerted
            .unwrap_or(false);
        if !due || alerted {
            continue;
        }
        let Some(cooldown) = cooldown else {
            log.push(
                CycleEvent::new("gateway-outage-alert")
                    .host(host.as_str())
                    .result("ledger-unavailable"),
            );
            continue;
        };
        let request = build_repair_alert(
            host.as_str(),
            &format!("gateway={}", model::gateway_status_text(gateway.status)),
            "The watchdog evaluated the gateway service; no start or restart was applied on this cycle.",
            None,
        );
        let request = crate::notifications::NotifyRequest {
            issue_key: format!("fault:{}:gateway", host.as_str()),
            title: format!("codex watchdog: {} gateway outage", host.as_str()),
            message: format!(
                "Host {} gateway has been unavailable for at least one watchdog cycle. Status: {}; listener: {}; health: {}; remote control: {}. {}",
                host.as_str(),
                model::gateway_status_text(gateway.status),
                model::gateway_listener_text(gateway.listener),
                gateway
                    .health
                    .map(|status| status.to_string())
                    .unwrap_or_else(|| "unknown".to_owned()),
                observation.relay_status().unwrap_or("unknown"),
                request.message
            ),
            priority: crate::notifications::NotifyPriority::High,
            tags: vec!["warning".to_owned(), "codex".to_owned()],
        };
        let notification = deliver_notification(runtime, cooldown, request, now).await;
        let (delivered, delivery_result) = match notification {
            Ok(NotificationResult::Sent) => {
                *notifications_sent += 1;
                (true, "delivered")
            }
            Ok(NotificationResult::Cooldown) => {
                *notifications_suppressed += 1;
                (false, "cooldown")
            }
            Ok(NotificationResult::Failed) | Err(_) => (false, "failed"),
        };
        let host_state = update::host_state_mut(watchdog, host);
        host_state.gateway_outage_alerted = Some(delivered);
        watchdog.updated_ms = now;
        let persisted = state.save(watchdog).is_ok();
        log.push(
            CycleEvent::new("gateway-outage-alert")
                .host(host.as_str())
                .result(delivery_result)
                .field("persisted", persisted.to_string()),
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::controller::ControllerStatePort;
    use crate::process::ProcessOutput;
    use crate::protocol::HelperEnvelope;
    use crate::runtime::{HelperRun, HttpReply};
    use crate::state::WatchdogLock;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::Mutex;

    struct MemoryState {
        state: Mutex<WatchdogState>,
    }

    impl MemoryState {
        fn new(state: WatchdogState) -> Self {
            Self {
                state: Mutex::new(state),
            }
        }

        fn snapshot(&self) -> WatchdogState {
            self.state.lock().unwrap().clone()
        }
    }

    impl ControllerStatePort for MemoryState {
        type Error = std::io::Error;

        fn load(&self, _now_ms: i64) -> Result<WatchdogState, Self::Error> {
            Ok(self.snapshot())
        }

        fn save(&self, state: &WatchdogState) -> Result<(), Self::Error> {
            *self.state.lock().unwrap() = state.clone();
            Ok(())
        }

        fn acquire_cycle_lock(&self, _now_ms: i64) -> Result<WatchdogLock, Self::Error> {
            Ok(WatchdogLock::Unlocked)
        }
    }

    struct TestClock(AtomicI64);

    impl Clock for TestClock {
        fn wall_ms(&self) -> i64 {
            self.0.load(Ordering::Relaxed)
        }

        fn monotonic_ms(&self) -> u64 {
            0
        }
    }

    struct EffectRuntime {
        effects: VecDeque<HelperEnvelope>,
        invocations: Vec<HelperInvocation>,
    }

    impl EffectRuntime {
        fn new(effects: Vec<HelperEnvelope>) -> Self {
            Self {
                effects: effects.into(),
                invocations: Vec::new(),
            }
        }
    }

    impl RuntimePort for EffectRuntime {
        fn run_helper(
            &mut self,
            _target: ExecutionTarget,
            invocation: HelperInvocation,
            _stdin: Option<Vec<u8>>,
            _deadline: std::time::Duration,
        ) -> impl std::future::Future<Output = Result<HelperRun, crate::runtime::RuntimeError>> + Send
        {
            self.invocations.push(invocation.clone());
            let verb = invocation.verb().as_str().to_owned();
            let envelope = self.effects.pop_front().unwrap_or(HelperEnvelope {
                op: Some(verb),
                ok: Some(true),
                detail: None,
                fields: Default::default(),
            });
            async move {
                Ok(HelperRun {
                    process: ProcessOutput {
                        code: Some(0),
                        timed_out: false,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                        duration_ms: 1,
                    },
                    envelope: Some(envelope),
                })
            }
        }

        fn network(
            &mut self,
            _request: crate::runtime::NetworkRequest,
        ) -> impl std::future::Future<Output = Result<HttpReply, crate::runtime::RuntimeError>> + Send
        {
            async {
                Ok(HttpReply {
                    status: 200,
                    body: Vec::new(),
                    headers: Default::default(),
                    truncated: false,
                })
            }
        }

        fn rpc(
            &mut self,
            _profile: crate::ProfileId,
        ) -> impl std::future::Future<
            Output = Result<crate::rpc::RpcSession, crate::runtime::RuntimeError>,
        > + Send {
            async { Err(crate::runtime::RuntimeError::Denied) }
        }

        fn fixed_operation(
            &mut self,
            _operation: crate::runtime::FixedOperation,
        ) -> impl std::future::Future<Output = Result<ProcessOutput, crate::runtime::RuntimeError>> + Send
        {
            async { Err(crate::runtime::RuntimeError::Denied) }
        }
    }

    fn effect(result: &str, action: &str, state: &str, ok: bool) -> HelperEnvelope {
        let mut fields = serde_json::Map::new();
        fields.insert(
            "result".to_owned(),
            serde_json::Value::String(result.to_owned()),
        );
        fields.insert(
            "action".to_owned(),
            serde_json::Value::String(action.to_owned()),
        );
        fields.insert(
            "activeState".to_owned(),
            serde_json::Value::String(state.to_owned()),
        );
        HelperEnvelope {
            op: None,
            ok: Some(ok),
            detail: None,
            fields,
        }
    }

    fn gateway(status: GatewayStatus, health: Option<u16>) -> crate::gateway::GatewayEvaluation {
        crate::gateway::GatewayEvaluation {
            status,
            applicable: Some(true),
            reachable: Some(false),
            listener: crate::gateway::GatewayListenerState::Absent,
            health,
            unit_state: None,
            auth: None,
            plist_trusted: None,
            job_failed_or_not_running: None,
            stale_definition: None,
            recovery_eligible: false,
            fingerprint: None,
            detail: None,
            extra: Default::default(),
        }
    }

    fn observation(host: HostId, gateway: crate::gateway::GatewayEvaluation) -> Observation {
        Observation {
            target: ExecutionTarget::Remote(host),
            status: crate::protocol::ProbeStatus::Ok,
            report: None,
            profiles: Vec::new(),
            validations: Default::default(),
            gateway: Some(gateway),
            pool: None,
            pool_lineage: Vec::new(),
            verbs: None,
            credential_policy: None,
            access_sharing: None,
            gateway_auth: None,
        }
    }

    async fn run_cycle(
        state: &MemoryState,
        runtime: &mut EffectRuntime,
        clock: &TestClock,
        host: HostId,
        gateway: crate::gateway::GatewayEvaluation,
        cooldown: &NotificationCooldown,
    ) -> (u32, u32) {
        let mut watchdog = state.snapshot();
        let mut observations = HashMap::new();
        observations.insert(ExecutionTarget::Remote(host), observation(host, gateway));
        let mut log = CycleLog::default();
        let mut sent = 0;
        let mut suppressed = 0;
        report_gateway_outage(
            state,
            runtime,
            clock,
            &mut watchdog,
            &observations,
            Some(cooldown),
            &mut log,
            &mut sent,
            &mut suppressed,
        )
        .await;
        (sent, suppressed)
    }

    #[tokio::test]
    async fn controller_restarts_an_active_unhealthy_unit_after_three_cycles_once() {
        let temp = tempfile::tempdir().unwrap();
        let cooldown = NotificationCooldown::new(temp.path().join("ledger.json"), None);
        let mut initial = crate::state::fresh_state(0);
        initial.hosts.vps.gateway_unit_state = Some("active".to_owned());
        let state = MemoryState::new(initial);
        let clock = TestClock(AtomicI64::new(0));
        let mut runtime = EffectRuntime::new(vec![effect("restarted", "restart", "active", true)]);
        let down = gateway(GatewayStatus::Unavailable, None);

        run_cycle(
            &state,
            &mut runtime,
            &clock,
            HostId::Vps,
            down.clone(),
            &cooldown,
        )
        .await;
        clock.0.store(300_000, Ordering::Relaxed);
        run_cycle(
            &state,
            &mut runtime,
            &clock,
            HostId::Vps,
            down.clone(),
            &cooldown,
        )
        .await;
        assert!(runtime.invocations.is_empty());

        clock.0.store(600_000, Ordering::Relaxed);
        run_cycle(
            &state,
            &mut runtime,
            &clock,
            HostId::Vps,
            down.clone(),
            &cooldown,
        )
        .await;
        assert_eq!(runtime.invocations, [HelperInvocation::GatewayRestart]);

        clock.0.store(900_000, Ordering::Relaxed);
        run_cycle(&state, &mut runtime, &clock, HostId::Vps, down, &cooldown).await;
        assert_eq!(runtime.invocations, [HelperInvocation::GatewayRestart]);
    }

    #[tokio::test]
    async fn controller_starts_an_inactive_unit_on_the_second_cycle_and_verifies() {
        let temp = tempfile::tempdir().unwrap();
        let cooldown = NotificationCooldown::new(temp.path().join("ledger.json"), None);
        let mut initial = crate::state::fresh_state(0);
        initial.hosts.vps.gateway_unit_state = Some("inactive".to_owned());
        let state = MemoryState::new(initial);
        let clock = TestClock(AtomicI64::new(0));
        let mut runtime = EffectRuntime::new(vec![effect("started", "start", "active", true)]);
        let down = gateway(GatewayStatus::Unavailable, None);

        run_cycle(&state, &mut runtime, &clock, HostId::Vps, down, &cooldown).await;
        assert!(runtime.invocations.is_empty());

        clock.0.store(300_000, Ordering::Relaxed);
        run_cycle(
            &state,
            &mut runtime,
            &clock,
            HostId::Vps,
            gateway(GatewayStatus::Unavailable, None),
            &cooldown,
        )
        .await;
        assert_eq!(runtime.invocations, [HelperInvocation::GatewayEnsure]);
        assert_eq!(
            state.snapshot().hosts.vps.gateway_ensure_pending.as_deref(),
            Some("started")
        );

        clock.0.store(600_000, Ordering::Relaxed);
        let (sent, _) = run_cycle(
            &state,
            &mut runtime,
            &clock,
            HostId::Vps,
            gateway(GatewayStatus::Ok, Some(200)),
            &cooldown,
        )
        .await;
        assert_eq!(sent, 1);
        assert!(state.snapshot().hosts.vps.gateway_ensure_pending.is_none());
    }

    #[tokio::test]
    async fn controller_grace_and_reservation_prevent_repeated_starts() {
        let temp = tempfile::tempdir().unwrap();
        let cooldown = NotificationCooldown::new(temp.path().join("ledger.json"), None);
        let mut initial = crate::state::fresh_state(0);
        initial.hosts.vps.gateway_unit_state = Some("inactive".to_owned());
        let state = MemoryState::new(initial);
        let clock = TestClock(AtomicI64::new(0));
        let mut runtime =
            EffectRuntime::new(vec![effect("start-failed", "start", "inactive", false)]);
        let down = gateway(GatewayStatus::Unavailable, None);

        run_cycle(
            &state,
            &mut runtime,
            &clock,
            HostId::Vps,
            down.clone(),
            &cooldown,
        )
        .await;
        clock.0.store(1_000, Ordering::Relaxed);
        run_cycle(
            &state,
            &mut runtime,
            &clock,
            HostId::Vps,
            down.clone(),
            &cooldown,
        )
        .await;
        assert!(runtime.invocations.is_empty());

        clock.0.store(300_000, Ordering::Relaxed);
        run_cycle(
            &state,
            &mut runtime,
            &clock,
            HostId::Vps,
            down.clone(),
            &cooldown,
        )
        .await;
        assert_eq!(runtime.invocations, [HelperInvocation::GatewayEnsure]);

        clock.0.store(600_000, Ordering::Relaxed);
        run_cycle(
            &state,
            &mut runtime,
            &clock,
            HostId::Vps,
            down.clone(),
            &cooldown,
        )
        .await;
        clock.0.store(900_000, Ordering::Relaxed);
        run_cycle(&state, &mut runtime, &clock, HostId::Vps, down, &cooldown).await;
        assert_eq!(runtime.invocations, [HelperInvocation::GatewayEnsure]);
    }

    #[tokio::test]
    async fn controller_mac_path_uses_the_same_second_cycle_decision() {
        let temp = tempfile::tempdir().unwrap();
        let cooldown = NotificationCooldown::new(temp.path().join("ledger.json"), None);
        let mut initial = crate::state::fresh_state(0);
        initial.hosts.mac.gateway_unit_state = Some("inactive".to_owned());
        let state = MemoryState::new(initial);
        let clock = TestClock(AtomicI64::new(0));
        let mut runtime = EffectRuntime::new(vec![effect("started", "start", "active", true)]);
        let down = gateway(GatewayStatus::Unavailable, None);

        run_cycle(
            &state,
            &mut runtime,
            &clock,
            HostId::Mac,
            down.clone(),
            &cooldown,
        )
        .await;
        assert!(runtime.invocations.is_empty());
        clock.0.store(3_600_000, Ordering::Relaxed);
        run_cycle(&state, &mut runtime, &clock, HostId::Mac, down, &cooldown).await;
        assert_eq!(runtime.invocations, [HelperInvocation::GatewayEnsure]);
    }

    #[test]
    fn inactive_unit_starts_on_second_cycle() {
        assert_eq!(
            next_gateway_repair(2, GatewayUnit::Inactive, true, true, false),
            GatewayRepair::Ensure
        );
    }

    #[test]
    fn healthy_gateway_needs_nothing() {
        let mut gateway = crate::gateway::GatewayEvaluation {
            status: GatewayStatus::Ok,
            applicable: Some(true),
            reachable: Some(true),
            listener: crate::gateway::GatewayListenerState::Ok,
            health: Some(200),
            unit_state: None,
            auth: None,
            plist_trusted: None,
            job_failed_or_not_running: None,
            stale_definition: None,
            recovery_eligible: false,
            fingerprint: None,
            detail: None,
            extra: Default::default(),
        };
        assert!(gateway_healthy(&gateway));
        assert!(!gateway_unobservable(&gateway));
        gateway.health = Some(503);
        assert!(!gateway_healthy(&gateway));
        assert!(gateway_unobservable(&gateway));
    }

    #[test]
    fn active_unhealthy_unit_waits_for_three_cycles_then_restarts_once() {
        assert_eq!(
            next_gateway_repair(1, GatewayUnit::Active, true, true, false),
            GatewayRepair::None
        );
        assert_eq!(
            next_gateway_repair(2, GatewayUnit::Active, true, true, false),
            GatewayRepair::None
        );
        assert_eq!(
            next_gateway_repair(3, GatewayUnit::Active, true, true, false),
            GatewayRepair::Restart
        );
        assert_eq!(
            next_gateway_repair(4, GatewayUnit::Active, true, false, false),
            GatewayRepair::None
        );
    }

    #[test]
    fn deployment_grace_and_reservations_prevent_effects() {
        assert_eq!(
            next_gateway_repair(2, GatewayUnit::Inactive, true, true, true),
            GatewayRepair::None
        );
        assert_eq!(
            next_gateway_repair(2, GatewayUnit::Inactive, false, true, false),
            GatewayRepair::None
        );
        assert_eq!(
            next_gateway_repair(3, GatewayUnit::Active, true, false, false),
            GatewayRepair::None
        );
    }

    #[test]
    fn unknown_unit_uses_ensure_to_learn_the_state() {
        assert_eq!(
            next_gateway_repair(2, GatewayUnit::Unknown, true, true, false),
            GatewayRepair::Ensure
        );
        assert_eq!(
            next_gateway_repair(3, GatewayUnit::Unknown, false, true, false),
            GatewayRepair::None
        );
    }
}
