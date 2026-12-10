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
use crate::host::{due_ms, ExecutionTarget, HOST_ORDER};
use crate::notifications::{
    build_repair_alert, deliver_notification, NotificationCooldown, NotificationResult,
};
use crate::protocol::ValidationClass;
use crate::runtime::{Clock, RuntimePort};
use crate::state::WatchdogState;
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
        let status = gateway.status;
        if matches!(status, GatewayStatus::Ok | GatewayStatus::NotApplicable) {
            let host_state = update::host_state_mut(watchdog, host);
            if host_state.gateway_outage_since_ms.is_some()
                || host_state.gateway_outage_alerted == Some(true)
            {
                host_state.gateway_outage_since_ms = None;
                host_state.gateway_outage_alerted = None;
                watchdog.updated_ms = clock.wall_ms();
                let _ = state.save(watchdog);
                log.push(
                    CycleEvent::new("gateway-outage")
                        .host(host.as_str())
                        .result("recovered"),
                );
            }
            continue;
        }
        if status == GatewayStatus::Unknown {
            if result == "ok" {
                result = "unknown";
            }
            continue;
        }
        if status == GatewayStatus::AuthMismatch {
            result = "degraded";
            continue;
        }
        result = "degraded";
        let now = clock.wall_ms();
        let host_state = update::host_state_mut(watchdog, host);
        let (since, newly_seen) = match host_state.gateway_outage_since_ms {
            Some(since) => (since, false),
            None => {
                host_state.gateway_outage_since_ms = Some(now);
                host_state.gateway_outage_alerted = Some(false);
                (now, true)
            }
        };
        if newly_seen {
            watchdog.updated_ms = now;
            if state.save(watchdog).is_err() {
                log.push(
                    CycleEvent::new("gateway-outage")
                        .host(host.as_str())
                        .result("persistence-failed"),
                );
            }
            log.push(
                CycleEvent::new("gateway-outage")
                    .host(host.as_str())
                    .result("grace")
                    .field("status", model::gateway_status_text(status))
                    .detail("one-cycle deployment grace recorded before alerting"),
            );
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
            &format!("gateway={}", model::gateway_status_text(status)),
            "No gateway restart was attempted; inspect this host's gateway service and deployment state.",
            None,
        );
        let request = crate::notifications::NotifyRequest {
            issue_key: format!("fault:{}:gateway", host.as_str()),
            title: format!("codex watchdog: {} gateway outage", host.as_str()),
            message: format!(
                "Host {} gateway has been unavailable for at least one watchdog cycle. Status: {}; listener: {}; remote control: {}. {}",
                host.as_str(),
                model::gateway_status_text(status),
                model::gateway_listener_text(gateway.listener),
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
