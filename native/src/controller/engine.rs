//! Complete retained host-local controller cycle.

use super::alerts::{self, CredentialFailure, CredentialFailureKind};
use super::model::{self, Observation};
use super::{
    refresh, repair, sharing, update, ControllerError, ControllerStatePort, CycleEvent, CycleLog,
    CycleSummary,
};
use crate::gateway::GatewayStatus;
use crate::host::{due_ms, ExecutionTarget, HostId, HOST_ORDER, SSH_DEADLINE_MS};
use crate::protocol::ProbeStatus;
use crate::runtime::{Clock, RuntimePort};
use crate::state::{advance_host_state, due_hosts, ValidationCache, WatchdogState};
use crate::verb::HelperInvocation;
use std::collections::HashMap;
use std::time::Duration;

const RECOVERY_DEADLINE: Duration = Duration::from_millis(40_000);
const GATEWAY_RELOAD_DEADLINE: Duration = Duration::from_millis(90_000);

const REQUIRED_VERBS: [&str; 15] = [
    "cycle",
    "inspect",
    "probe",
    "validate",
    "validate-all",
    "refresh-profile",
    "recover",
    "restart-daemon",
    "logs",
    "update",
    "config-ensure",
    "gateway-reload",
    "gateway-pool",
    "gateway-ensure",
    "gateway-restart",
];

pub(super) async fn run_cycle<S, R, C>(
    state: &S,
    runtime: &mut R,
    clock: &C,
) -> Result<CycleSummary, ControllerError>
where
    S: ControllerStatePort,
    R: RuntimePort,
    C: Clock,
{
    let started_ms = clock.wall_ms();
    let lock = state
        .acquire_cycle_lock(started_ms)
        .map_err(|_| ControllerError::InvalidState)?;
    if lock.is_busy() {
        return Ok(CycleSummary::idle(
            started_ms,
            "skipped",
            vec![CycleEvent::new("cycle").result("lock-held")],
        ));
    }
    let mut watchdog = state
        .load(started_ms)
        .map_err(|_| ControllerError::InvalidState)?;
    let due = due_hosts(&watchdog, started_ms);
    let mut log = CycleLog::default();
    if due.is_empty() {
        return Ok(CycleSummary::idle(
            started_ms,
            "idle",
            vec![CycleEvent::new("cycle").result("no-due-host")],
        ));
    }
    let cooldown = state.notification_cooldown();
    let mut notifications_sent = 0u32;
    let mut notifications_suppressed = 0u32;

    update::maybe_check_release(runtime, clock, &mut watchdog, &mut log).await;

    let mut observations: HashMap<ExecutionTarget, Observation> = HashMap::new();
    let mut aggregate_unhealthy = false;
    for host in &due {
        let target = ExecutionTarget::Remote(*host);
        let admitted_ms = clock.wall_ms();
        let result = runtime
            .run_helper(
                target,
                HelperInvocation::Cycle,
                None,
                Duration::from_millis(SSH_DEADLINE_MS),
            )
            .await;
        let observation = match &result {
            Ok(run) => {
                let parsed = model::observe_host(run.clone());
                aggregate_unhealthy |= parsed.aggregate_ok == Some(false);
                model::observation_for(target, parsed)
            }
            Err(error) => {
                model::failed_observation(target, model::status_for_runtime_error(*error))
            }
        };
        let finished_ms = clock.wall_ms();
        super::diagnostics::emit(target, admitted_ms, finished_ms, &result, &observation);
        let status = observation.status;
        let status_text = model::probe_status_text(status);
        watchdog.hosts = match host {
            HostId::Vps => crate::state::Hosts {
                vps: advance_host_state(
                    &watchdog.hosts.vps,
                    admitted_ms,
                    *host,
                    status_text,
                    observation.relay_status().map(str::to_owned),
                ),
                mac: watchdog.hosts.mac.clone(),
            },
            HostId::Mac => crate::state::Hosts {
                vps: watchdog.hosts.vps.clone(),
                mac: advance_host_state(
                    &watchdog.hosts.mac,
                    admitted_ms,
                    *host,
                    status_text,
                    observation.relay_status().map(str::to_owned),
                ),
            },
        };
        let relay_errored = observation.relay_status() == Some("errored");
        let unobservable_failures = {
            let host_state = update::host_state_mut(&mut watchdog, *host);
            host_state.consecutive_unobservable_failures =
                if matches!(status, ProbeStatus::Unreachable | ProbeStatus::Timeout) {
                    host_state
                        .consecutive_unobservable_failures
                        .saturating_add(1)
                } else {
                    0
                };
            host_state.consecutive_relay_errored = if relay_errored {
                host_state.consecutive_relay_errored.saturating_add(1)
            } else {
                0
            };
            host_state.consecutive_unobservable_failures
        };
        {
            let host_state = update::host_state_mut(&mut watchdog, *host);
            host_state.gateway = observation
                .gateway
                .as_ref()
                .map(|gateway| model::gateway_status_text(gateway.status).to_owned());
            if let Some(version) = observation
                .report
                .as_ref()
                .and_then(|report| report.codex_version.clone())
            {
                host_state.installed_version = Some(version);
            }
        }
        log.push(
            CycleEvent::new("host")
                .host(host.as_str())
                .result(status_text)
                .field("cadenceSeconds", (due_ms(*host) / 1000).to_string())
                .field("relay", observation.relay_status().unwrap_or("unknown"))
                .field(
                    "activeThreads",
                    observation
                        .report
                        .as_ref()
                        .and_then(|report| report.threads.as_ref())
                        .map(|threads| threads.active.to_string())
                        .unwrap_or_else(|| "unknown".to_owned()),
                )
                .field(
                    "gateway",
                    observation
                        .gateway
                        .as_ref()
                        .map(|gateway| model::gateway_status_text(gateway.status))
                        .unwrap_or("unknown"),
                )
                .field(
                    "gatewayListener",
                    observation
                        .gateway
                        .as_ref()
                        .map(|gateway| model::gateway_listener_text(gateway.listener))
                        .unwrap_or("unknown"),
                )
                .field(
                    "codexVersion",
                    observation
                        .report
                        .as_ref()
                        .and_then(|report| report.codex_version.as_deref())
                        .unwrap_or("unknown"),
                )
                .field(
                    "appServerVersion",
                    observation
                        .report
                        .as_ref()
                        .and_then(|report| report.app_server_version.as_deref())
                        .unwrap_or("unknown"),
                )
                .field(
                    "managedCodexVersion",
                    observation
                        .report
                        .as_ref()
                        .and_then(|report| report.managed_codex_version.as_ref())
                        .and_then(|value| value.as_deref())
                        .unwrap_or("unknown"),
                )
                .field(
                    "credentialStale",
                    observation
                        .report
                        .as_ref()
                        .and_then(|report| report.daemon_credential.as_ref())
                        .and_then(|value| value.as_ref())
                        .map(|credential| credential.stale.to_string())
                        .unwrap_or_else(|| "unknown".to_owned()),
                )
                .field(
                    "pool",
                    observation
                        .pool
                        .as_ref()
                        .map(|pool| pool.state.as_str())
                        .unwrap_or("unknown"),
                )
                .field(
                    "poolDeadSlots",
                    observation
                        .pool
                        .as_ref()
                        .map(|pool| {
                            pool.dead_slots
                                .iter()
                                .map(u64::to_string)
                                .collect::<Vec<_>>()
                                .join(",")
                        })
                        .filter(|value| !value.is_empty())
                        .unwrap_or_else(|| "none".to_owned()),
                )
                .field(
                    "catalog",
                    observation
                        .report
                        .as_ref()
                        .and_then(|report| report.catalog.as_ref())
                        .and_then(|value| value.as_ref())
                        .map(|catalog| format!("{:?}", catalog.status).to_lowercase())
                        .unwrap_or_else(|| "unknown".to_owned()),
                ),
        );
        if let Some(informational) = observation
            .report
            .as_ref()
            .map(|report| {
                crate::protocol::codex_version_status(
                    report.codex_version.as_deref(),
                    report.app_server_version.as_deref(),
                )
            })
            .and_then(|status| status.informational)
        {
            log.push(
                CycleEvent::new("codex-version")
                    .host(host.as_str())
                    .result("informational")
                    .detail(informational),
            );
        }
        if let Some(verbs) = &observation.verbs {
            let missing: Vec<&str> = REQUIRED_VERBS
                .iter()
                .copied()
                .filter(|required| !verbs.iter().any(|present| present == required))
                .collect();
            if !missing.is_empty() {
                log.push(
                    CycleEvent::new("helper-capability")
                        .host(host.as_str())
                        .result("stale_helper")
                        .detail(format!(
                            "helper lacks {}; run the host deployment check",
                            missing.join(", ")
                        )),
                );
            }
        }
        if observation
            .report
            .as_ref()
            .and_then(|report| report.catalog.as_ref())
            .and_then(|value| value.as_ref())
            .is_some_and(|catalog| {
                catalog.status == crate::protocol::CatalogStatus::CatalogMissingModel
            })
        {
            log.push(
                CycleEvent::new("catalog-report")
                    .host(host.as_str())
                    .result("catalog_missing_model")
                    .detail("the configured model is absent from the gateway catalog"),
            );
        }
        if crate::protocol::is_graceful_skip(status) {
            log.push(
                CycleEvent::new("skip")
                    .host(host.as_str())
                    .result(status_text),
            );
        }
        // Only the Mac may be quietly absent: it sleeps and leaves the network.
        // The VPS is always on, so a probe that cannot reach it is an outage of
        // the monitoring itself and must reach a person.
        if *host == HostId::Vps && matches!(status, ProbeStatus::Unreachable | ProbeStatus::Timeout)
        {
            if unobservable_failures >= 2 {
                alert_host_unobservable(
                    runtime,
                    *host,
                    status_text,
                    clock.wall_ms(),
                    cooldown.as_ref(),
                    &mut log,
                    &mut notifications_sent,
                    &mut notifications_suppressed,
                )
                .await;
            } else {
                log.push(
                    CycleEvent::new("host-unobservable-alert")
                        .host(host.as_str())
                        .result("pending")
                        .field("consecutive", unobservable_failures.to_string())
                        .detail("waiting for a second consecutive failed probe before alerting"),
                );
            }
        }
        if *host == HostId::Vps
            && observation.gateway.as_ref().is_some_and(|gateway| {
                !matches!(
                    gateway.status,
                    GatewayStatus::Ok | GatewayStatus::NotApplicable | GatewayStatus::Unknown
                )
            })
        {
            log.push(
                CycleEvent::new("gateway-report")
                    .host(host.as_str())
                    .result(
                        observation
                            .gateway
                            .as_ref()
                            .map(|gateway| model::gateway_status_text(gateway.status))
                            .unwrap_or("unknown"),
                    )
                    .detail(
                        observation
                            .gateway
                            .as_ref()
                            .and_then(|gateway| gateway.detail.clone())
                            .unwrap_or_default(),
                    ),
            );
        }
        if needs_recovery(&observation) {
            maybe_recover(
                state,
                runtime,
                clock,
                *host,
                &observation,
                &mut watchdog,
                &mut log,
            )
            .await;
        }
        if observation
            .report
            .as_ref()
            .and_then(|report| report.daemon_credential.as_ref())
            .and_then(|value| value.as_ref())
            .is_some_and(|credential| credential.stale)
        {
            log.push(
                CycleEvent::new("daemon-restart")
                    .host(host.as_str())
                    .result("host-local-auth")
                    .detail(
                        "native refresh can advance auth mtime without making the daemon stale",
                    ),
            );
        }
        if !crate::protocol::is_graceful_skip(status) {
            update::maybe_update_host(
                state,
                runtime,
                *host,
                &observation,
                &mut watchdog,
                clock,
                cooldown.as_ref(),
                &mut log,
                &mut notifications_sent,
                &mut notifications_suppressed,
            )
            .await?;
        }
        if *host == HostId::Mac
            && observation
                .gateway
                .as_ref()
                .is_some_and(|gateway| gateway.recovery_eligible)
        {
            maybe_reload_stale_gateway(
                state,
                runtime,
                clock,
                *host,
                observation.gateway.clone().expect("checked above"),
                &mut watchdog,
                &mut log,
            )
            .await;
        }
        observations.insert(target, observation);
    }

    let observation_list: Vec<Observation> = observations.values().cloned().collect();
    update::log_fleet_versions(runtime, &watchdog, &observation_list, &mut log).await;

    let repair_report = repair::escalate_repair_needs(
        state,
        &mut watchdog,
        &observations,
        runtime,
        clock,
        cooldown.as_ref(),
        &mut log,
        &mut notifications_sent,
        &mut notifications_suppressed,
    )
    .await?;

    let pi = observe_pi(runtime).await;
    observations.insert(ExecutionTarget::LocalPi, pi);

    let mut cache = state.load_validation_cache().unwrap_or_else(|_| {
        log.push(
            CycleEvent::new("validate")
                .result("cache_unreadable")
                .detail("validation cache was not readable; asking live again"),
        );
        ValidationCache::new()
    });
    super::validation::fill_validations(
        state,
        runtime,
        clock,
        &mut cache,
        &mut observations,
        &mut log,
    )
    .await;

    let refresh_failures = refresh::attempt_proactive_refresh(
        state,
        &mut observations,
        &mut watchdog,
        runtime,
        clock,
        &mut log,
    )
    .await?;
    let sharing_report = sharing::maintain_shared_access(
        &mut watchdog,
        &mut observations,
        &refresh_failures,
        runtime,
        clock,
        &mut log,
    )
    .await;
    let mut extra_failures: Vec<CredentialFailure> = sharing_report
        .failures
        .iter()
        .map(|failure| CredentialFailure {
            target: failure.target,
            profile: failure.profile,
            account_id_hash: failure.account_id_hash.clone(),
            reason: failure.reason.clone(),
            kind: Some(CredentialFailureKind::SharingUnverified),
        })
        .collect();
    extra_failures.extend(refresh_failures.into_iter().filter(|failure| {
        !sharing_report
            .repaired
            .contains(&(failure.target, failure.profile))
    }));

    alerts::report_host_local_credentials(
        runtime,
        clock,
        &mut watchdog,
        &observations,
        extra_failures,
        cooldown.as_ref(),
        &mut log,
        &mut notifications_sent,
        &mut notifications_suppressed,
    )
    .await;

    let gateway_auth = super::gateway_alert::report_gateway_auth(
        runtime,
        clock,
        &observations,
        cooldown.as_ref(),
        &mut log,
        &mut notifications_sent,
        &mut notifications_suppressed,
    )
    .await;
    let outage = super::gateway_alert::report_gateway_outage(
        state,
        runtime,
        clock,
        &mut watchdog,
        &observations,
        cooldown.as_ref(),
        &mut log,
        &mut notifications_sent,
        &mut notifications_suppressed,
    )
    .await;

    let mut overall = if aggregate_unhealthy {
        "degraded"
    } else {
        "ok"
    };
    for host in HOST_ORDER {
        if observations
            .get(&ExecutionTarget::Remote(host))
            .is_some_and(|observation| observation.status != ProbeStatus::Ok)
        {
            overall = "degraded";
        }
    }
    if gateway_auth == "degraded" || outage == "degraded" {
        overall = "degraded";
    }

    watchdog.updated_ms = clock.wall_ms();
    state
        .save(&watchdog)
        .map_err(|_| ControllerError::Persistence)?;
    let finished_ms = clock.wall_ms();
    Ok(CycleSummary {
        started_ms,
        finished_ms,
        hosts_checked: due,
        overall_status: overall.to_owned(),
        notifications_sent,
        notifications_suppressed,
        repairs_attempted: repair_report.attempted,
        repairs_deferred: repair_report.deferred,
        shares_applied: sharing_report.applied,
        pool_failures: sharing_report.pool_failures,
        events: log.events,
    })
}

async fn observe_pi<R: RuntimePort>(runtime: &mut R) -> Observation {
    let run = runtime
        .run_helper(
            ExecutionTarget::LocalPi,
            HelperInvocation::Inspect,
            None,
            Duration::from_millis(SSH_DEADLINE_MS),
        )
        .await;
    let mut observation = match run {
        Ok(run) if model::response_ok(&run, crate::verb::Verb::Inspect) => {
            let mut observation =
                model::failed_observation(ExecutionTarget::LocalPi, ProbeStatus::Ok);
            observation.profiles = model::inspect_profiles(&run);
            observation
        }
        _ => model::failed_observation(ExecutionTarget::LocalPi, ProbeStatus::Ok),
    };
    observation.credential_policy = Some("host-local".to_owned());
    observation.access_sharing = Some(crate::credentials::ACCESS_SHARING.to_owned());
    observation
}

fn needs_recovery(observation: &Observation) -> bool {
    if observation.target == ExecutionTarget::LocalPi {
        return false;
    }
    observation.status == ProbeStatus::DaemonDown || observation.relay_status() == Some("disabled")
}

async fn maybe_recover<S, R, C>(
    _state: &S,
    runtime: &mut R,
    clock: &C,
    host: HostId,
    observation: &Observation,
    watchdog: &mut WatchdogState,
    log: &mut CycleLog,
) where
    R: RuntimePort,
    C: Clock,
{
    let now = clock.wall_ms();
    let last = match host {
        HostId::Vps => watchdog.hosts.vps.last_recovery_ms,
        HostId::Mac => watchdog.hosts.mac.last_recovery_ms,
    };
    if last.is_some_and(|last| now - last < crate::host::RECOVERY_COOLDOWN_MS) {
        log.push(
            CycleEvent::new("recover")
                .host(host.as_str())
                .result("cooldown"),
        );
        return;
    }
    if observation.credential_policy.as_deref() != Some("host-local") {
        log.push(
            CycleEvent::new("recover")
                .host(host.as_str())
                .result("deferred")
                .detail("host-local credential policy is not proven"),
        );
        return;
    }
    let run = runtime
        .run_helper(
            ExecutionTarget::Remote(host),
            HelperInvocation::Recover,
            None,
            RECOVERY_DEADLINE,
        )
        .await;
    let ok = run
        .as_ref()
        .map(|run| model::response_ok_true(run, crate::verb::Verb::Recover))
        .unwrap_or(false);
    if ok {
        update::host_state_mut(watchdog, host).last_recovery_ms = Some(now);
    }
    log.push(
        CycleEvent::new("recover")
            .host(host.as_str())
            .result(if ok { "ok" } else { "declined" })
            .detail(if ok {
                String::new()
            } else {
                "recovery helper refused or timed out".to_owned()
            }),
    );
}

async fn maybe_reload_stale_gateway<S, R, C>(
    state: &S,
    runtime: &mut R,
    clock: &C,
    host: HostId,
    gateway: crate::gateway::GatewayEvaluation,
    watchdog: &mut WatchdogState,
    log: &mut CycleLog,
) where
    S: ControllerStatePort,
    R: RuntimePort,
    C: Clock,
{
    let Some(fingerprint) = gateway.fingerprint.clone() else {
        return;
    };
    let host_state = update::host_state_mut(watchdog, host);
    if host_state.gateway_fingerprint.as_deref() == Some(fingerprint.as_str()) {
        log.push(
            CycleEvent::new("gateway-reload")
                .host(host.as_str())
                .result("already-recorded")
                .field("fingerprint", alerts::fingerprint(&fingerprint)),
        );
        return;
    }
    host_state.gateway_fingerprint = Some(fingerprint.clone());
    host_state.gateway_attempt_ms = Some(clock.wall_ms());
    host_state.gateway_outcome = Some("attempting".to_owned());
    watchdog.updated_ms = clock.wall_ms();
    if state.save(watchdog).is_err() {
        log.push(
            CycleEvent::new("gateway-reload")
                .host(host.as_str())
                .result("deferred")
                .detail("attempt could not be persisted before the effect"),
        );
        return;
    }
    let run = runtime
        .run_helper(
            ExecutionTarget::Remote(host),
            HelperInvocation::GatewayReload,
            None,
            GATEWAY_RELOAD_DEADLINE,
        )
        .await;
    let (ok, result) = match run {
        Ok(run) => {
            let ok = model::response_ok_true(&run, crate::verb::Verb::GatewayReload);
            let result = model::envelope_of(&run)
                .and_then(|envelope| {
                    envelope
                        .fields
                        .get("result")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| {
                    if run.process.timed_out {
                        "timeout".to_owned()
                    } else {
                        "helper-error".to_owned()
                    }
                });
            (ok, result)
        }
        Err(_) => (false, "helper-error".to_owned()),
    };
    update::host_state_mut(watchdog, host).gateway_outcome = Some(result.clone());
    watchdog.updated_ms = clock.wall_ms();
    let persisted = state.save(watchdog).is_ok();
    log.push(
        CycleEvent::new("gateway-reload")
            .host(host.as_str())
            .result(if ok { "applied" } else { "failed" })
            .field("outcome", result)
            .field("fingerprint", alerts::fingerprint(&fingerprint))
            .field("persisted", persisted.to_string()),
    );
}

#[allow(clippy::too_many_arguments)]
async fn alert_host_unobservable<R: RuntimePort>(
    runtime: &mut R,
    host: HostId,
    status: &str,
    now_ms: i64,
    cooldown: Option<&crate::notifications::NotificationCooldown>,
    log: &mut CycleLog,
    notifications_sent: &mut u32,
    notifications_suppressed: &mut u32,
) {
    use crate::notifications::{
        build_host_unobservable_alert, deliver_notification, NotificationResult,
    };
    let result = match cooldown {
        None => "ledger-unavailable",
        Some(cooldown) => {
            let request = build_host_unobservable_alert(host.as_str(), status);
            match deliver_notification(runtime, cooldown, request, now_ms).await {
                Ok(NotificationResult::Sent) => {
                    *notifications_sent = notifications_sent.saturating_add(1);
                    "sent"
                }
                Ok(NotificationResult::Cooldown) => {
                    *notifications_suppressed = notifications_suppressed.saturating_add(1);
                    "cooldown"
                }
                Ok(NotificationResult::Failed) | Err(_) => "failed",
            }
        }
    };
    log.push(
        CycleEvent::new("host-unobservable-alert")
            .host(host.as_str())
            .result(result),
    );
}
