//! Release, version and managed-package maintenance.
//!
//! The Pi's own Codex is never updated here. Only the two supervised hosts can
//! update, and a daemon reload requires a fresh passive managed-package mismatch
//! plus the helper's own idle gate.

use super::model::{self, Observation};
use super::{ControllerError, ControllerStatePort, CycleLog};
use crate::controller::CycleEvent;
use crate::host::{HostId, HOST_ORDER, RELEASE_CHECK_COOLDOWN_MS, UPDATE_COOLDOWN_MS};
use crate::notifications::{
    build_update_failure_alert, deliver_notification, NotificationCooldown, NotificationResult,
    UpdateFailure, UpdateFailureKind,
};
use crate::protocol::ProbeStatus;
use crate::runtime::{
    Clock, FixedOperation, NetworkRequest, RuntimePort, SafeHeader, VersionReadKind,
};
use crate::state::WatchdogState;
use crate::verb::HelperInvocation;
use std::time::Duration;

pub(crate) const UPDATE_DEADLINE: Duration = Duration::from_millis(240_000);
pub(crate) const RESTART_DEADLINE: Duration = Duration::from_millis(90_000);
pub(crate) const UPDATE_RETRY_INITIAL_MS: i64 = 5 * 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostUpdateKind {
    None,
    Update,
    Reload,
    UpdateReload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostUpdateAction {
    pub kind: HostUpdateKind,
    pub reason: &'static str,
}

pub(crate) struct HostUpdateFacts<'a> {
    pub reachable: bool,
    pub latest: Option<&'a str>,
    pub cli_version: Option<&'a str>,
    pub app_server_version: Option<&'a str>,
    pub managed_codex_version: Option<&'a str>,
    pub last_update_ms: Option<i64>,
    pub update_failures: u32,
    pub now_ms: i64,
}

pub(crate) fn update_retry_delay_ms(update_failures: u32) -> i64 {
    if update_failures == 0 {
        return UPDATE_COOLDOWN_MS;
    }
    let shift = update_failures.saturating_sub(1).min(4);
    UPDATE_RETRY_INITIAL_MS
        .saturating_mul(1_i64 << shift)
        .min(UPDATE_COOLDOWN_MS)
}

pub(crate) fn plan_host_update(facts: &HostUpdateFacts<'_>) -> HostUpdateAction {
    if !facts.reachable {
        return HostUpdateAction {
            kind: HostUpdateKind::None,
            reason: "host-not-reachable",
        };
    }
    let Some(latest) = facts.latest else {
        return HostUpdateAction {
            kind: HostUpdateKind::None,
            reason: "no-release-known",
        };
    };
    let behind = version_behind(facts.cli_version, Some(latest));
    let stale = serves_stale_version(facts.managed_codex_version, facts.app_server_version);
    if !behind && !stale {
        return HostUpdateAction {
            kind: HostUpdateKind::None,
            reason: "current",
        };
    }
    if facts.last_update_ms.is_some_and(|last| {
        facts.now_ms.saturating_sub(last) < update_retry_delay_ms(facts.update_failures)
    }) {
        return HostUpdateAction {
            kind: HostUpdateKind::None,
            reason: if facts.update_failures == 0 {
                "cooldown"
            } else {
                "retry-backoff"
            },
        };
    }
    if behind && stale {
        return HostUpdateAction {
            kind: HostUpdateKind::UpdateReload,
            reason: "behind-and-serving-older",
        };
    }
    if behind {
        return HostUpdateAction {
            kind: HostUpdateKind::Update,
            reason: "behind",
        };
    }
    HostUpdateAction {
        kind: HostUpdateKind::Reload,
        reason: "serving-older-release",
    }
}

pub(crate) fn stable_version(value: &str) -> Option<&str> {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return None;
    }
    if parts
        .iter()
        .any(|part| !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    Some(value)
}

pub(crate) fn parse_version_token(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if !bytes[index].is_ascii_digit() {
            index += 1;
            continue;
        }
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] != b'.' {
            continue;
        }
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] != b'.' {
            continue;
        }
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index < bytes.len() && matches!(bytes[index], b'-' | b'+') {
            index += 1;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric() || matches!(bytes[index], b'.' | b'-'))
            {
                index += 1;
            }
        }
        let token = &text[start..index];
        if stable_version(token.split(['-', '+']).next().unwrap_or(token)).is_some() {
            return Some(token.to_owned());
        }
    }
    None
}

pub(crate) fn compare_versions(left: &str, right: &str) -> i32 {
    let a: Vec<i64> = left
        .split('.')
        .filter_map(|part| part.parse().ok())
        .collect();
    let b: Vec<i64> = right
        .split('.')
        .filter_map(|part| part.parse().ok())
        .collect();
    for index in 0..3 {
        let left = a.get(index).copied().unwrap_or(0);
        let right = b.get(index).copied().unwrap_or(0);
        if left != right {
            return if left < right { -1 } else { 1 };
        }
    }
    0
}

pub(crate) fn version_behind(installed: Option<&str>, latest: Option<&str>) -> bool {
    let (Some(installed), Some(latest)) = (installed, latest) else {
        return false;
    };
    if stable_version(installed).is_none() || stable_version(latest).is_none() {
        return false;
    }
    compare_versions(installed, latest) < 0
}

pub(crate) fn installed_reaches_release(after: Option<&str>, latest: Option<&str>) -> bool {
    let (Some(after), Some(latest)) = (after, latest) else {
        return false;
    };
    stable_version(after).is_some()
        && stable_version(latest).is_some()
        && compare_versions(after, latest) >= 0
}

pub(crate) fn serves_stale_version(
    managed_codex_version: Option<&str>,
    app_server_version: Option<&str>,
) -> bool {
    let (Some(managed), Some(app)) = (managed_codex_version, app_server_version) else {
        return false;
    };
    if stable_version(managed).is_none() || stable_version(app).is_none() {
        return false;
    }
    compare_versions(managed, app) != 0
}

pub(crate) fn stable_version_from_release_location(location: Option<&str>) -> Option<String> {
    let location = location?;
    let marker = "/releases/tag/";
    let at = location.find(marker)?;
    let tag = location[at + marker.len()..]
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if tag.is_empty() {
        return None;
    }
    let decoded = percent_decode(tag);
    parse_version_token(&decoded).filter(|token| stable_version(token).is_some())
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = &value[index + 1..index + 3];
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn release_check_due(checked_ms: Option<i64>, now_ms: i64) -> bool {
    checked_ms.is_none_or(|checked| now_ms - checked >= RELEASE_CHECK_COOLDOWN_MS)
}

pub(crate) async fn maybe_check_release<R: RuntimePort>(
    runtime: &mut R,
    clock: &impl Clock,
    state: &mut WatchdogState,
    log: &mut CycleLog,
) {
    let now = clock.wall_ms();
    if !release_check_due(
        state.release.as_ref().map(|release| release.checked_ms),
        now,
    ) {
        return;
    }
    let reply = runtime.network(NetworkRequest::LatestStableRelease).await;
    let latest = match reply {
        Ok(reply) if (300..400).contains(&reply.status) && !reply.truncated => reply
            .headers
            .get(&SafeHeader::Location)
            .and_then(|location| stable_version_from_release_location(Some(location))),
        _ => None,
    };
    state.release = Some(crate::state::ReleaseCheckState {
        checked_ms: now,
        latest: latest.clone(),
        extra: Default::default(),
    });
    log.push(
        CycleEvent::new("release")
            .result(if latest.is_some() {
                "checked"
            } else {
                "unreadable"
            })
            .field("latest", latest.unwrap_or_else(|| "unknown".to_owned())),
    );
}

pub(crate) async fn log_fleet_versions<R: RuntimePort>(
    runtime: &mut R,
    state: &WatchdogState,
    observations: &[Observation],
    log: &mut CycleLog,
) {
    let latest = state
        .release
        .as_ref()
        .and_then(|release| release.latest.clone());
    let mut installed = Vec::new();
    for host in HOST_ORDER {
        let observed = observations
            .iter()
            .find(|observation| observation.target == crate::host::ExecutionTarget::Remote(host))
            .and_then(|observation| observation.report.as_ref())
            .and_then(|report| report.codex_version.as_deref());
        let stored = host_state(state, host).installed_version.as_deref();
        installed.push((host.as_str(), observed.or(stored)));
    }
    let pi = local_cli_version(runtime).await;
    let mut behind = Vec::new();
    for (host, version) in &installed {
        if version_behind(*version, latest.as_deref()) {
            behind.push((*host).to_owned());
        }
    }
    if version_behind(pi.as_deref(), latest.as_deref()) {
        behind.push("pi".to_owned());
    }
    let mut event = CycleEvent::new("release")
        .result("fleet")
        .field("latest", latest.as_deref().unwrap_or("unknown"))
        .field("pi", pi.as_deref().unwrap_or("unknown"));
    for (host, version) in installed {
        event = event.field(host, version.unwrap_or("unknown"));
    }
    if !behind.is_empty() {
        event = event.field("behind", behind.join(","));
    }
    log.push(event);
}

async fn local_cli_version<R: RuntimePort>(runtime: &mut R) -> Option<String> {
    let output = runtime
        .fixed_operation(FixedOperation::VersionRead {
            kind: VersionReadKind::Cli,
        })
        .await
        .ok()?;
    if output.code != Some(0) || output.timed_out || output.stdout_truncated {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    parse_version_token(text).filter(|token| stable_version(token).is_some())
}

pub(crate) async fn maybe_update_host<S: ControllerStatePort, R: RuntimePort>(
    store: &S,
    runtime: &mut R,
    host: HostId,
    observation: &Observation,
    state: &mut WatchdogState,
    clock: &impl Clock,
    cooldown: Option<&NotificationCooldown>,
    log: &mut CycleLog,
    notifications_sent: &mut u32,
    notifications_suppressed: &mut u32,
) -> Result<(), ControllerError> {
    let now = clock.wall_ms();
    let latest = state
        .release
        .as_ref()
        .and_then(|release| release.latest.clone());
    let report = observation.report.as_ref();
    let before = report
        .and_then(|report| report.codex_version.as_deref())
        .unwrap_or("unknown")
        .to_owned();
    let action = plan_host_update(&HostUpdateFacts {
        reachable: true,
        latest: latest.as_deref(),
        cli_version: report.and_then(|report| report.codex_version.as_deref()),
        app_server_version: report.and_then(|report| report.app_server_version.as_deref()),
        managed_codex_version: managed_version(report),
        last_update_ms: host_state(state, host).last_update_ms,
        update_failures: host_state(state, host).update_failures,
        now_ms: now,
    });
    if action.kind == HostUpdateKind::None {
        if action.reason == "current" && host_state(state, host).update_failures != 0 {
            host_state_mut(state, host).update_failures = 0;
            store
                .save(state)
                .map_err(|_| ControllerError::Persistence)?;
        } else if action.reason == "cooldown" || action.reason == "retry-backoff" {
            log.push(
                CycleEvent::new("host-update")
                    .host(host.as_str())
                    .result(action.reason),
            );
        }
        return Ok(());
    }
    let behind = matches!(
        action.kind,
        HostUpdateKind::Update | HostUpdateKind::UpdateReload
    );
    let host_state = host_state_mut(state, host);
    if !behind {
        host_state.update_failures = 0;
    }
    host_state.last_update_ms = Some(now);
    if behind {
        host_state.update_failures = host_state.update_failures.saturating_add(1);
    }
    let reserved_failures = host_state.update_failures;
    // The attempt reservation is durable before every external effect. An
    // interrupted attempt therefore enters failure backoff instead of causing
    // an immediate unbounded retry storm.
    store
        .save(state)
        .map_err(|_| ControllerError::Persistence)?;
    let mut update_succeeded = false;
    if behind {
        let run = runtime
            .run_helper(
                crate::host::ExecutionTarget::Remote(host),
                HelperInvocation::Update,
                None,
                UPDATE_DEADLINE,
            )
            .await;
        match run {
            Ok(run) => {
                let envelope = model::envelope_of(&run);
                let response_ok = model::response_ok(&run, crate::verb::Verb::Update);
                let after_owned = envelope
                    .as_ref()
                    .and_then(|envelope| envelope.fields.get("after"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                let after = after_owned.as_deref().unwrap_or("unknown");
                update_succeeded = response_ok
                    && installed_reaches_release(after_owned.as_deref(), latest.as_deref());
                let detail = envelope
                    .as_ref()
                    .and_then(|envelope| envelope.detail.as_deref())
                    .map(fixed_update_detail)
                    .unwrap_or_else(String::new);
                let retry_delay = update_retry_delay_ms(reserved_failures);
                log.push(
                    CycleEvent::new("host-update")
                        .host(host.as_str())
                        .result(if update_succeeded {
                            "updated"
                        } else {
                            "update-failed"
                        })
                        .field("from", &before)
                        .field("to", after)
                        .field("latest", latest.as_deref().unwrap_or("unknown"))
                        .field("changed", update_succeeded.to_string())
                        .field("retry_at_ms", now.saturating_add(retry_delay).to_string())
                        .detail(detail),
                );
                if update_succeeded {
                    host_state_mut(state, host).update_failures = 0;
                    store
                        .save(state)
                        .map_err(|_| ControllerError::Persistence)?;
                } else {
                    let timed_out = run.process.timed_out
                        || envelope
                            .as_ref()
                            .and_then(|envelope| envelope.fields.get("timedOut"))
                            .and_then(serde_json::Value::as_bool)
                            == Some(true);
                    let exit_code = envelope
                        .as_ref()
                        .and_then(|envelope| envelope.fields.get("exitCode"))
                        .and_then(serde_json::Value::as_i64)
                        .and_then(|code| i32::try_from(code).ok())
                        .or(run.process.code);
                    let kind = if timed_out {
                        UpdateFailureKind::TimedOut
                    } else if response_ok {
                        UpdateFailureKind::InstalledVersionBehind
                    } else {
                        UpdateFailureKind::NonZeroExit
                    };
                    alert_update_failure(
                        runtime,
                        host,
                        &before,
                        latest.as_deref().unwrap_or("unknown"),
                        after,
                        UpdateFailure { kind, exit_code },
                        retry_delay,
                        now,
                        cooldown,
                        log,
                        notifications_sent,
                        notifications_suppressed,
                    )
                    .await;
                }
            }
            Err(_) => {
                let retry_delay = update_retry_delay_ms(reserved_failures);
                log.push(
                    CycleEvent::new("host-update")
                        .host(host.as_str())
                        .result("update-failed")
                        .field("retry_at_ms", now.saturating_add(retry_delay).to_string())
                        .detail("update helper was unavailable"),
                );
                alert_update_failure(
                    runtime,
                    host,
                    &before,
                    latest.as_deref().unwrap_or("unknown"),
                    "unknown",
                    UpdateFailure {
                        kind: UpdateFailureKind::HelperUnavailable,
                        exit_code: None,
                    },
                    retry_delay,
                    now,
                    cooldown,
                    log,
                    notifications_sent,
                    notifications_suppressed,
                )
                .await;
            }
        }
    }
    // A failed update never cascades into a daemon restart. UpdateReload first
    // has to prove that the new CLI landed before its probe can request reload.
    let mut reload = matches!(action.kind, HostUpdateKind::Reload);
    if update_succeeded || reload {
        let probe = runtime
            .run_helper(
                crate::host::ExecutionTarget::Remote(host),
                HelperInvocation::Probe,
                None,
                Duration::from_millis(crate::host::PROCESS_DEADLINE_MS),
            )
            .await;
        let report = probe
            .ok()
            .map(|run| model::observe_probe(run).observation)
            .and_then(|obs| {
                if obs.status == ProbeStatus::Ok {
                    obs.report
                } else {
                    None
                }
            });
        reload = report.as_ref().is_some_and(|report| {
            serves_stale_version(
                managed_version(Some(report)),
                report.app_server_version.as_deref(),
            )
        });
        log.push(
            CycleEvent::new("host-update")
                .host(host.as_str())
                .result("reload-checked")
                .field(
                    "managedCodexVersion",
                    report
                        .as_ref()
                        .and_then(|report| managed_version(Some(report)))
                        .unwrap_or("unknown"),
                )
                .field(
                    "appServerVersion",
                    report
                        .as_ref()
                        .and_then(|report| report.app_server_version.as_deref())
                        .unwrap_or("unknown"),
                )
                .field("reload", reload.to_string()),
        );
    }
    if !reload {
        return Ok(());
    }
    let restart = runtime
        .run_helper(
            crate::host::ExecutionTarget::Remote(host),
            HelperInvocation::RestartDaemon,
            None,
            RESTART_DEADLINE,
        )
        .await;
    let (result, detail) = match restart {
        Ok(run) if model::response_ok_true(&run, crate::verb::Verb::RestartDaemon) => (
            "reloaded",
            "idle gate permitted the managed-package reload".to_owned(),
        ),
        Ok(run) => (
            "reload-declined",
            model::envelope_of(&run)
                .and_then(|envelope| envelope.detail)
                .map(|detail| fixed_update_detail(&detail))
                .unwrap_or_else(|| "helper declined the restart".to_owned()),
        ),
        Err(_) => (
            "reload-declined",
            "restart helper was unavailable".to_owned(),
        ),
    };
    log.push(
        CycleEvent::new("host-update")
            .host(host.as_str())
            .result(result)
            .detail(detail),
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn alert_update_failure<R: RuntimePort>(
    runtime: &mut R,
    host: HostId,
    before: &str,
    latest: &str,
    after: &str,
    failure: UpdateFailure,
    retry_delay_ms: i64,
    now_ms: i64,
    cooldown: Option<&NotificationCooldown>,
    log: &mut CycleLog,
    notifications_sent: &mut u32,
    notifications_suppressed: &mut u32,
) {
    let Some(cooldown) = cooldown else {
        log.push(
            CycleEvent::new("host-update-alert")
                .host(host.as_str())
                .result("ledger-unavailable"),
        );
        return;
    };
    let request = build_update_failure_alert(
        host.as_str(),
        before,
        latest,
        after,
        failure,
        retry_delay_ms,
    );
    match deliver_notification(runtime, cooldown, request, now_ms).await {
        Ok(NotificationResult::Sent) => {
            *notifications_sent = notifications_sent.saturating_add(1);
            log.push(
                CycleEvent::new("host-update-alert")
                    .host(host.as_str())
                    .result("sent"),
            );
        }
        Ok(NotificationResult::Cooldown) => {
            *notifications_suppressed = notifications_suppressed.saturating_add(1);
            log.push(
                CycleEvent::new("host-update-alert")
                    .host(host.as_str())
                    .result("cooldown"),
            );
        }
        Ok(NotificationResult::Failed) | Err(_) => {
            log.push(
                CycleEvent::new("host-update-alert")
                    .host(host.as_str())
                    .result("failed"),
            );
        }
    }
}

fn managed_version(report: Option<&crate::protocol::ProbeReport>) -> Option<&str> {
    report
        .and_then(|report| report.managed_codex_version.as_ref())
        .and_then(|value| value.as_deref())
}

fn fixed_update_detail(detail: &str) -> String {
    if detail.len() <= 120 {
        detail.to_owned()
    } else {
        "helper reported a bounded detail".to_owned()
    }
}

fn host_state(state: &WatchdogState, host: HostId) -> &crate::state::HostState {
    match host {
        HostId::Vps => &state.hosts.vps,
        HostId::Mac => &state.hosts.mac,
    }
}

pub(crate) fn host_state_mut(
    state: &mut WatchdogState,
    host: HostId,
) -> &mut crate::state::HostState {
    match host {
        HostId::Vps => &mut state.hosts.vps,
        HostId::Mac => &mut state.hosts.mac,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts<'a>(
        latest: Option<&'a str>,
        cli: Option<&'a str>,
        managed: Option<&'a str>,
        app: Option<&'a str>,
        last: Option<i64>,
    ) -> HostUpdateFacts<'a> {
        HostUpdateFacts {
            reachable: true,
            latest,
            cli_version: cli,
            app_server_version: app,
            managed_codex_version: managed,
            last_update_ms: last,
            update_failures: 0,
            now_ms: 1_000_000,
        }
    }

    #[test]
    fn update_plan_keeps_current_hosts_quiet_and_combines_both_faults() {
        assert_eq!(
            plan_host_update(&facts(
                Some("0.163.0"),
                Some("0.163.0"),
                None,
                Some("0.163.0"),
                None
            ))
            .kind,
            HostUpdateKind::None
        );
        assert_eq!(
            plan_host_update(&facts(
                Some("0.164.0"),
                Some("0.163.0"),
                None,
                Some("0.163.0"),
                None
            )),
            HostUpdateAction {
                kind: HostUpdateKind::Update,
                reason: "behind"
            }
        );
        assert_eq!(
            plan_host_update(&facts(
                Some("0.163.0"),
                Some("0.163.0"),
                Some("0.164.0"),
                Some("0.163.0"),
                None
            )),
            HostUpdateAction {
                kind: HostUpdateKind::Reload,
                reason: "serving-older-release"
            }
        );
        assert_eq!(
            plan_host_update(&facts(
                Some("0.164.0"),
                Some("0.163.0"),
                Some("0.164.0"),
                Some("0.163.0"),
                None
            )),
            HostUpdateAction {
                kind: HostUpdateKind::UpdateReload,
                reason: "behind-and-serving-older"
            }
        );
        assert_eq!(
            plan_host_update(&facts(
                Some("0.164.0"),
                Some("0.163.0"),
                None,
                Some("0.163.0"),
                Some(999_000)
            ))
            .reason,
            "cooldown"
        );
    }

    #[test]
    fn release_location_and_stable_version_guards_match_the_deployed_contract() {
        assert_eq!(
            stable_version_from_release_location(Some(
                "https://github.com/openai/codex/releases/tag/0.163.0"
            )),
            Some("0.163.0".to_owned())
        );
        assert_eq!(
            stable_version_from_release_location(Some(
                "https://github.com/openai/codex/releases/tag/0.164.0-alpha.1"
            )),
            None
        );
        assert_eq!(
            stable_version_from_release_location(Some("https://example.test/")),
            None
        );
        assert!(serves_stale_version(Some("0.164.0"), Some("0.163.0")));
        assert!(!serves_stale_version(
            Some("0.164.0-alpha.1"),
            Some("0.163.0")
        ));
        assert!(!serves_stale_version(None, Some("0.163.0")));
    }

    #[test]
    fn failed_updates_back_off_and_only_count_when_the_cli_reaches_the_release() {
        assert_eq!(update_retry_delay_ms(0), UPDATE_COOLDOWN_MS);
        assert_eq!(update_retry_delay_ms(1), 5 * 60_000);
        assert_eq!(update_retry_delay_ms(2), 10 * 60_000);
        assert_eq!(update_retry_delay_ms(3), 20 * 60_000);
        assert_eq!(update_retry_delay_ms(4), 40 * 60_000);
        assert_eq!(update_retry_delay_ms(5), UPDATE_COOLDOWN_MS);
        assert_eq!(update_retry_delay_ms(u32::MAX), UPDATE_COOLDOWN_MS);

        let mut failed = facts(
            Some("0.164.0"),
            Some("0.163.0"),
            None,
            Some("0.163.0"),
            Some(1_000_000 - 5 * 60_000 + 1),
        );
        failed.update_failures = 1;
        assert_eq!(plan_host_update(&failed).reason, "retry-backoff");
        failed.last_update_ms = Some(1_000_000 - 5 * 60_000);
        assert_eq!(plan_host_update(&failed).kind, HostUpdateKind::Update);

        assert!(installed_reaches_release(Some("0.164.0"), Some("0.164.0")));
        assert!(installed_reaches_release(Some("0.165.0"), Some("0.164.0")));
        assert!(!installed_reaches_release(Some("0.163.0"), Some("0.164.0")));
        assert!(!installed_reaches_release(None, Some("0.164.0")));
    }
}
