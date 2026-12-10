//! Host-local credential diagnosis and successful-delivery alerting.

use super::model::Observation;
use super::CycleLog;
use crate::controller::CycleEvent;
use crate::host::{ExecutionTarget, ProfileId};
use crate::notifications::{
    build_credential_alert, deliver_notification, CredentialAlertKind, NotificationCooldown,
    NotificationResult,
};
use crate::protocol::ValidationClass;
use crate::runtime::{Clock, RuntimePort};
use crate::state::{WatchdogState, REPAIR_ATTEMPT_COOLDOWN_MS};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub(crate) const SILENT_CREDENTIAL_PROFILES: [ProfileId; 1] = [ProfileId::Pavlovcik];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CredentialFailureKind {
    RefreshUnverified,
    SharingUnverified,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CredentialFailure {
    pub target: ExecutionTarget,
    pub profile: ProfileId,
    pub account_id_hash: Option<String>,
    pub reason: String,
    pub kind: Option<CredentialFailureKind>,
}

struct FailureGroup {
    profiles: Vec<String>,
    account_id_hash: Option<String>,
    reason: String,
    kind: Option<CredentialFailureKind>,
}

pub(crate) fn credential_alert_key(
    profile: ProfileId,
    account_id_hash: Option<&str>,
    target: ExecutionTarget,
) -> String {
    let identity = account_id_hash
        .map(str::to_owned)
        .unwrap_or_else(|| format!("profile:{}", profile.as_str()));
    format!("{}:{identity}", target.as_str())
}

pub(crate) async fn report_host_local_credentials<R, C>(
    runtime: &mut R,
    clock: &C,
    state: &mut WatchdogState,
    observations: &HashMap<ExecutionTarget, Observation>,
    extra_failures: Vec<CredentialFailure>,
    cooldown: Option<&NotificationCooldown>,
    log: &mut CycleLog,
    notifications_sent: &mut u32,
    notifications_suppressed: &mut u32,
) where
    R: RuntimePort,
    C: Clock,
{
    let mut failures = extra_failures;
    let mut recovered = BTreeSet::new();
    for (target, observation) in observations {
        for summary in &observation.profiles {
            if SILENT_CREDENTIAL_PROFILES.contains(&summary.profile) {
                continue;
            }
            let validation = observation.validation(summary.profile);
            let account = summary.account_id_hash.clone();
            let pinned = state.pins.get(summary.profile.as_str()).cloned();
            let identity_mismatch =
                pinned.is_some() && account.is_some() && pinned.as_deref() != account.as_deref();
            let reason = if identity_mismatch {
                "host-local credential differs from the pinned account identity"
            } else if !summary.exists {
                "host-local credential is missing; authorize this host separately"
            } else {
                "host-local access credential is invalid or expired; authorize this host separately"
            };
            let configured = account.is_some() || pinned.is_some();
            let invalid = configured
                && (identity_mismatch
                    || validation.map(|verdict| verdict.class) == Some(ValidationClass::Invalid)
                    || !summary.exists);
            if invalid
                && !failures.iter().any(|failure| {
                    failure.target == *target
                        && failure.profile == summary.profile
                        && failure.account_id_hash == account
                })
            {
                failures.push(CredentialFailure {
                    target: *target,
                    profile: summary.profile,
                    account_id_hash: account.clone(),
                    reason: reason.to_owned(),
                    kind: None,
                });
            } else if validation.map(|verdict| verdict.class) == Some(ValidationClass::Valid) {
                recovered.insert(credential_alert_key(
                    summary.profile,
                    account.as_deref(),
                    *target,
                ));
                recovered.insert(credential_alert_key(summary.profile, None, *target));
            }
            log.push(
                CycleEvent::new(if invalid {
                    "needs_login"
                } else {
                    "host-local-credential"
                })
                .host(target.as_str())
                .field("profile", summary.profile.as_str())
                .field(
                    "validation",
                    validation
                        .map(|verdict| validation_text(verdict.class))
                        .unwrap_or("unknown"),
                )
                .field(
                    "reason",
                    if invalid {
                        reason
                    } else {
                        "independent host-local generation; refresh validity is not proven by usage"
                    },
                ),
            );
        }
        for lineage in &observation.pool_lineage {
            if SILENT_CREDENTIAL_PROFILES.contains(&lineage.profile) {
                continue;
            }
            let summary = observation.profile(lineage.profile);
            failures.push(CredentialFailure {
                target: *target,
                profile: lineage.profile,
                account_id_hash: summary.and_then(|summary| summary.account_id_hash.clone()),
                reason: format!(
                    "gateway pool slot {} shares this host's {} refresh lineage without a native-owner binding",
                    lineage.slot,
                    lineage.profile.as_str()
                ),
                kind: None,
            });
        }
    }
    alert_credential_failures(
        runtime,
        clock,
        state,
        &failures,
        &recovered,
        cooldown,
        log,
        notifications_sent,
        notifications_suppressed,
    )
    .await;
}

async fn alert_credential_failures<R, C>(
    runtime: &mut R,
    clock: &C,
    state: &mut WatchdogState,
    failures: &[CredentialFailure],
    recovered: &BTreeSet<String>,
    cooldown: Option<&NotificationCooldown>,
    log: &mut CycleLog,
    notifications_sent: &mut u32,
    notifications_suppressed: &mut u32,
) where
    R: RuntimePort,
    C: Clock,
{
    let mut migrated = false;
    if let Some(cooldown) = cooldown {
        let seed: BTreeMap<String, i64> = state
            .credential_alerts
            .iter()
            .map(|(key, at)| (format!("credential:{key}"), *at))
            .collect();
        match cooldown.seed(&seed) {
            Ok(()) => migrated = true,
            Err(_) => log.push(
                CycleEvent::new("notification-state")
                    .result("migration_failed")
                    .detail("legacy credential receipts could not be seeded"),
            ),
        }
    }
    let failing: BTreeSet<String> = failures
        .iter()
        .map(|failure| {
            credential_alert_key(
                failure.profile,
                failure.account_id_hash.as_deref(),
                failure.target,
            )
        })
        .collect();
    if migrated {
        let keys: Vec<String> = state.credential_alerts.keys().cloned().collect();
        for key in keys {
            if recovered.contains(&key) && !failing.contains(&key) {
                state.credential_alerts.remove(&key);
            }
        }
    }
    if failures.is_empty() {
        return;
    }
    let mut groups: BTreeMap<String, FailureGroup> = BTreeMap::new();
    for failure in failures {
        let key = credential_alert_key(
            failure.profile,
            failure.account_id_hash.as_deref(),
            failure.target,
        );
        let group = groups.entry(key).or_insert_with(|| FailureGroup {
            profiles: Vec::new(),
            account_id_hash: failure.account_id_hash.clone(),
            reason: failure.reason.clone(),
            kind: failure.kind,
        });
        if failure.kind.is_none() {
            group.kind = None;
            group.reason = failure.reason.clone();
        }
        group.profiles.push(format!(
            "{}/{}",
            failure.target.as_str(),
            failure.profile.as_str()
        ));
    }
    let repair_note = state
        .repair_agent
        .as_ref()
        .map(|agent| {
            format!(
                "Automated repairs were already attempted (last escalation outcome: {}); no repair verb can mint a login.",
                agent.outcome
            )
        });
    let now = clock.wall_ms();
    for (key, group) in groups {
        let mut profiles = group.profiles.clone();
        profiles.sort();
        let profiles = profiles.join(",");
        if state
            .credential_alerts
            .get(&key)
            .is_some_and(|last| now - *last < REPAIR_ATTEMPT_COOLDOWN_MS)
        {
            log.push(
                CycleEvent::new("credential-alert")
                    .result("cooldown")
                    .field("profiles", &profiles),
            );
            continue;
        }
        let Some(cooldown) = cooldown else {
            log.push(
                CycleEvent::new("credential-alert")
                    .result("ledger-unavailable")
                    .field("profiles", &profiles),
            );
            continue;
        };
        let request = build_credential_alert(
            &group.profiles,
            group.account_id_hash.as_deref(),
            &group.reason,
            repair_note.as_deref(),
            group.kind.map(|kind| match kind {
                CredentialFailureKind::RefreshUnverified => CredentialAlertKind::RefreshUnverified,
                CredentialFailureKind::SharingUnverified => CredentialAlertKind::SharingUnverified,
            }),
        );
        let outcome = deliver_notification(runtime, cooldown, request, now).await;
        match outcome {
            Ok(NotificationResult::Sent) => {
                *notifications_sent += 1;
                state.credential_alerts.insert(key.clone(), now);
                log.push(
                    CycleEvent::new("credential-alert")
                        .result("sent")
                        .field("profiles", &profiles)
                        .field("fingerprint", fingerprint(&key)),
                );
            }
            Ok(NotificationResult::Cooldown) => {
                *notifications_suppressed += 1;
                log.push(
                    CycleEvent::new("credential-alert")
                        .result("cooldown")
                        .field("profiles", &profiles)
                        .field("fingerprint", fingerprint(&key)),
                );
            }
            Ok(NotificationResult::Failed) | Err(_) => {
                log.push(
                    CycleEvent::new("credential-alert")
                        .result("failed")
                        .field("profiles", &profiles)
                        .field("fingerprint", fingerprint(&key)),
                );
            }
        }
    }
}

fn validation_text(class: ValidationClass) -> &'static str {
    match class {
        ValidationClass::Valid => "valid",
        ValidationClass::Invalid => "invalid",
        ValidationClass::Unknown => "unknown",
    }
}

pub(crate) fn fingerprint(value: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(value.as_bytes());
    digest[..4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
