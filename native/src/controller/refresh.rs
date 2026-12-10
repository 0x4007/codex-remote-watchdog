//! One most-overdue proactive refresh per cycle.
//!
//! Only a native refresh owner is asked. The 20-hour helper freshness window and
//! the 24-hour controller attempt window remain in force, a failed attempt still
//! consumes its window, and a timeout with a valid same-account fallback is
//! uncertainty rather than a login diagnosis.

use super::alerts::{CredentialFailure, CredentialFailureKind, SILENT_CREDENTIAL_PROFILES};
use super::model::{self, Observation, ProfileAuthMode};
use super::{ControllerError, ControllerStatePort, CycleLog};
use crate::controller::CycleEvent;
use crate::host::{
    ExecutionTarget, HostId, ProfileId, REFRESH_ATTEMPT_INTERVAL_MS, SSH_DEADLINE_MS,
};
use crate::protocol::ValidationClass;
use crate::runtime::{Clock, RuntimePort};
use crate::state::WatchdogState;
use crate::verb::HelperInvocation;
use std::collections::HashMap;
use std::time::Duration;

struct Pick {
    target: ExecutionTarget,
    profile: ProfileId,
    account_id_hash: Option<String>,
    last: i64,
    expired_access: bool,
    before_sha: Option<String>,
}

pub(crate) async fn attempt_proactive_refresh<S, R, C>(
    store: &S,
    observations: &mut HashMap<ExecutionTarget, Observation>,
    state: &mut WatchdogState,
    runtime: &mut R,
    clock: &C,
    log: &mut CycleLog,
) -> Result<Vec<CredentialFailure>, ControllerError>
where
    S: ControllerStatePort,
    R: RuntimePort,
    C: Clock,
{
    let now = clock.wall_ms();
    let mut pick: Option<Pick> = None;
    for target in [
        ExecutionTarget::Remote(HostId::Vps),
        ExecutionTarget::Remote(HostId::Mac),
        ExecutionTarget::LocalPi,
    ] {
        let Some(observation) = observations.get(&target) else {
            continue;
        };
        if observation.credential_policy.as_deref() != Some("host-local") {
            continue;
        }
        let runnable = target == ExecutionTarget::LocalPi
            || observation
                .verbs
                .as_ref()
                .is_some_and(|verbs| verbs.iter().any(|verb| verb == "refresh-profile"));
        if !runnable {
            continue;
        }
        for summary in &observation.profiles {
            if summary.auth_mode == Some(ProfileAuthMode::ChatgptAuthTokens)
                || !summary.has_refresh_token
                || SILENT_CREDENTIAL_PROFILES.contains(&summary.profile)
                || !summary.exists
            {
                continue;
            }
            let validation = observation.validation(summary.profile);
            let expires_ms = summary.access_expires_ms;
            let expired_access = validation.map(|verdict| verdict.class)
                == Some(ValidationClass::Invalid)
                && validation.and_then(|verdict| verdict.http_status) == Some(401)
                && expires_ms.is_some_and(|expires| expires > 0 && expires <= now)
                && summary
                    .account_id_hash
                    .as_deref()
                    .is_some_and(|account| !account.is_empty())
                && summary.sha256.as_deref().is_some_and(|sha| !sha.is_empty());
            if let Some(pinned) = state.pins.get(summary.profile.as_str()) {
                if summary.account_id_hash.as_deref() != Some(pinned.as_str()) {
                    continue;
                }
            }
            if validation.map(|verdict| verdict.class) != Some(ValidationClass::Valid)
                && !expired_access
            {
                continue;
            }
            let key = format!("{}:{}", target.as_str(), summary.profile.as_str());
            let last = state.refresh_attempts.get(&key).copied().unwrap_or(0);
            if last != 0 && now - last < REFRESH_ATTEMPT_INTERVAL_MS {
                continue;
            }
            if pick.as_ref().is_none_or(|current| last < current.last) {
                pick = Some(Pick {
                    target,
                    profile: summary.profile,
                    account_id_hash: summary.account_id_hash.clone(),
                    last,
                    expired_access,
                    before_sha: summary.sha256.clone(),
                });
            }
        }
    }
    let Some(pick) = pick else {
        return Ok(Vec::new());
    };
    let attempt_key = format!("{}:{}", pick.target.as_str(), pick.profile.as_str());
    state.refresh_attempts.insert(attempt_key, now);
    // Reserve the selected native owner before any refresh helper request.
    store
        .save(state)
        .map_err(|_| ControllerError::Persistence)?;
    let run = runtime
        .run_helper(
            pick.target,
            HelperInvocation::RefreshProfile {
                profile: pick.profile,
            },
            None,
            Duration::from_millis(SSH_DEADLINE_MS),
        )
        .await;
    let (timed_out, facts, success) = match &run {
        Ok(run) => (
            run.process.timed_out,
            model::parse_refresh_facts(run),
            model::response_ok(run, crate::verb::Verb::RefreshProfile),
        ),
        Err(_) => (
            false,
            model::RefreshFacts {
                result: None,
                mode: None,
                detail: None,
            },
            false,
        ),
    };
    log.push(
        CycleEvent::new("refresh-profile")
            .host(pick.target.as_str())
            .field("profile", pick.profile.as_str())
            .result(
                facts
                    .result
                    .as_deref()
                    .unwrap_or(if success { "unknown" } else { "unknown" }),
            )
            .field("mode", facts.mode.as_deref().unwrap_or("unknown"))
            .detail(if timed_out {
                "helper timed out".to_owned()
            } else {
                facts.detail.clone().unwrap_or_default()
            }),
    );
    let mut failure_detail = facts.detail.clone();
    if success && matches!(facts.result.as_deref(), Some("rotated" | "fresh")) {
        if !pick.expired_access {
            return Ok(Vec::new());
        }
        let inspection = inspect_target(runtime, pick.target).await;
        if let Some(next) = inspection.as_ref().and_then(|profiles| {
            profiles
                .iter()
                .find(|entry| entry.profile == pick.profile)
                .cloned()
        }) {
            if next.exists
                && next.has_refresh_token
                && next.sha256 != pick.before_sha
                && next.account_id_hash == pick.account_id_hash
            {
                let verdict = validate_target(runtime, pick.target, pick.profile).await;
                let confirmed = inspect_target(runtime, pick.target).await;
                let current = confirmed.as_ref().and_then(|profiles| {
                    profiles
                        .iter()
                        .find(|entry| entry.profile == pick.profile)
                        .cloned()
                });
                if verdict.class == ValidationClass::Valid
                    && current.as_ref().and_then(|entry| entry.sha256.clone()) == next.sha256
                    && current
                        .as_ref()
                        .and_then(|entry| entry.account_id_hash.clone())
                        == pick.account_id_hash
                {
                    if let (Some(destination), Some(current)) =
                        (observations.get_mut(&pick.target), current)
                    {
                        if let Some(existing) = destination
                            .profiles
                            .iter_mut()
                            .find(|entry| entry.profile == pick.profile)
                        {
                            *existing = current;
                        }
                        destination.validations.insert(pick.profile, verdict);
                    }
                    return Ok(Vec::new());
                }
            }
        }
        failure_detail =
            Some("refreshed local generation or access validity was not proven".to_owned());
    }
    let fallback = observations.iter().any(|(target, observation)| {
        *target != pick.target
            && observation.profiles.iter().any(|summary| {
                summary.profile == pick.profile
                    && summary.account_id_hash == pick.account_id_hash
                    && summary.has_refresh_token
                    && summary
                        .access_expires_ms
                        .is_some_and(|expires| expires > now)
                    && observation
                        .validation(pick.profile)
                        .map(|verdict| verdict.class)
                        == Some(ValidationClass::Valid)
            })
    });
    if timed_out
        && facts.result.is_none()
        && fallback
        && observations
            .get(&pick.target)
            .and_then(|observation| observation.validation(pick.profile))
            .map(|verdict| verdict.class)
            == Some(ValidationClass::Valid)
    {
        log.push(
            CycleEvent::new("refresh-profile")
                .host(pick.target.as_str())
                .field("profile", pick.profile.as_str())
                .result("unknown")
                .detail("refresh timed out; a valid same-account owner remains")
                .field("fallback", "valid"),
        );
        return Ok(Vec::new());
    }
    let deferred = facts.result.as_deref() == Some("deferred");
    let kind = if (deferred || facts.result.is_none())
        && observations
            .get(&pick.target)
            .and_then(|observation| observation.validation(pick.profile))
            .map(|verdict| verdict.class)
            == Some(ValidationClass::Valid)
    {
        Some(CredentialFailureKind::RefreshUnverified)
    } else {
        None
    };
    if deferred
        && run.as_ref().is_ok_and(model::process_success)
        && kind == Some(CredentialFailureKind::RefreshUnverified)
        && failure_detail.as_deref()
            == Some("dormant owner refresh deferred: generation-bound shutdown unavailable")
    {
        log.push(
            CycleEvent::new("refresh-profile")
                .host(pick.target.as_str())
                .field("profile", pick.profile.as_str())
                .result("deferred")
                .field("outcome", "refresh_unverified_not_actionable")
                .detail(failure_detail.as_deref().unwrap()),
        );
        return Ok(Vec::new());
    }
    Ok(vec![CredentialFailure {
        target: pick.target,
        profile: pick.profile,
        account_id_hash: pick.account_id_hash,
        reason: format!(
            "proactive refresh {}: {}",
            if deferred { "deferred" } else { "failed" },
            if timed_out {
                "the refresh attempt timed out".to_owned()
            } else {
                failure_detail
                    .unwrap_or_else(|| "no new credential generation was stored".to_owned())
            }
        ),
        kind,
    }])
}

async fn inspect_target<R: RuntimePort>(
    runtime: &mut R,
    target: ExecutionTarget,
) -> Option<Vec<super::model::ProfileSummary>> {
    let run = runtime
        .run_helper(
            target,
            HelperInvocation::Inspect,
            None,
            Duration::from_millis(SSH_DEADLINE_MS),
        )
        .await
        .ok()?;
    if !model::response_ok(&run, crate::verb::Verb::Inspect) {
        return None;
    }
    Some(model::inspect_profiles(&run))
}

async fn validate_target<R: RuntimePort>(
    runtime: &mut R,
    target: ExecutionTarget,
    profile: ProfileId,
) -> super::model::ValidationVerdict {
    let run = runtime
        .run_helper(
            target,
            HelperInvocation::Validate { profile },
            None,
            Duration::from_millis(crate::host::VALIDATE_DEADLINE_MS),
        )
        .await;
    match run {
        Ok(run) if model::response_ok(&run, crate::verb::Verb::Validate) => {
            model::envelope_of(&run)
                .map(|envelope| model::parse_validation_result(&envelope))
                .unwrap_or_else(|| {
                    super::model::ValidationVerdict::unknown("validation unreadable")
                })
        }
        Ok(run) if run.process.timed_out => {
            super::model::ValidationVerdict::unknown("validation timed out")
        }
        _ => super::model::ValidationVerdict::unknown("validation unreadable"),
    }
}
