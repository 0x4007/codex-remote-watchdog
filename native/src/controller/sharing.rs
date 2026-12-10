//! Deterministic access-only sharing and independent pool reconciliation.
//!
//! A successful share is a receipt of its own. Pool repair runs afterwards and
//! any refusal, timeout, malformed reply or runtime error is recorded as pool
//! uncertainty; it never relabels or rolls back the successful share. Native
//! refreshable destinations are never replaced.

use super::model::{self, Observation, ProfileAuthMode, ProfileSummary, ValidationVerdict};
use super::CycleLog;
use crate::controller::CycleEvent;
use crate::credentials::{
    access_identity, account_hash, auth_bytes, sha256_hex, shared_profile, user_hash,
    AccessBinding, AccessEnvelope, AccessOperation, AccessOwnerHost, ExternalAuth, ACCESS_SHARING,
};
use crate::host::{ExecutionTarget, HostId, ProfileId, SSH_DEADLINE_MS};
use crate::protocol::ValidationClass;
use crate::runtime::{Clock, RuntimePort};
use crate::state::{SharingReceipt, WatchdogState};
use crate::verb::HelperInvocation;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

const FRESH_WINDOW_MS: i64 = 24 * 60 * 60_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShareFailure {
    pub target: ExecutionTarget,
    pub profile: ProfileId,
    pub account_id_hash: Option<String>,
    pub reason: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ShareReport {
    pub failures: Vec<ShareFailure>,
    pub applied: u32,
    pub pool_failures: u32,
}

struct Candidate {
    target: ExecutionTarget,
    summary: ProfileSummary,
    established: bool,
    fresh: bool,
}

struct ShareApplied {
    profile: ProfileSummary,
    verdict: ValidationVerdict,
}

pub(crate) async fn maintain_shared_access<R, C>(
    state: &mut WatchdogState,
    observations: &mut HashMap<ExecutionTarget, Observation>,
    runtime: &mut R,
    clock: &C,
    log: &mut CycleLog,
) -> ShareReport
where
    R: RuntimePort,
    C: Clock,
{
    let mut report = ShareReport::default();
    remember_owners(state, observations);
    let now = clock.wall_ms();
    for host in [HostId::Vps, HostId::Mac] {
        let target = ExecutionTarget::Remote(host);
        let (sharing_enabled, profiles) = match observations.get(&target) {
            Some(destination) => (
                destination.access_sharing.as_deref() == Some(ACCESS_SHARING),
                destination.profiles.clone(),
            ),
            None => continue,
        };
        if !sharing_enabled {
            continue;
        }
        for profile in [ProfileId::Primary] {
            let Some(destination_profile) = profiles
                .iter()
                .find(|entry| entry.profile == profile)
                .cloned()
            else {
                continue;
            };
            let key = format!("{}:{}", host.as_str(), profile.as_str());
            if owner_claimed(state, host, profile) {
                continue;
            }
            if destination_profile.exists
                && destination_profile.auth_mode != Some(ProfileAuthMode::ChatgptAuthTokens)
            {
                continue;
            }
            let established = destination_profile.access_owner.clone().or_else(|| {
                state
                    .access_owners
                    .as_ref()
                    .and_then(|owners| owners.get(&key))
                    .cloned()
            });
            let candidates = candidates_for(
                state,
                observations,
                target,
                profile,
                &destination_profile,
                established.as_ref(),
                now,
            );
            let Some(selected) = select_candidate(candidates) else {
                continue;
            };
            let binding = AccessBinding {
                owner_host: owner_host(selected.target),
                owner_profile: shared_profile(profile).expect("shared profile"),
                source_sha256: selected
                    .summary
                    .sha256
                    .clone()
                    .expect("validated source sha"),
                leaf_sha256: selected
                    .summary
                    .leaf_sha256
                    .clone()
                    .expect("validated leaf"),
                account_id_hash: selected
                    .summary
                    .account_id_hash
                    .clone()
                    .expect("validated account"),
                user_id_hash: selected
                    .summary
                    .user_id_hash
                    .clone()
                    .expect("validated user"),
                extra: Default::default(),
            };
            let exported = export_owner(runtime, selected.target, profile, &binding).await;
            let applied = match exported {
                Ok(auth) => {
                    apply_share(
                        runtime,
                        target,
                        profile,
                        &binding,
                        auth,
                        destination_profile.sha256.clone(),
                    )
                    .await
                }
                Err(_) => Err(()),
            };
            match applied {
                Ok(share) => {
                    report.applied += 1;
                    update_destination(observations, target, share.profile.clone(), share.verdict);
                    state
                        .access_owners
                        .get_or_insert_with(BTreeMap::new)
                        .insert(key.clone(), binding.clone());
                    let mut receipt = SharingReceipt {
                        share_outcome: "applied".to_owned(),
                        share_ms: now,
                        owner: Some(format!("{}:{}", selected.target.as_str(), profile.as_str())),
                        pool_outcome: None,
                        pool_ms: None,
                        pool_reason: None,
                        extra: Default::default(),
                    };
                    log.push(
                        CycleEvent::new("shared-access")
                            .host(host.as_str())
                            .field("profile", profile.as_str())
                            .field("owner", selected.target.as_str())
                            .result("applied"),
                    );
                    let pool_needed = observations
                        .get(&target)
                        .and_then(|observation| observation.pool.as_ref())
                        .is_some_and(|pool| pool.state != super::model::PoolState::Unknown);
                    if pool_needed {
                        let before = observations
                            .get(&target)
                            .and_then(|observation| observation.pool.as_ref())
                            .map(|pool| pool.state.as_str())
                            .unwrap_or("unknown");
                        let pool = reconcile_pool(runtime, target, &binding).await;
                        let (outcome, reason, after) = match pool {
                            Ok((true, after)) => {
                                ("applied", "external_only_reconciliation_verified", after)
                            }
                            Ok((false, after)) => {
                                let reason = match &after {
                                    Some(pool) if pool.state != super::model::PoolState::Ok => {
                                        "pool_health_unverified"
                                    }
                                    _ => "helper_result_unverified",
                                };
                                ("deferred", reason, after)
                            }
                            Err(reason) => ("deferred", reason, None),
                        };
                        if outcome == "deferred" {
                            report.pool_failures += 1;
                        }
                        if let Some(pool) = after {
                            if let Some(destination) = observations.get_mut(&target) {
                                destination.pool = Some(pool);
                            }
                        }
                        receipt.pool_outcome = Some(outcome.to_owned());
                        receipt.pool_ms = Some(clock.wall_ms());
                        receipt.pool_reason = Some(reason.to_owned());
                        log.push(
                            CycleEvent::new("shared-access-pool")
                                .host(host.as_str())
                                .field("profile", profile.as_str())
                                .result(outcome)
                                .field("before", before)
                                .field(
                                    "after",
                                    observations
                                        .get(&target)
                                        .and_then(|observation| observation.pool.as_ref())
                                        .map(|pool| pool.state.as_str())
                                        .unwrap_or("unknown"),
                                )
                                .field("reason", reason),
                        );
                    }
                    state
                        .sharing_receipts
                        .get_or_insert_with(BTreeMap::new)
                        .insert(key, receipt);
                }
                Err(()) => {
                    log.push(
                        CycleEvent::new("shared-access")
                            .host(host.as_str())
                            .field("profile", profile.as_str())
                            .result("deferred"),
                    );
                    if observations
                        .get(&target)
                        .and_then(|observation| observation.validation(profile))
                        .is_some_and(|verdict| verdict.class == ValidationClass::Invalid)
                    {
                        report.failures.push(ShareFailure {
                            target,
                            profile,
                            account_id_hash: Some(binding.account_id_hash.clone()),
                            reason: "access-only owner sharing was not verified".to_owned(),
                        });
                    }
                }
            }
        }
    }
    report
}

fn remember_owners(
    state: &mut WatchdogState,
    observations: &HashMap<ExecutionTarget, Observation>,
) {
    for observation in observations.values() {
        for profile in &observation.profiles {
            if let Some(owner) = &profile.access_owner {
                state
                    .access_owners
                    .get_or_insert_with(BTreeMap::new)
                    .insert(
                        format!(
                            "{}:{}",
                            observation.target.as_str(),
                            profile.profile.as_str()
                        ),
                        owner.clone(),
                    );
            }
        }
    }
}

fn owner_claimed(state: &WatchdogState, host: HostId, profile: ProfileId) -> bool {
    state.access_owners.as_ref().is_some_and(|owners| {
        owners.values().any(|owner| {
            owner_matches_target(&owner.owner_host, ExecutionTarget::Remote(host))
                && owner.owner_profile == shared_profile(profile).expect("shared profile")
        })
    })
}

fn candidates_for(
    state: &WatchdogState,
    observations: &HashMap<ExecutionTarget, Observation>,
    destination: ExecutionTarget,
    profile: ProfileId,
    target: &ProfileSummary,
    established: Option<&AccessBinding>,
    now: i64,
) -> Vec<Candidate> {
    let mut candidates = Vec::new();
    for candidate_target in [
        ExecutionTarget::Remote(HostId::Vps),
        ExecutionTarget::LocalPi,
        ExecutionTarget::Remote(HostId::Mac),
    ] {
        if candidate_target == destination {
            continue;
        }
        let Some(observation) = observations.get(&candidate_target) else {
            continue;
        };
        if observation.access_sharing.as_deref() != Some(ACCESS_SHARING) {
            continue;
        }
        let Some(summary) = observation.profile(profile).cloned() else {
            continue;
        };
        if observation.validation(profile).map(|verdict| verdict.class)
            != Some(ValidationClass::Valid)
        {
            continue;
        }
        if summary.auth_mode != Some(ProfileAuthMode::Chatgpt)
            || !summary.has_refresh_token
            || summary.sha256.is_none()
            || summary.leaf_sha256.is_none()
            || summary.user_id_hash.is_none()
            || summary.account_id_hash.is_none()
            || summary
                .access_expires_ms
                .is_none_or(|expires| expires <= now)
        {
            continue;
        }
        let pin = state
            .pins
            .get(profile.as_str())
            .cloned()
            .or_else(|| established.map(|owner| owner.account_id_hash.clone()))
            .or_else(|| target.account_id_hash.clone());
        let Some(pin) = pin else {
            continue;
        };
        if summary.account_id_hash.as_deref() != Some(pin.as_str()) {
            continue;
        }
        if target.exists
            && (target.account_id_hash != summary.account_id_hash
                || target.user_id_hash != summary.user_id_hash)
        {
            continue;
        }
        if let Some(established) = established {
            if !owner_matches_target(&established.owner_host, candidate_target)
                || shared_profile(profile) != Some(established.owner_profile)
                || established.user_id_hash != summary.user_id_hash.clone().unwrap_or_default()
                || established.account_id_hash
                    != summary.account_id_hash.clone().unwrap_or_default()
            {
                continue;
            }
        }
        let is_established = established
            .is_some_and(|owner| owner_matches_target(&owner.owner_host, candidate_target));
        let fresh = summary
            .last_refresh_ms
            .is_some_and(|at| at >= now - FRESH_WINDOW_MS);
        candidates.push(Candidate {
            target: candidate_target,
            summary,
            established: is_established,
            fresh,
        });
    }
    candidates
}

fn select_candidate(mut candidates: Vec<Candidate>) -> Option<Candidate> {
    candidates.sort_by(|left, right| {
        if left.established != right.established {
            if left.established && left.fresh {
                return std::cmp::Ordering::Less;
            }
            if right.established && right.fresh {
                return std::cmp::Ordering::Greater;
            }
        }
        right
            .summary
            .last_refresh_ms
            .unwrap_or(0)
            .cmp(&left.summary.last_refresh_ms.unwrap_or(0))
    });
    candidates.into_iter().next()
}

async fn export_owner<R: RuntimePort>(
    runtime: &mut R,
    owner: ExecutionTarget,
    profile: ProfileId,
    binding: &AccessBinding,
) -> Result<ExternalAuth, ()> {
    let request = envelope_bytes(binding, AccessOperation::Export, None)?;
    let run = runtime
        .run_helper(
            owner,
            HelperInvocation::Export { profile },
            Some(request),
            Duration::from_millis(SSH_DEADLINE_MS),
        )
        .await
        .map_err(|_| ())?;
    if !model::response_ok_true(&run, crate::verb::Verb::Export) {
        return Err(());
    }
    let envelope = model::envelope_of(&run).ok_or(())?;
    if envelope.op.as_deref() != Some("export") {
        return Err(());
    }
    if envelope
        .fields
        .get("profile")
        .and_then(serde_json::Value::as_str)
        != Some(profile.as_str())
        || envelope
            .fields
            .get("sharing")
            .and_then(serde_json::Value::as_str)
            != Some(ACCESS_SHARING)
    {
        return Err(());
    }
    let access_value = envelope.fields.get("access").ok_or(())?;
    let access: AccessEnvelope = serde_json::from_value(access_value.clone()).map_err(|_| ())?;
    if access.sharing != ACCESS_SHARING
        || access.op != AccessOperation::Import
        || access.binding != *binding
        || !access.has_valid_shape(AccessOperation::Import)
    {
        return Err(());
    }
    let auth = access.auth.clone().ok_or(())?;
    let bytes = auth_bytes(&auth).map_err(|_| ())?;
    // The helper already proved this leaf against its source and wall clock.
    // Re-bind its exact bytes and identity to the candidate C selected.
    if sha256_hex(&bytes) != binding.leaf_sha256 {
        return Err(());
    }
    let Some(identity) = access_identity(&bytes) else {
        return Err(());
    };
    if identity.expires_ms <= 0
        || account_hash(&identity.account) != binding.account_id_hash
        || user_hash(&identity.user) != binding.user_id_hash
    {
        return Err(());
    }
    Ok(auth)
}

async fn apply_share<R: RuntimePort>(
    runtime: &mut R,
    destination: ExecutionTarget,
    profile: ProfileId,
    binding: &AccessBinding,
    auth: ExternalAuth,
    current_sha256: Option<String>,
) -> Result<ShareApplied, ()> {
    if current_sha256.as_deref() != Some(binding.leaf_sha256.as_str()) {
        let request = envelope_bytes(binding, AccessOperation::Import, Some(auth.clone()))?;
        let expected = current_sha256.clone();
        let run = runtime
            .run_helper(
                destination,
                HelperInvocation::Import {
                    profile,
                    expected_sha256: expected,
                    account_hash: binding.account_id_hash.clone(),
                },
                Some(request),
                Duration::from_millis(SSH_DEADLINE_MS),
            )
            .await
            .map_err(|_| ())?;
        if !model::response_ok_true(&run, crate::verb::Verb::Import) {
            return Err(());
        }
    }
    let adopt_request = envelope_bytes(binding, AccessOperation::Adopt, Some(auth))?;
    let adopted = runtime
        .run_helper(
            destination,
            HelperInvocation::Adopt,
            Some(adopt_request),
            Duration::from_millis(SSH_DEADLINE_MS),
        )
        .await
        .map_err(|_| ())?;
    if !model::response_ok_true(&adopted, crate::verb::Verb::Adopt) {
        return Err(());
    }
    let next = inspect_profile(runtime, destination, profile).await?;
    let verdict = validate_profile(runtime, destination, profile).await;
    let current = inspect_profile(runtime, destination, profile).await?;
    if next.sha256.as_deref() != Some(binding.leaf_sha256.as_str())
        || current.sha256.as_deref() != Some(binding.leaf_sha256.as_str())
        || current.account_id_hash.as_deref() != Some(binding.account_id_hash.as_str())
        || current.user_id_hash.as_deref() != Some(binding.user_id_hash.as_str())
        || current.auth_mode != Some(ProfileAuthMode::ChatgptAuthTokens)
        || verdict.class != ValidationClass::Valid
    {
        return Err(());
    }
    Ok(ShareApplied {
        profile: current,
        verdict,
    })
}

async fn inspect_profile<R: RuntimePort>(
    runtime: &mut R,
    target: ExecutionTarget,
    profile: ProfileId,
) -> Result<ProfileSummary, ()> {
    let run = runtime
        .run_helper(
            target,
            HelperInvocation::Inspect,
            None,
            Duration::from_millis(SSH_DEADLINE_MS),
        )
        .await
        .map_err(|_| ())?;
    if !model::response_ok(&run, crate::verb::Verb::Inspect) {
        return Err(());
    }
    model::inspect_profiles(&run)
        .into_iter()
        .find(|summary| summary.profile == profile)
        .ok_or(())
}

async fn validate_profile<R: RuntimePort>(
    runtime: &mut R,
    target: ExecutionTarget,
    profile: ProfileId,
) -> ValidationVerdict {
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
                .unwrap_or_else(|| ValidationVerdict::unknown("validation unreadable"))
        }
        Ok(run) if run.process.timed_out => ValidationVerdict::unknown("validation timed out"),
        _ => ValidationVerdict::unknown("validation unreadable"),
    }
}

async fn reconcile_pool<R: RuntimePort>(
    runtime: &mut R,
    target: ExecutionTarget,
    binding: &AccessBinding,
) -> Result<(bool, Option<super::model::PoolFacts>), &'static str> {
    let request = envelope_bytes(binding, AccessOperation::GatewayPoolRepair, None)
        .map_err(|_| "helper_result_unverified")?;
    let run = runtime
        .run_helper(
            target,
            HelperInvocation::GatewayPoolRepair,
            Some(request),
            Duration::from_millis(120_000),
        )
        .await
        .map_err(|error| match error {
            crate::runtime::RuntimeError::Deadline => "helper_timed_out",
            _ => "helper_unavailable",
        })?;
    if run.process.timed_out {
        return Err("helper_timed_out");
    }
    if run.process.code != Some(0) {
        return Err("helper_failed");
    }
    let Some(envelope) = model::envelope_of(&run) else {
        return Err("helper_result_unverified");
    };
    if envelope.ok != Some(true) {
        return Err("external_only_reconciliation_refused");
    }
    let repair_ok = envelope
        .fields
        .get("repair")
        .and_then(serde_json::Value::as_object)
        .and_then(|repair| repair.get("ok"))
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    if !repair_ok {
        return Err("external_only_reconciliation_refused");
    }
    let after = envelope.fields.get("after").and_then(model::parse_pool);
    let verified = after
        .as_ref()
        .is_some_and(|pool| pool.state == super::model::PoolState::Ok);
    Ok((verified, after))
}

fn update_destination(
    observations: &mut HashMap<ExecutionTarget, Observation>,
    target: ExecutionTarget,
    profile: ProfileSummary,
    verdict: ValidationVerdict,
) {
    if let Some(destination) = observations.get_mut(&target) {
        if let Some(existing) = destination
            .profiles
            .iter_mut()
            .find(|entry| entry.profile == profile.profile)
        {
            *existing = profile.clone();
        } else {
            destination.profiles.push(profile.clone());
        }
        destination.validations.insert(profile.profile, verdict);
    }
}

fn envelope_bytes(
    binding: &AccessBinding,
    op: AccessOperation,
    auth: Option<ExternalAuth>,
) -> Result<Vec<u8>, ()> {
    let envelope = AccessEnvelope {
        binding: binding.clone(),
        sharing: ACCESS_SHARING.to_owned(),
        op,
        auth,
    };
    serde_json::to_vec(&envelope).map_err(|_| ())
}

fn owner_host(target: ExecutionTarget) -> AccessOwnerHost {
    match target {
        ExecutionTarget::Remote(HostId::Vps) => AccessOwnerHost::Vps,
        ExecutionTarget::Remote(HostId::Mac) => AccessOwnerHost::Mac,
        ExecutionTarget::LocalPi => AccessOwnerHost::Pi,
    }
}

fn owner_matches_target(owner: &AccessOwnerHost, target: ExecutionTarget) -> bool {
    match (owner, target) {
        (AccessOwnerHost::Vps, ExecutionTarget::Remote(HostId::Vps)) => true,
        (AccessOwnerHost::Mac, ExecutionTarget::Remote(HostId::Mac)) => true,
        (AccessOwnerHost::Pi, ExecutionTarget::LocalPi) => true,
        _ => false,
    }
}

#[cfg(test)]
mod wire_contract;

#[cfg(test)]
mod owner_selection;
