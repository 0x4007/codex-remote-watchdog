//! One live validation per store generation per freshness window.

use super::model::{self, Observation, ValidationVerdict};
use super::CycleLog;
use crate::controller::{ControllerStatePort, CycleEvent};
use crate::host::{ExecutionTarget, ProfileId, VALIDATION_FRESHNESS_MS};
use crate::protocol::ValidationClass;
use crate::runtime::{Clock, RuntimePort};
use crate::state::{ValidationCache, ValidationCacheEntry};
use crate::verb::HelperInvocation;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

pub(crate) async fn fill_validations<S, R, C>(
    state: &S,
    runtime: &mut R,
    clock: &C,
    cache: &mut ValidationCache,
    observations: &mut HashMap<ExecutionTarget, Observation>,
    log: &mut CycleLog,
) where
    S: ControllerStatePort,
    R: RuntimePort,
    C: Clock,
{
    let now = clock.wall_ms();
    let mut generations: BTreeMap<String, Vec<(ExecutionTarget, ProfileId)>> = BTreeMap::new();
    for (target, observation) in observations.iter() {
        for summary in &observation.profiles {
            let Some(sha) = summary.sha256.clone() else {
                continue;
            };
            if !summary.exists {
                continue;
            }
            generations
                .entry(sha)
                .or_default()
                .push((*target, summary.profile));
        }
    }
    for observation in observations.values_mut() {
        for summary in &observation.profiles {
            if !summary.exists {
                observation.validations.insert(
                    summary.profile,
                    ValidationVerdict::invalid("credential file missing"),
                );
            }
        }
    }
    for (sha, donors) in generations {
        let Some((donor, profile)) = validation_donor(&donors) else {
            continue;
        };
        let cached = cache.get(&sha).filter(|entry| {
            entry.sha256 == sha
                && entry.class != ValidationClass::Unknown
                && now - entry.checked_ms < VALIDATION_FRESHNESS_MS
        });
        let verdict = if let Some(entry) = cached {
            log.push(
                CycleEvent::new("validate")
                    .field("store", &sha[..sha.len().min(8)])
                    .field("profile", profile.as_str())
                    .result("cached")
                    .field("class", validation_text(entry.class)),
            );
            ValidationVerdict {
                class: entry.class,
                http_status: entry.http_status,
                detail: entry.detail.clone(),
            }
        } else {
            let verdict = validate_target(runtime, donor, profile, &sha).await;
            let cache_write = if verdict.class != ValidationClass::Unknown {
                cache.insert(
                    sha.clone(),
                    ValidationCacheEntry {
                        sha256: sha.clone(),
                        class: verdict.class,
                        http_status: verdict.http_status,
                        detail: verdict.detail.clone(),
                        checked_ms: now,
                    },
                );
                state
                    .save_validation_cache(cache)
                    .map(|()| "ok")
                    .unwrap_or("failed")
            } else {
                "not-stored"
            };
            log.push(
                CycleEvent::new("validate")
                    .field("store", &sha[..sha.len().min(8)])
                    .field("profile", profile.as_str())
                    .result("asked")
                    .field("via", donor.as_str())
                    .field("class", validation_text(verdict.class))
                    .field("cache", cache_write),
            );
            verdict
        };
        for observation in observations.values_mut() {
            for summary in &observation.profiles {
                if summary.exists && summary.sha256.as_deref() == Some(sha.as_str()) {
                    observation
                        .validations
                        .insert(summary.profile, verdict.clone());
                }
            }
        }
    }
}

fn validation_donor(
    donors: &[(ExecutionTarget, ProfileId)],
) -> Option<(ExecutionTarget, ProfileId)> {
    donors
        .iter()
        .find(|(target, _)| *target == ExecutionTarget::LocalPi)
        .or_else(|| donors.first())
        .copied()
}

async fn validate_target<R: RuntimePort>(
    runtime: &mut R,
    target: ExecutionTarget,
    profile: ProfileId,
    expected_sha256: &str,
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
            let Some(envelope) = model::envelope_of(&run) else {
                return ValidationVerdict::unknown("validation unreadable");
            };
            let result = envelope.fields.get("result");
            if result
                .and_then(|value| value.get("profile"))
                .and_then(|value| value.as_str())
                != Some(profile.as_str())
                || result
                    .and_then(|value| value.get("validatedSha256"))
                    .and_then(|value| value.as_str())
                    != Some(expected_sha256)
            {
                return ValidationVerdict::unknown("validation generation unverified");
            }
            model::parse_validation_result(&envelope)
        }
        Ok(run) if run.process.timed_out => ValidationVerdict::unknown("validation timed out"),
        _ => ValidationVerdict::unknown("validation unreadable"),
    }
}

fn validation_text(class: ValidationClass) -> &'static str {
    match class {
        ValidationClass::Valid => "valid",
        ValidationClass::Invalid => "invalid",
        ValidationClass::Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::HostId;
    #[test]
    fn m04_preferred_donor_retains_its_own_profile() {
        for profile in [ProfileId::Pavlovcik, ProfileId::Primary] {
            let donors = [
                (ExecutionTarget::Remote(HostId::Vps), ProfileId::Primary),
                (ExecutionTarget::LocalPi, profile),
            ];
            assert_eq!(
                validation_donor(&donors),
                Some((ExecutionTarget::LocalPi, profile))
            );
            assert_eq!(
                validation_donor(&[donors[1], donors[0]]),
                Some((ExecutionTarget::LocalPi, profile))
            );
        }
        assert_eq!(validation_donor(&[]), None);
        assert_eq!(
            validation_donor(&[(ExecutionTarget::Remote(HostId::Mac), ProfileId::Primary)]),
            Some((ExecutionTarget::Remote(HostId::Mac), ProfileId::Primary))
        );
    }
}

#[cfg(test)]
mod generation_tests;
