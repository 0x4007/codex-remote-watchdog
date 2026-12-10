use super::*;
use crate::protocol::ProbeStatus;

const NOW: i64 = 1_900_000_000_000;
fn summary() -> ProfileSummary {
    ProfileSummary {
        profile: ProfileId::Primary,
        exists: true,
        mode: None,
        size_bytes: None,
        sha256: Some("a".repeat(64)),
        account_id_hash: Some("b".repeat(16)),
        has_refresh_token: true,
        access_expires_ms: Some(NOW + 60_000),
        last_refresh_ms: Some(NOW),
        auth_mode: Some(ProfileAuthMode::Chatgpt),
        user_id_hash: Some("c".repeat(16)),
        leaf_sha256: Some("d".repeat(64)),
        access_owner: None,
    }
}
fn observation(
    target: ExecutionTarget,
    summary: ProfileSummary,
    class: ValidationClass,
) -> Observation {
    Observation {
        target,
        status: ProbeStatus::Ok,
        report: None,
        profiles: vec![summary],
        validations: BTreeMap::from([(
            ProfileId::Primary,
            ValidationVerdict {
                class,
                http_status: Some(200),
                detail: None,
            },
        )]),
        gateway: None,
        pool: None,
        pool_lineage: Vec::new(),
        verbs: None,
        credential_policy: Some("host-local".to_owned()),
        access_sharing: Some(ACCESS_SHARING.to_owned()),
        gateway_auth: None,
    }
}
fn owner() -> AccessBinding {
    AccessBinding {
        owner_host: AccessOwnerHost::Vps,
        owner_profile: crate::credentials::SharedProfile::Primary,
        source_sha256: "a".repeat(64),
        leaf_sha256: "d".repeat(64),
        account_id_hash: "b".repeat(16),
        user_id_hash: "c".repeat(16),
        extra: Default::default(),
    }
}
#[test]
fn m04_usable_established_owner_survives_a_fresher_alternate() {
    let mut established = summary();
    established.last_refresh_ms = Some(NOW - 2 * FRESH_WINDOW_MS);
    let observations = HashMap::from([
        (
            ExecutionTarget::Remote(HostId::Vps),
            observation(
                ExecutionTarget::Remote(HostId::Vps),
                established,
                ValidationClass::Valid,
            ),
        ),
        (
            ExecutionTarget::LocalPi,
            observation(ExecutionTarget::LocalPi, summary(), ValidationClass::Valid),
        ),
    ]);
    let candidates = candidates_for(
        &crate::state::fresh_state(NOW),
        &observations,
        ExecutionTarget::Remote(HostId::Mac),
        ProfileId::Primary,
        &summary(),
        Some(&owner()),
        &[],
        false,
        NOW,
    );
    assert_eq!(
        select_candidate(candidates).unwrap().target,
        ExecutionTarget::Remote(HostId::Vps)
    );
}
fn failed_refresh(target: ExecutionTarget) -> crate::controller::alerts::CredentialFailure {
    crate::controller::alerts::CredentialFailure {
        target,
        profile: ProfileId::Primary,
        account_id_hash: Some("b".repeat(16)),
        reason: "proactive refresh failed: refresh refused with 401".to_owned(),
        kind: None,
    }
}

#[test]
fn m04_refused_refresh_on_the_owner_hands_over_to_a_fresher_same_account_host() {
    let mut older = summary();
    older.last_refresh_ms = Some(NOW - 6 * 24 * 60 * 60_000);
    let observations = HashMap::from([
        (
            ExecutionTarget::Remote(HostId::Vps),
            observation(
                ExecutionTarget::Remote(HostId::Vps),
                older,
                ValidationClass::Valid,
            ),
        ),
        (
            ExecutionTarget::LocalPi,
            observation(ExecutionTarget::LocalPi, summary(), ValidationClass::Valid),
        ),
    ]);
    let candidate = select_candidate(candidates_for(
        &crate::state::fresh_state(NOW),
        &observations,
        ExecutionTarget::Remote(HostId::Mac),
        ProfileId::Primary,
        &summary(),
        Some(&owner()),
        &[failed_refresh(ExecutionTarget::Remote(HostId::Vps))],
        true,
        NOW,
    ))
    .expect("a refused owner refresh must fail over to the working host");
    assert_eq!(candidate.target, ExecutionTarget::LocalPi);
}

#[test]
fn m04_unknown_owner_does_not_rebind_without_a_proven_failure() {
    let observations = HashMap::from([
        (
            ExecutionTarget::Remote(HostId::Vps),
            observation(
                ExecutionTarget::Remote(HostId::Vps),
                summary(),
                ValidationClass::Unknown,
            ),
        ),
        (
            ExecutionTarget::LocalPi,
            observation(ExecutionTarget::LocalPi, summary(), ValidationClass::Valid),
        ),
    ]);
    assert!(candidates_for(
        &crate::state::fresh_state(NOW),
        &observations,
        ExecutionTarget::Remote(HostId::Mac),
        ProfileId::Primary,
        &summary(),
        Some(&owner()),
        &[],
        false,
        NOW
    )
    .is_empty());
}

#[test]
fn m04_different_account_never_receives_the_owner_credential() {
    let mut other = summary();
    other.account_id_hash = Some("e".repeat(16));
    let observations = HashMap::from([
        (
            ExecutionTarget::Remote(HostId::Vps),
            observation(
                ExecutionTarget::Remote(HostId::Vps),
                summary(),
                ValidationClass::Valid,
            ),
        ),
        (
            ExecutionTarget::LocalPi,
            observation(ExecutionTarget::LocalPi, other, ValidationClass::Valid),
        ),
    ]);
    assert!(candidates_for(
        &crate::state::fresh_state(NOW),
        &observations,
        ExecutionTarget::Remote(HostId::Mac),
        ProfileId::Primary,
        &summary(),
        Some(&owner()),
        &[failed_refresh(ExecutionTarget::Remote(HostId::Vps))],
        true,
        NOW,
    )
    .is_empty());
}

#[test]
fn m04_failed_attempt_evidence_survives_the_refresh_cooldown() {
    let mut older = summary();
    older.last_refresh_ms = Some(NOW - 6 * 24 * 60 * 60_000);
    let mut state = crate::state::fresh_state(NOW);
    state
        .refresh_attempts
        .insert("vps:primary".to_owned(), NOW - 60_000);
    let observations = HashMap::from([
        (
            ExecutionTarget::Remote(HostId::Vps),
            observation(
                ExecutionTarget::Remote(HostId::Vps),
                older,
                ValidationClass::Valid,
            ),
        ),
        (
            ExecutionTarget::LocalPi,
            observation(ExecutionTarget::LocalPi, summary(), ValidationClass::Valid),
        ),
    ]);
    let candidate = select_candidate(candidates_for(
        &state,
        &observations,
        ExecutionTarget::Remote(HostId::Mac),
        ProfileId::Primary,
        &summary(),
        Some(&owner()),
        &[],
        true,
        NOW,
    ))
    .expect("an attempted but unadvanced owner must not remain the source");
    assert_eq!(candidate.target, ExecutionTarget::LocalPi);
}

#[test]
fn m04_unbound_consumer_retains_fresh_same_account_selection() {
    let mut old = summary();
    old.last_refresh_ms = Some(NOW - FRESH_WINDOW_MS);
    let observations = HashMap::from([
        (
            ExecutionTarget::Remote(HostId::Vps),
            observation(
                ExecutionTarget::Remote(HostId::Vps),
                old,
                ValidationClass::Valid,
            ),
        ),
        (
            ExecutionTarget::LocalPi,
            observation(ExecutionTarget::LocalPi, summary(), ValidationClass::Valid),
        ),
    ]);
    assert_eq!(
        select_candidate(candidates_for(
            &crate::state::fresh_state(NOW),
            &observations,
            ExecutionTarget::Remote(HostId::Mac),
            ProfileId::Primary,
            &summary(),
            None,
            &[],
            false,
            NOW
        ))
        .unwrap()
        .target,
        ExecutionTarget::LocalPi
    );
}
