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
        NOW,
    );
    assert_eq!(
        select_candidate(candidates).unwrap().target,
        ExecutionTarget::Remote(HostId::Vps)
    );
}
#[test]
fn m04_unusable_established_owner_never_rebinds_to_an_alternate() {
    for class in [ValidationClass::Invalid, ValidationClass::Unknown] {
        let observations = HashMap::from([
            (
                ExecutionTarget::Remote(HostId::Vps),
                observation(ExecutionTarget::Remote(HostId::Vps), summary(), class),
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
            NOW
        )
        .is_empty());
    }
    let observations = HashMap::from([(
        ExecutionTarget::LocalPi,
        observation(ExecutionTarget::LocalPi, summary(), ValidationClass::Valid),
    )]);
    assert!(candidates_for(
        &crate::state::fresh_state(NOW),
        &observations,
        ExecutionTarget::Remote(HostId::Mac),
        ProfileId::Primary,
        &summary(),
        Some(&owner()),
        NOW
    )
    .is_empty());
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
            NOW
        ))
        .unwrap()
        .target,
        ExecutionTarget::LocalPi
    );
}
