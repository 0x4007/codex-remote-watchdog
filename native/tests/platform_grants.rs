use std::path::PathBuf;
use watchdog_native::host::{profile_config_home, state_root, ExecutionTarget, HostId};
use watchdog_native::platform::{
    valid_platform_pid, worker_grant, EndpointKind, FixedOperationKind, PlatformRole, WorkerGrant,
    MAX_PLATFORM_PID,
};
use watchdog_native::runtime::FixedOperation;
use watchdog_native::verb::{verb_needs, HelperInvocation, Verb, VerbNeed, ALL_VERBS};

fn invocation(verb: Verb) -> Option<HelperInvocation> {
    match verb {
        Verb::Validate => Some(HelperInvocation::Validate {
            profile: watchdog_native::ProfileId::Primary,
        }),
        Verb::RefreshProfile => Some(HelperInvocation::RefreshProfile {
            profile: watchdog_native::ProfileId::Primary,
        }),
        Verb::Export => Some(HelperInvocation::Export {
            profile: watchdog_native::ProfileId::Primary,
        }),
        Verb::Import => Some(HelperInvocation::Import {
            profile: watchdog_native::ProfileId::Primary,
            expected_sha256: None,
            account_hash: "f".repeat(16),
        }),
        Verb::Logs => Some(HelperInvocation::Logs { lines: 40 }),
        _ => HelperInvocation::parse(&[verb.as_str().to_owned()]).ok(),
    }
}

fn helper_grant(verb: Verb) -> WorkerGrant {
    let invocation = invocation(verb).unwrap();
    worker_grant(
        ExecutionTarget::Remote(HostId::Vps),
        PlatformRole::Helper,
        Some(invocation),
    )
    .unwrap()
}

#[test]
fn all_nineteen_verbs_get_only_their_declared_endpoint_and_fixed_families() {
    for verb in ALL_VERBS {
        let grant = helper_grant(verb);
        let needs = verb_needs(verb);
        assert_eq!(
            grant.allows_endpoint(EndpointKind::Usage),
            needs.contains(&VerbNeed::Chatgpt),
            "usage endpoint mismatch for {verb}"
        );
        assert_eq!(
            grant.allows_endpoint(EndpointKind::GatewayRead),
            needs.contains(&VerbNeed::Loopback),
            "gateway endpoint mismatch for {verb}"
        );
        assert!(!grant.allows_endpoint(EndpointKind::GatewayDecision));
        assert!(!grant.allows_endpoint(EndpointKind::Notify));
        assert!(!grant.allows_fixed(FixedOperationKind::CodexUpdate) || verb == Verb::Update);
        assert!(
            !grant.allows_fixed(FixedOperationKind::MacGatewayDefinitionReload)
                || verb == Verb::GatewayReload
        );
        assert!(
            !grant.allows_fixed(FixedOperationKind::ExternalOnlyGatewayPoolRepair)
                || verb == Verb::GatewayPoolRepair
        );
        assert!(
            !grant.allows_fixed(FixedOperationKind::PublishBoundSocket) || verb == Verb::Recover
        );
        assert!(!grant.allows_fixed(FixedOperationKind::BoundSocketRead) || verb == Verb::Recover);
        assert!(
            !grant.allows_fixed(FixedOperationKind::GatewayEnsureStart)
                || verb == Verb::GatewayEnsure
        );
        assert!(
            !grant.allows_fixed(FixedOperationKind::GatewayRestart) || verb == Verb::GatewayRestart
        );
    }
}

#[test]
fn write_scope_is_the_exact_profile_and_state_for_mutating_verbs() {
    let home = PathBuf::from("/home/codex");
    let expected = vec![
        profile_config_home(&home, watchdog_native::ProfileId::Primary),
        state_root(&home),
    ];
    for verb in [Verb::ConfigEnsure, Verb::RefreshProfile, Verb::Import] {
        let grant = helper_grant(verb);
        assert_eq!(grant.write_roots(), expected.as_slice(), "{verb}");
    }
    for verb in [Verb::Inspect, Verb::Probe, Verb::Logs, Verb::GatewayPool] {
        assert!(helper_grant(verb).write_roots().is_empty(), "{verb}");
    }
    let logs = helper_grant(Verb::Logs);
    assert!(!logs.read_roots().contains(&profile_config_home(
        &home,
        watchdog_native::ProfileId::Primary
    )));
    assert!(logs
        .read_roots()
        .contains(&home.join(".codex/app-server-daemon")));
}

#[test]
fn controller_has_closed_effects_and_writes_only_its_state_root() {
    let grant = worker_grant(ExecutionTarget::LocalPi, PlatformRole::Controller, None).unwrap();
    for endpoint in [
        EndpointKind::Usage,
        EndpointKind::LatestStableRelease,
        EndpointKind::GatewayDecision,
        EndpointKind::Notify,
        EndpointKind::GatewayRead,
    ] {
        assert!(grant.allows_endpoint(endpoint));
    }
    assert_eq!(
        grant.write_roots(),
        [state_root(PathBuf::from("/home/pi"))].as_slice()
    );
    assert!(grant.read_roots().contains(&profile_config_home(
        PathBuf::from("/home/pi"),
        watchdog_native::ProfileId::Primary
    )));
    assert!(grant
        .fixed_operations()
        .contains(&FixedOperationKind::VersionCli));
    assert!(grant.needs().contains(&VerbNeed::CodexBinary));
    assert_eq!(grant.rpc_profiles().len(), 2);
}

#[test]
fn removing_gateway_read_from_cycle_changes_the_grant_predicate() {
    let grant = helper_grant(Verb::Cycle);
    assert!(grant.allows_endpoint(EndpointKind::GatewayRead));
    assert!(grant.needs().contains(&VerbNeed::ServiceRead));
    let removed: Vec<_> = grant
        .needs()
        .iter()
        .copied()
        .filter(|need| *need != VerbNeed::ServiceRead)
        .collect();
    assert!(!removed.contains(&VerbNeed::ServiceRead));
    assert_ne!(removed.len(), grant.needs().len());
}

#[test]
fn inspect_has_primary_metadata_visibility_but_no_rpc_permission() {
    let inspect = helper_grant(Verb::Inspect);
    assert!(inspect.allows_socket_metadata(watchdog_native::ProfileId::Primary));
    assert!(!inspect.allows_socket_metadata(watchdog_native::ProfileId::Pavlovcik));
    assert!(!inspect.allows_rpc(watchdog_native::ProfileId::Primary));
    assert!(inspect.rpc_profiles().is_empty());

    let probe = helper_grant(Verb::Probe);
    assert_eq!(
        probe.metadata_profiles(),
        probe.rpc_profiles(),
        "existing socket predicates keep their exact profile allowlist"
    );
    assert!(probe.allows_socket_metadata(watchdog_native::ProfileId::Primary));
}

#[test]
fn cycle_and_inspect_do_not_receive_bound_socket_repairs() {
    for verb in [Verb::Cycle, Verb::Inspect] {
        let grant = helper_grant(verb);
        assert!(
            !grant.allows_fixed(FixedOperationKind::BoundSocketRead),
            "{verb}"
        );
        assert!(
            !grant.allows_fixed(FixedOperationKind::PublishBoundSocket),
            "{verb}"
        );
    }
    let recover = helper_grant(Verb::Recover);
    assert!(recover.allows_fixed(FixedOperationKind::BoundSocketRead));
    assert!(recover.allows_fixed(FixedOperationKind::PublishBoundSocket));
    assert!(recover.allows_fixed(FixedOperationKind::ClearStalePrimarySocket));
}

#[test]
fn retained_call_families_and_owner_capabilities_are_exact() {
    let refresh = helper_grant(Verb::RefreshProfile);
    assert!(!refresh.allows_fixed(FixedOperationKind::NativeOwnerDaemonStart));
    assert!(!refresh.allows_fixed(FixedOperationKind::NativeOwnerDaemonStop));
    assert!(!refresh.allows_fixed(FixedOperationKind::DaemonLauncher));
    assert_eq!(
        watchdog_native::platform::fixed_operation_needs(&FixedOperation::NativeOwnerDaemonStart {
            profile: watchdog_native::ProfileId::Primary,
        }),
        &[
            VerbNeed::CodexCredentialsRead,
            VerbNeed::Socket,
            VerbNeed::CodexBinary
        ]
    );

    let restart = helper_grant(Verb::RestartDaemon);
    assert!(restart.allows_fixed(FixedOperationKind::NativeRemoteStop));
    assert!(restart.allows_fixed(FixedOperationKind::DaemonLauncher));
    assert!(!restart.allows_fixed(FixedOperationKind::NativeOwnerDaemonStop));

    let reload = helper_grant(Verb::GatewayReload);
    assert!(reload.allows_fixed(FixedOperationKind::GatewayListenerRead));
    assert!(reload.allows_fixed(FixedOperationKind::GatewayJobRead));
    assert!(reload.needs().contains(&VerbNeed::ServiceRead));
}

#[test]
fn fixed_operation_needs_remain_exhaustive_and_narrow() {
    use watchdog_native::platform::fixed_operation_needs;
    use watchdog_native::runtime::{FixedOperation, GatewayReadKind};
    assert_eq!(
        fixed_operation_needs(&FixedOperation::GatewayListenerRead),
        &[VerbNeed::ServiceRead]
    );
    assert_eq!(
        fixed_operation_needs(&FixedOperation::GatewayJobRead),
        &[VerbNeed::ServiceRead]
    );
    assert_eq!(
        fixed_operation_needs(&FixedOperation::MacGatewayDefinitionReload),
        &[VerbNeed::ServiceTools]
    );
    assert_eq!(
        fixed_operation_needs(&FixedOperation::BoundSocketRead { daemon_pid: 431 }),
        &[VerbNeed::ProcessTable]
    );
    assert_eq!(
        fixed_operation_needs(&FixedOperation::PublishBoundSocket {
            daemon_pid: 431,
            socket: watchdog_native::runtime::VerifiedSocketPath::new(PathBuf::from(
                "/tmp/codex-daemon-431/0123456789abcdef",
            ))
            .unwrap(),
        }),
        &[VerbNeed::Socket, VerbNeed::ProcessTable]
    );
    assert_eq!(
        fixed_operation_needs(&FixedOperation::ClearStalePrimarySocket),
        &[VerbNeed::Socket, VerbNeed::ProcessTable]
    );
    assert!(GatewayReadKind::Models != GatewayReadKind::AdminCapacity);
}

#[test]
fn bound_socket_pid_range_is_platform_bounded() {
    assert!(!valid_platform_pid(0));
    assert!(valid_platform_pid(1));
    assert!(valid_platform_pid(MAX_PLATFORM_PID));
    assert!(!valid_platform_pid(MAX_PLATFORM_PID.saturating_add(1)));
}

#[test]
fn gateway_reload_receives_passive_read_and_only_the_fixed_mac_plist() {
    let plist = PathBuf::from(watchdog_native::gateway::GATEWAY_PLIST_PATH);
    for verb in ALL_VERBS {
        let grant = worker_grant(
            ExecutionTarget::Remote(HostId::Mac),
            PlatformRole::Helper,
            invocation(verb),
        )
        .unwrap();
        assert_eq!(
            grant.read_roots().contains(&plist),
            matches!(verb, Verb::Cycle | Verb::GatewayReload),
            "{verb}"
        );
        if verb == Verb::GatewayReload {
            assert!(grant.needs().contains(&VerbNeed::Loopback));
            assert!(grant.allows_endpoint(EndpointKind::GatewayRead));
            assert_eq!(grant.write_roots(), [state_root(grant.home())]);
            assert!(!grant.needs().contains(&VerbNeed::CodexCredentialsWrite));
        }
        let vps = helper_grant(verb);
        assert!(!vps.read_roots().contains(&plist));
    }
}

#[test]
fn gateway_pool_repair_uses_only_the_primary_consumer() {
    for host in [HostId::Mac, HostId::Vps] {
        let grant = worker_grant(
            ExecutionTarget::Remote(host),
            PlatformRole::Helper,
            Some(HelperInvocation::GatewayPoolRepair),
        )
        .unwrap();
        let primary = profile_config_home(grant.home(), watchdog_native::ProfileId::Primary);
        assert!(grant.read_roots().contains(&primary));
        assert!(grant.write_roots().contains(&primary));
        let other = profile_config_home(grant.home(), watchdog_native::ProfileId::Pavlovcik);
        assert!(!grant.read_roots().contains(&other));
        assert!(!grant.write_roots().contains(&other));
    }
}
