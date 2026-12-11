use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::time::Duration;
use tempfile::tempdir;
use watchdog_native::credentials::{AuthMode, ExternalAuth, ExternalTokens};
use watchdog_native::helper::HelperRequest;
use watchdog_native::host::{
    resolve_native_release, ExecutionTarget, NativeTarget, ReleasePin, CONTROLLER_PROGRAM,
    HELPER_PROGRAM,
};
use watchdog_native::notifications::credential_issue_key;
use watchdog_native::platform::{
    controller_entry_arguments, cycle_read_operations, fixed_operation_needs,
    helper_entry_arguments, PlatformError, PlatformHandshake, PlatformRole,
    UNRESOLVED_BACKEND_EXIT_CODE,
};
use watchdog_native::process::{ProcessOutput, ProcessSpec};
use watchdog_native::router::RepairStateFacts;
use watchdog_native::runtime::{
    FixedOperation, GatewayReadKind, HelperRun, HttpReply, NetworkRequest, RuntimeError,
    SafeHeader, SystemOneRequest, VerifiedSocketPath, MAX_HELPER_STDIN_BYTES,
    NATIVE_PROTOCOL_VERSION,
};
use watchdog_native::state::{FixedRepairFault, FIXED_REPAIR_FAULTS};
use watchdog_native::verb::{permissions_for, verb_needs, HelperInvocation, Verb, VerbNeed};
use watchdog_native::HostId;

fn pin(target: NativeTarget) -> ReleasePin {
    ReleasePin::new("a".repeat(40), "b".repeat(64), target).unwrap()
}

#[test]
fn release_layout_is_full_sha_platform_scoped_and_symlink_safe() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let pin = pin(NativeTarget::LinuxArm64);
    let root = home
        .join(".local/lib/codex-remote-watchdog/releases")
        .join(&pin.git_sha)
        .join("linux-arm64");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join(CONTROLLER_PROGRAM), b"controller").unwrap();
    fs::write(root.join(HELPER_PROGRAM), b"helper").unwrap();
    let release = resolve_native_release(home, &pin).unwrap();
    assert_eq!(release.controller, root.join(CONTROLLER_PROGRAM));
    assert_eq!(release.helper, root.join(HELPER_PROGRAM));
    assert_eq!(release.pin, pin);

    let symlink_home = tempdir().unwrap();
    let symlink_root = symlink_home
        .path()
        .join(".local/lib/codex-remote-watchdog/releases")
        .join(&pin.git_sha)
        .join("linux-arm64");
    fs::create_dir_all(&symlink_root).unwrap();
    let outside = symlink_home.path().join("outside");
    fs::write(&outside, b"outside").unwrap();
    symlink(&outside, symlink_root.join(HELPER_PROGRAM)).unwrap();
    fs::write(symlink_root.join(CONTROLLER_PROGRAM), b"controller").unwrap();
    assert!(resolve_native_release(symlink_home.path(), &pin).is_err());

    assert!(ReleasePin::new("../escape", "b".repeat(64), NativeTarget::LinuxArm64).is_err());
    assert!(ReleasePin::new("a".repeat(40), "not-a-policy", NativeTarget::LinuxArm64).is_err());
}

#[test]
fn local_pi_is_an_execution_target_not_a_model_host() {
    assert_eq!(ExecutionTarget::LocalPi.as_str(), "pi");
    assert_eq!(ExecutionTarget::LocalPi.home(), "/home/pi");
    assert_eq!(
        ExecutionTarget::LocalPi.native_target(),
        NativeTarget::LinuxArm64
    );
    assert_eq!(
        ExecutionTarget::Remote(HostId::Mac).native_target(),
        NativeTarget::MacosArm64
    );
    assert_eq!(HostId::Vps.as_str(), "vps");
}

#[test]
fn closed_network_requests_and_diagnostics_are_secret_redacted() {
    let request = NetworkRequest::Usage {
        profile: watchdog_native::ProfileId::Primary,
        access_token: "raw-access-secret".to_owned(),
        expected_sha256: "a".repeat(64),
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("raw-access-secret"));
    assert!(debug.contains("<redacted>"));

    let facts = RepairStateFacts {
        host: "vps".to_owned(),
        reason: "relay=errored".to_owned(),
        relay_status: Some("errored".to_owned()),
        daemon_credential_stale: None,
        app_server_version: None,
        codex_version: None,
        daemon_log_tail: None,
        pool_state: None,
        recovery_attempts: 0,
    };
    let system_one = NetworkRequest::SystemOne {
        typed_request: SystemOneRequest { facts },
    };
    assert!(!format!("{system_one:?}").contains("refresh_token"));
    assert_eq!(GatewayReadKind::AuthStatus, GatewayReadKind::AuthStatus);

    let reply = HttpReply {
        status: 200,
        body: b"raw response body".to_vec(),
        headers: [(SafeHeader::ContentType, "application/json".to_owned())]
            .into_iter()
            .collect(),
        truncated: false,
    };
    let debug = format!("{reply:?}");
    assert!(!debug.contains("raw response body"));
    assert!(debug.contains("body_bytes"));
}

#[test]
fn helper_run_keeps_timeout_truncation_missing_and_valid_states_distinct() {
    let base = ProcessOutput {
        code: Some(0),
        timed_out: false,
        stdout: br#"{"op":"cycle","ok":true}"#.to_vec(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: 1,
    };
    let valid = HelperRun::from_process(base.clone());
    assert_eq!(
        valid.envelope.as_ref().unwrap().op.as_deref(),
        Some("cycle")
    );

    let mut timed_out = base.clone();
    timed_out.timed_out = true;
    assert!(HelperRun::from_process(timed_out).envelope.is_none());

    let mut truncated = base.clone();
    truncated.stdout_truncated = true;
    assert!(HelperRun::from_process(truncated).envelope.is_none());

    let mut partial = base;
    partial.stdout = b"{\"op\":\"cycle\"".to_vec();
    assert!(HelperRun::from_process(partial).envelope.is_none());
}

#[test]
fn process_and_request_debug_do_not_emit_raw_secret_bytes() {
    let spec = ProcessSpec {
        program: PathBuf::from("/bin/cat"),
        args: vec!["secret-argv".to_owned()],
        timeout: Duration::from_millis(10),
        stdin: Some(b"raw-stdin-secret".to_vec()),
        max_output_bytes: 32,
        env: None,
    };
    let debug = format!("{spec:?}");
    assert!(!debug.contains("raw-stdin-secret"));
    assert!(!debug.contains("secret-argv"));
    assert!(debug.contains("stdin_bytes"));

    let request = HelperRequest {
        invocation: HelperInvocation::Export {
            profile: watchdog_native::ProfileId::Primary,
        },
        stdin: Some(b"raw-helper-secret".to_vec()),
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("raw-helper-secret"));
    assert!(debug.contains("stdin_bytes"));
    assert!(HelperRequest::new(
        HelperInvocation::Cycle,
        Some(vec![0; MAX_HELPER_STDIN_BYTES + 1])
    )
    .is_err());
}

#[test]
fn credential_debug_redacts_tokens_and_envelope_auth() {
    let auth = ExternalAuth {
        auth_mode: AuthMode::ChatgptAuthTokens,
        openai_api_key: serde_json::Value::Null,
        tokens: ExternalTokens {
            id_token: "raw-id-token".to_owned(),
            access_token: "raw-access-token".to_owned(),
            refresh_token: String::new(),
            account_id: "raw-account-id".to_owned(),
            extra: Default::default(),
        },
        last_refresh: None,
        extra: Default::default(),
    };
    let debug = format!("{auth:?}");
    for secret in ["raw-id-token", "raw-access-token", "raw-account-id"] {
        assert!(!debug.contains(secret));
    }
    assert!(debug.contains("<redacted>"));
}

#[test]
fn verified_socket_shape_is_narrow() {
    let valid = "/tmp/codex-daemon-1234/0123456789abcdef";
    assert!(VerifiedSocketPath::new(PathBuf::from(valid)).is_ok());
    for invalid in [
        "/tmp/codex-daemon-1234/short",
        "/tmp/codex-daemon-1234/0123456789abcdeg",
        "/home/pi/codex-daemon-1234/0123456789abcdef",
        "/tmp/codex-daemon-x/0123456789abcdef",
    ] {
        assert!(VerifiedSocketPath::new(PathBuf::from(invalid)).is_err());
    }
}

#[test]
fn platform_entrypoints_are_no_arg_and_exact_nineteen_verbs() {
    assert!(controller_entry_arguments(&[]).is_ok());
    assert!(matches!(
        controller_entry_arguments(&["--help".to_owned()]),
        Err(PlatformError::InvalidEntrypoint)
    ));
    let helpers = vec![
        vec!["inspect".to_owned()],
        vec!["probe".to_owned()],
        vec!["cycle".to_owned()],
        vec!["validate".to_owned(), "primary".to_owned()],
        vec!["validate-all".to_owned()],
        vec!["refresh-profile".to_owned(), "pavlovcik".to_owned()],
        vec!["adopt".to_owned()],
        vec!["export".to_owned(), "primary".to_owned()],
        vec![
            "import".to_owned(),
            "primary".to_owned(),
            "-".to_owned(),
            "f".repeat(16),
        ],
        vec!["recover".to_owned()],
        vec!["restart-daemon".to_owned()],
        vec!["logs".to_owned(), "40".to_owned()],
        vec!["update".to_owned()],
        vec!["config-ensure".to_owned()],
        vec!["gateway-reload".to_owned()],
        vec!["gateway-pool".to_owned()],
        vec!["gateway-pool-repair".to_owned()],
        vec!["gateway-ensure".to_owned()],
        vec!["gateway-restart".to_owned()],
    ];
    assert_eq!(helpers.len(), 19);
    for args in helpers {
        let invocation = helper_entry_arguments(&args).unwrap();
        assert_eq!(invocation.verb().as_str(), args[0]);
    }
    assert!(helper_entry_arguments(&["unknown".to_owned()]).is_err());
    assert!(helper_entry_arguments(&["cycle".to_owned(), "extra".to_owned()]).is_err());
    assert_eq!(
        PlatformError::Unresolved.exit_code(),
        UNRESOLVED_BACKEND_EXIT_CODE
    );
}

#[test]
fn cycle_listener_reads_map_only_to_read_capability() {
    let cycle_needs = verb_needs(Verb::Cycle);
    assert!(cycle_needs.contains(&VerbNeed::ServiceRead));
    assert!(permissions_for(Verb::Cycle).service_read);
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
    let reads = cycle_read_operations();
    assert!(matches!(reads[0], FixedOperation::GatewayListenerRead));
    assert!(matches!(reads[1], FixedOperation::GatewayJobRead));
    assert!(!format!("{reads:?}").contains("Reload"));
}

#[test]
fn platform_handshake_rejects_mixed_protocol_identity() {
    let release = pin(NativeTarget::LinuxArm64);
    let handshake = PlatformHandshake::new(
        PlatformRole::Controller,
        release.clone(),
        NATIVE_PROTOCOL_VERSION,
    )
    .unwrap();
    assert_eq!(handshake.role, PlatformRole::Controller);
    assert!(handshake.identity.compatible_with(&release));
    assert!(!handshake
        .identity
        .compatible_with(&pin(NativeTarget::MacosArm64)));
    assert!(matches!(
        PlatformHandshake::new(
            PlatformRole::Helper,
            pin(NativeTarget::LinuxArm64),
            NATIVE_PROTOCOL_VERSION + 1
        ),
        Err(PlatformError::MixedProtocolIdentity)
    ));
}

#[test]
fn notification_profile_contract_is_slash_based_and_key_shape_stays_stable() {
    assert_eq!(
        credential_issue_key(&["mac/primary".to_owned()], None),
        "credential:mac:profile:primary"
    );
    assert_eq!(
        credential_issue_key(&["primary".to_owned()], None),
        "credential:profile:primary"
    );
    assert_eq!(FixedRepairFault::PoolDeadSlot.as_str(), "pool-dead-slot");
    assert_eq!(
        FixedRepairFault::ConfigMissingCatalog.as_str(),
        "config-missing-catalog"
    );
    assert_eq!(FIXED_REPAIR_FAULTS.len(), 5);
    assert_eq!(
        RuntimeError::Unresolved.to_string(),
        "runtime implementation is unresolved"
    );
}
