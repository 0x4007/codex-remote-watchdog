use serde_json::json;
use watchdog_native::credentials::{
    classify_credential_request, credential_mutation_blocked, parse_access_only_request,
    AccessBinding, AccessEnvelope, AccessOperation, AccessOwnerHost, AuthMode, CredentialDispatch,
    ExternalAuth, ExternalTokens, SharedProfile, ACCESS_SHARING,
};
use watchdog_native::host::{NativeTarget, ReleasePin};
use watchdog_native::ssh::{ssh_argv, vps_wrapped, vps_wrapper_write_paths};
use watchdog_native::verb::{HelperInvocation, Verb};
use watchdog_native::HostId;

fn envelope(op: AccessOperation, auth: Option<ExternalAuth>) -> AccessEnvelope {
    AccessEnvelope {
        binding: AccessBinding {
            owner_host: AccessOwnerHost::Vps,
            owner_profile: SharedProfile::Primary,
            source_sha256: "a".repeat(64),
            leaf_sha256: "b".repeat(64),
            account_id_hash: "c".repeat(16),
            user_id_hash: "d".repeat(16),
            extra: Default::default(),
        },
        sharing: ACCESS_SHARING.to_owned(),
        op,
        auth,
        handover: None,
    }
}

fn access_auth() -> ExternalAuth {
    ExternalAuth {
        auth_mode: AuthMode::ChatgptAuthTokens,
        openai_api_key: serde_json::Value::Null,
        tokens: ExternalTokens {
            id_token: "access".to_owned(),
            access_token: "access".to_owned(),
            refresh_token: String::new(),
            account_id: "account".to_owned(),
            extra: Default::default(),
        },
        last_refresh: None,
        extra: Default::default(),
    }
}

#[test]
fn access_only_is_the_positive_control_and_legacy_credentials_are_refused() {
    let valid =
        serde_json::to_vec(&envelope(AccessOperation::Import, Some(access_auth()))).unwrap();
    assert_eq!(
        classify_credential_request(Verb::Import, Some(&valid)),
        CredentialDispatch::AccessOnly(
            parse_access_only_request(&valid, AccessOperation::Import).unwrap()
        )
    );

    let legacy = json!({"tokens":{"access_token":"secret","refresh_token":"rotating"}})
        .to_string()
        .into_bytes();
    assert!(matches!(
        classify_credential_request(Verb::Import, Some(&legacy)),
        CredentialDispatch::Refused { .. }
    ));
    assert!(matches!(
        classify_credential_request(Verb::Export, Some(b"not-json")),
        CredentialDispatch::Refused { .. }
    ));
    assert_eq!(
        classify_credential_request(Verb::Cycle, None),
        CredentialDispatch::LegacyAllowed
    );
    for verb in [
        Verb::Export,
        Verb::Import,
        Verb::Adopt,
        Verb::GatewayPoolRepair,
    ] {
        assert!(credential_mutation_blocked(verb));
    }
    assert!(!credential_mutation_blocked(Verb::GatewayPool));
}

#[test]
fn access_only_rejects_a_refresh_capable_or_unknown_auth_shape() {
    let mut auth = access_auth();
    auth.tokens.refresh_token = "rotating".to_owned();
    let bytes = serde_json::to_vec(&envelope(AccessOperation::Import, Some(auth))).unwrap();
    assert!(parse_access_only_request(&bytes, AccessOperation::Import).is_err());

    let missing_key = serde_json::to_vec(&json!({
        "ownerHost":"vps",
        "ownerProfile":"primary",
        "sourceSha256":"a".repeat(64),
        "leafSha256":"b".repeat(64),
        "accountIdHash":"c".repeat(16),
        "userIdHash":"d".repeat(16),
        "sharing":ACCESS_SHARING,
        "op":"import"
    }))
    .unwrap();
    assert!(parse_access_only_request(&missing_key, AccessOperation::Import).is_err());
}

#[test]
fn all_nineteen_helper_invocations_freeze_typed_ssh_argv() {
    let invocations = vec![
        HelperInvocation::Inspect,
        HelperInvocation::Probe,
        HelperInvocation::Cycle,
        HelperInvocation::Validate {
            profile: watchdog_native::ProfileId::Primary,
        },
        HelperInvocation::ValidateAll,
        HelperInvocation::RefreshProfile {
            profile: watchdog_native::ProfileId::Pavlovcik,
        },
        HelperInvocation::Adopt,
        HelperInvocation::Export {
            profile: watchdog_native::ProfileId::Primary,
        },
        HelperInvocation::Import {
            profile: watchdog_native::ProfileId::Primary,
            expected_sha256: Some("e".repeat(64)),
            account_hash: "f".repeat(16),
        },
        HelperInvocation::Recover,
        HelperInvocation::RestartDaemon,
        HelperInvocation::Logs { lines: 40 },
        HelperInvocation::Update,
        HelperInvocation::ConfigEnsure,
        HelperInvocation::GatewayReload,
        HelperInvocation::GatewayPool,
        HelperInvocation::GatewayPoolRepair,
        HelperInvocation::GatewayEnsure,
        HelperInvocation::GatewayRestart,
    ];
    assert_eq!(invocations.len(), watchdog_native::ALL_VERBS.len());
    let release =
        ReleasePin::new("a".repeat(40), "b".repeat(64), NativeTarget::LinuxArm64).unwrap();
    let helper = format!(
        "/home/codex/.local/lib/codex-remote-watchdog/releases/{}/linux-arm64/run-helper",
        release.git_sha
    );
    for invocation in invocations {
        let argv = ssh_argv(HostId::Vps, &release, &invocation).unwrap();
        assert_eq!(argv[0], "/usr/bin/ssh");
        assert_eq!(argv[11], "codex@ssh.vps.pavlovcik.com");
        let helper_index = argv.iter().position(|arg| arg == &helper).unwrap();
        let verb_index = helper_index + 1;
        assert_eq!(argv[verb_index], invocation.verb().as_str());
        if vps_wrapped(invocation.verb()) {
            assert_eq!(
                helper_index,
                22 + vps_wrapper_write_paths("/home/codex", invocation.verb()).len()
            );
            assert_eq!(argv[12], "systemd-run");
            assert!(argv.contains(&"--wait".to_owned()));
            assert!(argv.contains(&"--pipe".to_owned()));
            assert!(argv.contains(&"--collect".to_owned()));
            assert!(argv.contains(&"--property=PrivateUsers=yes".to_owned()));
            assert!(argv.contains(&"--property=ProtectSystem=strict".to_owned()));
            assert!(argv.contains(&"--property=ProtectHome=read-only".to_owned()));
            assert!(argv.contains(&"--setenv=HOME=/home/codex".to_owned()));
            for path in vps_wrapper_write_paths("/home/codex", invocation.verb()) {
                assert!(argv.contains(&format!("--property=ReadWritePaths=-{path}")));
            }
            assert_eq!(&argv[helper_index - 1], "--");
            assert!(!argv.contains(&"sh".to_owned()));
        } else {
            assert_eq!(helper_index, 12);
            assert!(!argv.contains(&"systemd-run".to_owned()));
        }
        for arg in argv {
            assert!(!arg.contains(';') && !arg.contains('$') && !arg.contains(' '));
        }
        let mac = ssh_argv(
            HostId::Mac,
            &ReleasePin::new("a".repeat(40), "b".repeat(64), NativeTarget::MacosArm64).unwrap(),
            &invocation,
        )
        .unwrap();
        assert!(!mac.contains(&"systemd-run".to_owned()));
    }
}

#[test]
fn malformed_or_free_form_helper_arguments_are_denied() {
    assert!(HelperInvocation::parse(&["unknown".to_owned()]).is_err());
    assert!(HelperInvocation::parse(&["cycle".to_owned(), "extra".to_owned()]).is_err());
    assert!(HelperInvocation::parse(&["validate".to_owned(), "not-a-profile".to_owned()]).is_err());
    assert!(HelperInvocation::parse(&[
        "import".to_owned(),
        "primary".to_owned(),
        "not-a-hash".to_owned(),
        "f".repeat(16),
    ])
    .is_err());
    assert!(HelperInvocation::parse(&["logs".to_owned(), "201".to_owned()]).is_err());

    let parsed = HelperInvocation::parse(&["validate".to_owned(), "primary".to_owned()]).unwrap();
    assert_eq!(parsed.verb(), Verb::Validate);
}

#[test]
fn m04_missing_destination_sentinel_is_only_an_import_expected_hash() {
    for host in [HostId::Vps, HostId::Mac] {
        let release =
            ReleasePin::new("a".repeat(40), "b".repeat(64), host.native_target()).unwrap();
        let invocation = HelperInvocation::Import {
            profile: watchdog_native::ProfileId::Pavlovcik,
            expected_sha256: None,
            account_hash: "c".repeat(16),
        };
        let argv = ssh_argv(host, &release, &invocation).unwrap();
        assert_eq!(
            &argv[argv.len() - 4..],
            ["import", "pavlovcik", "-", &"c".repeat(16)]
        );
        for expected in ["-", "--option", "-n", "hash;exit"] {
            let malformed = HelperInvocation::Import {
                profile: watchdog_native::ProfileId::Pavlovcik,
                expected_sha256: Some(expected.to_owned()),
                account_hash: "c".repeat(16),
            };
            assert!(ssh_argv(host, &release, &malformed).is_err());
        }
        let malformed = HelperInvocation::Import {
            profile: watchdog_native::ProfileId::Pavlovcik,
            expected_sha256: None,
            account_hash: "--option".to_owned(),
        };
        assert!(ssh_argv(host, &release, &malformed).is_err());
    }
}
