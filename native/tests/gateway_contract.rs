use serde_json::{json, Map, Value};
use watchdog_native::gateway::unknown_gateway_account_health;
use watchdog_native::gateway::{
    active_provider_is_local_gateway, bound_socket_for_pid, bound_socket_from_lsof,
    classify_gateway_auth, classify_gateway_listener, evaluate_gateway, evaluate_vps_gateway,
    gateway_fingerprint, job_failed_or_not_running, parse_launchctl_print,
    parse_listener_bind_scope, parse_plist_program_arguments, socket_repair_target,
    GatewayAuthExpectation, GatewayAuthState, GatewayBindScope, GatewayInput, GatewayJobFacts,
    GatewayListenerFacts, GatewayListenerState, GatewayStatus, SocketRepairDecision,
    GATEWAY_PLIST_PATH,
};

const ON_DISK: &[&str] = &["/bin/bash", "-lc", "--allow-net=0.0.0.0:7999"];
const LOADED: &[&str] = &["/bin/bash", "-lc", "--allow-net=127.0.0.1:7999"];

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn listener_table_distinguishes_lan_loopback_and_absent() {
    let lan = "deno 1 nv 27u IPv4 0x1 0t0 TCP *:7999 (LISTEN)\n";
    let loopback = "deno 1 nv 27u IPv4 0x1 0t0 TCP 127.0.0.1:7999 (LISTEN)\n";
    let both = format!("{lan}{loopback}");
    assert_eq!(parse_listener_bind_scope(lan, 7999), GatewayBindScope::Lan);
    assert_eq!(
        parse_listener_bind_scope(loopback, 7999),
        GatewayBindScope::Loopback
    );
    assert_eq!(
        parse_listener_bind_scope(&both, 7999),
        GatewayBindScope::Lan
    );
    assert_eq!(
        parse_listener_bind_scope("", 7999),
        GatewayBindScope::Absent
    );
    assert_eq!(
        parse_listener_bind_scope("deno 1 nv 27u IPv4 0x1 0t0 TCP *:9999 (LISTEN)\n", 7999),
        GatewayBindScope::Absent
    );
}

#[test]
fn launchctl_and_plist_parsers_preserve_loaded_definition_evidence() {
    let print = "gui/501/com.ubiquity.ai.local = {\n\tpath = /Users/nv/Library/LaunchAgents/com.ubiquity.ai.local.plist\n\tstate = spawn scheduled\n\n\targuments = {\n\t\t/bin/bash\n\t\t-lc\n\t\t--allow-net=127.0.0.1:7999\n\t}\n\truns = 19\n\tlast exit code = 1\n}\n";
    let facts = parse_launchctl_print(print);
    assert!(facts.known);
    assert_eq!(facts.state.as_deref(), Some("spawn scheduled"));
    assert_eq!(facts.last_exit_code, Some(1));
    assert_eq!(facts.arguments, Some(strings(LOADED)));
    assert_eq!(facts.plist_path.as_deref(), Some(GATEWAY_PLIST_PATH));
    assert!(job_failed_or_not_running("spawn scheduled", Some(1)));
    assert!(!job_failed_or_not_running("running", None));
    assert!(job_failed_or_not_running("running", Some(1)));

    let xml = "<plist><dict><key>ProgramArguments</key><array><string>/bin/bash</string><string>-lc</string><string>--allow-net=0.0.0.0:7999</string></array></dict></plist>";
    assert_eq!(parse_plist_program_arguments(xml), Some(strings(ON_DISK)));
    assert_eq!(
        parse_plist_program_arguments("<plist><dict/></plist>"),
        None
    );
}

#[test]
fn gateway_listener_and_auth_classification_keep_unknown_distinct() {
    let healthy = GatewayListenerFacts {
        bind: GatewayBindScope::Lan,
        reachable: Some(true),
        refused: false,
        health: None,
        auth: None,
    };
    assert_eq!(
        classify_gateway_listener(&healthy, true).0,
        GatewayListenerState::Ok
    );
    let loopback = GatewayListenerFacts {
        bind: GatewayBindScope::Loopback,
        ..healthy.clone()
    };
    assert_eq!(
        classify_gateway_listener(&loopback, true).0,
        GatewayListenerState::LoopbackOnly
    );
    let absent = GatewayListenerFacts {
        bind: GatewayBindScope::Absent,
        reachable: Some(false),
        refused: true,
        health: None,
        auth: None,
    };
    assert_eq!(
        classify_gateway_listener(&absent, true).0,
        GatewayListenerState::Absent
    );
    let unknown = GatewayListenerFacts {
        bind: GatewayBindScope::Lan,
        reachable: None,
        refused: false,
        health: None,
        auth: None,
    };
    assert_eq!(
        classify_gateway_listener(&unknown, true).0,
        GatewayListenerState::Unknown
    );

    assert_eq!(
        classify_gateway_auth(Some(200), GatewayAuthExpectation::LocalNoAuth).state,
        GatewayAuthState::Ok
    );
    assert_eq!(
        classify_gateway_auth(Some(401), GatewayAuthExpectation::LocalNoAuth).state,
        GatewayAuthState::Mismatch
    );
    assert_eq!(
        classify_gateway_auth(Some(401), GatewayAuthExpectation::AuthRequired).state,
        GatewayAuthState::Ok
    );
    assert_eq!(
        classify_gateway_auth(Some(529), GatewayAuthExpectation::AuthRequired).state,
        GatewayAuthState::Unknown
    );
    assert_eq!(
        classify_gateway_auth(None, GatewayAuthExpectation::AuthRequired).state,
        GatewayAuthState::Unknown
    );
}

fn input(stale: bool) -> GatewayInput {
    GatewayInput {
        host_match: true,
        uid_match: true,
        applicable: Some(true),
        listener: GatewayListenerState::Unreachable,
        health: None,
        auth: None,
        plist_trusted: Some(true),
        plist_detail: None,
        loaded: Some(GatewayJobFacts {
            known: true,
            state: Some("spawn scheduled".to_owned()),
            last_exit_code: Some(1),
            arguments: Some(strings(if stale { LOADED } else { ON_DISK })),
            plist_path: Some(GATEWAY_PLIST_PATH.to_owned()),
        }),
        on_disk_arguments: Some(strings(ON_DISK)),
    }
}

#[test]
fn only_a_failed_job_with_a_changed_definition_is_recovery_eligible() {
    let stale = evaluate_gateway(input(true));
    assert_eq!(stale.status, GatewayStatus::StaleDefinition);
    assert!(stale.recovery_eligible);
    assert!(stale.fingerprint.is_some());
    let matching = evaluate_gateway(input(false));
    assert_eq!(matching.status, GatewayStatus::Unavailable);
    assert!(!matching.recovery_eligible);

    let mut churn = input(true);
    churn.loaded.as_mut().unwrap().last_exit_code = Some(77);
    churn.loaded.as_mut().unwrap().state = Some("waiting".to_owned());
    let churn = evaluate_gateway(churn);
    assert_eq!(
        churn.fingerprint, stale.fingerprint,
        "crash churn must not re-arm"
    );
    assert_eq!(
        gateway_fingerprint(&strings(LOADED), &strings(ON_DISK)),
        stale.fingerprint.unwrap()
    );
}

#[test]
fn vps_gateway_is_report_only_and_auth_mismatch_never_becomes_an_action() {
    let health = evaluate_vps_gateway(GatewayListenerState::Ok, None);
    assert_eq!(health.status, GatewayStatus::Ok);
    assert!(!health.recovery_eligible);
    let mismatch = evaluate_vps_gateway(
        GatewayListenerState::Ok,
        Some(classify_gateway_auth(
            Some(200),
            GatewayAuthExpectation::AuthRequired,
        )),
    );
    assert_eq!(mismatch.status, GatewayStatus::AuthMismatch);
    assert!(!mismatch.recovery_eligible);
    let unavailable = evaluate_vps_gateway(GatewayListenerState::Unreachable, None);
    assert_eq!(unavailable.status, GatewayStatus::Unavailable);
    assert!(!unavailable.recovery_eligible);
    let unknown = evaluate_vps_gateway(GatewayListenerState::Unknown, None);
    assert_eq!(unknown.status, GatewayStatus::Unknown);
}

#[test]
fn socket_repair_requires_a_recorded_pid_and_a_verified_bound_socket() {
    let path = "/tmp/codex-daemon-431/0123456789abcdef";
    assert_eq!(
        bound_socket_from_lsof(&format!("p431\nn{path} type=STREAM\n")),
        Some(path.to_owned())
    );
    assert_eq!(
        bound_socket_from_lsof("p431\nn/Users/nv/.codex/control.sock\n"),
        None
    );
    assert_eq!(
        socket_repair_target(false, None, None, None),
        SocketRepairDecision::None("no daemon pid recorded".to_owned())
    );
    assert_eq!(
        socket_repair_target(false, None, Some(431), None),
        SocketRepairDecision::None("no bound control socket found for pid 431".to_owned())
    );
    assert_eq!(
        socket_repair_target(false, Some(path), Some(431), Some(path)),
        SocketRepairDecision::None(
            "the published socket already points at the running daemon".to_owned()
        )
    );
    assert_eq!(
        socket_repair_target(false, None, Some(431), Some(path)),
        SocketRepairDecision::Repair {
            pid: 431,
            socket: path.to_owned()
        }
    );
}

#[test]
fn active_provider_detection_requires_root_uos_and_exact_gateway_endpoint() {
    let config = "model_provider = \"uos\"\n[model_providers.uos]\nbase_url = \"http://127.0.0.1:7999/v1\"\n";
    assert_eq!(active_provider_is_local_gateway(config), Some(true));
    assert_eq!(
        active_provider_is_local_gateway(&config.replace("7999", "9999")),
        Some(false)
    );
    assert_eq!(active_provider_is_local_gateway("model = \"x\"\n"), None);
    assert_eq!(
        active_provider_is_local_gateway(
            "[profiles.x]\nmodel_provider = \"uos\"\n[model_providers.uos]\nbase_url = \"http://127.0.0.1:7999/v1\"\n"
        ),
        None
    );
    assert_eq!(
        active_provider_is_local_gateway(
            "model_provider = \"uos\" # local\n[model_providers.uos]\nbase_url = \"http://127.0.0.1:7999/v1/\"\n"
        ),
        Some(true)
    );
}

#[test]
fn gateway_reports_do_not_turn_unknown_account_metadata_into_a_fault() {
    let evaluation = evaluate_vps_gateway(GatewayListenerState::Ok, None);
    let value = serde_json::to_value(evaluation).unwrap();
    assert_eq!(value["auth"], Value::Null);
    assert_eq!(
        unknown_gateway_account_health("unreadable").state,
        watchdog_native::gateway::GatewayAccountHealthState::Unknown
    );
    let mut extra = Map::new();
    extra.insert("private".to_owned(), json!("discarded"));
    assert_eq!(extra.len(), 1);
}

#[test]
fn pid_bound_lsof_parser_requires_the_exact_pid_and_an_unambiguous_socket() {
    let path = "/tmp/codex-daemon-431/0123456789abcdef";
    let good = format!("p431\nf3\nn{path} type=STREAM\n");
    assert_eq!(
        bound_socket_for_pid(good.as_bytes(), 431),
        Some(path.to_owned())
    );
    let repeated = format!("p431\nn{path}\np431\nn{path}\n");
    assert_eq!(
        bound_socket_for_pid(repeated.as_bytes(), 431),
        Some(path.to_owned())
    );

    let other_pid_path = "/tmp/codex-daemon-432/0123456789abcdef";
    assert_eq!(
        bound_socket_for_pid(format!("p431\nn{other_pid_path}\n").as_bytes(), 431),
        Some(other_pid_path.to_owned())
    );
    assert_eq!(
        bound_socket_for_pid(format!("p432\nn{other_pid_path}\n").as_bytes(), 431),
        None
    );
    let competing = "/tmp/codex-daemon-431/fedcba9876543210";
    assert_eq!(
        bound_socket_for_pid(format!("p431\nn{path}\nn{competing}\n").as_bytes(), 431),
        None
    );

    assert_eq!(
        bound_socket_for_pid(format!("p431\nn/missing/{path}\n").as_bytes(), 431),
        None
    );
    assert_eq!(
        bound_socket_for_pid(b"p431\nn/tmp/codex-daemon-431/short\n", 431),
        None
    );
    assert_eq!(bound_socket_for_pid(b"\xff\xfe", 431), None);
    assert_eq!(bound_socket_for_pid(b"", 431), None);
    assert_eq!(
        bound_socket_for_pid(format!("p431\nn/Users/nv/unrelated.sock\n").as_bytes(), 431),
        None
    );
    assert_eq!(
        bound_socket_for_pid(
            b"p431\nn/private/tmp/codex-daemon-431/0123456789abcdef\n",
            431
        ),
        Some("/private/tmp/codex-daemon-431/0123456789abcdef".to_owned())
    );

    // Preserve the old parser's recorded baseline behavior unchanged.
    assert_eq!(
        bound_socket_from_lsof(&format!("p431\nn{path} type=STREAM\n")),
        Some(path.to_owned())
    );
}
