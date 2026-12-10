use serde_json::{json, Value};
use watchdog_native::protocol::{
    classify_probe, codex_version_status, ProbeInput, ProbeReport, ProbeStatus, UsageValidation,
    ValidationClass,
};
use watchdog_native::router::{
    build_request, parse_model_decision, resolve_repair, rule_action, RepairAction,
    RepairDecisionSource, RepairStateFacts, GATEWAY_DECISION_ENDPOINT, MODEL_ACTION_CONFIDENCE,
    REPAIR_ACTIONS, REPAIR_DECISION_MODEL, REPAIR_DECISION_RESOLVED_MODEL,
};
use watchdog_native::ProfileId;

const LIVE_ACTIONS: [RepairAction; 4] = [
    RepairAction::HostRestartDaemon,
    RepairAction::HostAdoptCredential,
    RepairAction::HostRecover,
    RepairAction::NeedsHuman,
];

fn facts(reason: &str) -> RepairStateFacts {
    RepairStateFacts {
        host: "vps".to_owned(),
        reason: reason.to_owned(),
        relay_status: Some("errored".to_owned()),
        daemon_credential_stale: Some(false),
        app_server_version: Some("1.2.3".to_owned()),
        codex_version: Some("1.2.3".to_owned()),
        daemon_log_tail: Some("fixture log".to_owned()),
        pool_state: Some("ok".to_owned()),
        recovery_attempts: 1,
    }
}

#[test]
fn fixed_repair_reasons_never_consume_a_model_answer() {
    assert_eq!(
        rule_action("codexPool=dead_slot helper=2"),
        Some(RepairAction::HostRepairPool)
    );
    assert_eq!(
        rule_action("helper_error detail=x"),
        Some(RepairAction::HostRecover)
    );
    assert_eq!(
        rule_action("relay=errored consecutiveFailures=3"),
        Some(RepairAction::HostRestartDaemon)
    );
    assert_eq!(
        rule_action("catalog_missing_model"),
        Some(RepairAction::HostEnsureConfig)
    );
    assert_eq!(rule_action("relay=errored"), None);

    let decision = resolve_repair(
        &facts("relay=errored consecutiveFailures=3"),
        Some(&json!({"answers":{"repair_action":{"choice":"needs_human","confidence":1.0}}})),
    );
    assert_eq!(decision.action, RepairAction::HostRestartDaemon);
    assert_eq!(decision.source, RepairDecisionSource::Rule);
    assert_eq!(decision.confidence, 1.0);
}

#[test]
fn open_case_threshold_defers_low_confidence_and_accepts_confident_choice() {
    let low = json!({
        "answers": {
            "repair_action": {
                "choice": "host_adopt_credential",
                "confidence": MODEL_ACTION_CONFIDENCE - 0.01,
                "probabilities": {"host_adopt_credential": MODEL_ACTION_CONFIDENCE - 0.01}
            }
        }
    });
    let decision = resolve_repair(&facts("relay=errored"), Some(&low));
    assert_eq!(decision.action, RepairAction::NeedsHuman);
    assert_eq!(decision.source, RepairDecisionSource::Defer);

    let high = json!({
        "answers": {
            "repair_action": {
                "choice": "host_adopt_credential",
                "confidence": MODEL_ACTION_CONFIDENCE,
                "probabilities": {"host_adopt_credential": MODEL_ACTION_CONFIDENCE}
            }
        }
    });
    assert_eq!(
        parse_model_decision(&high).unwrap().action,
        RepairAction::HostAdoptCredential
    );
    let decision = resolve_repair(&facts("relay=errored"), Some(&high));
    assert_eq!(decision.action, RepairAction::HostAdoptCredential);
    assert_eq!(decision.source, RepairDecisionSource::Model);
}

#[test]
fn malformed_or_out_of_range_model_answers_defer() {
    for answer in [
        json!({}),
        json!({"answers":{"repair_action":{"choice":"unknown","confidence":0.9}}}),
        json!({"answers":{"repair_action":{"choice":"host_recover","confidence":-0.1}}}),
        json!({"answers":{"repair_action":{"choice":"host_recover","confidence":1.2}}}),
    ] {
        assert!(parse_model_decision(&answer).is_none());
        let decision = resolve_repair(&facts("relay=errored"), Some(&answer));
        assert_eq!(decision.action, RepairAction::NeedsHuman);
        assert_eq!(decision.source, RepairDecisionSource::Defer);
    }
}

#[test]
fn repair_decision_fixture_matches_the_rule_boundary() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/repair-decision-cases.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert!(cases.len() >= 40);
    let mut model_cases = 0;
    for case in cases {
        let reason = case["reason"].as_str().unwrap();
        let expected = RepairAction::parse(case["expected"].as_str().unwrap()).unwrap();
        assert!(REPAIR_ACTIONS.contains(&expected));
        match case["kind"].as_str().unwrap() {
            "fixed_rule" => {
                assert_eq!(rule_action(reason), Some(expected), "{}", case["id"]);
            }
            "model" => {
                assert_eq!(reason, "relay=errored", "{}", case["id"]);
                assert!(rule_action(reason).is_none(), "{}", case["id"]);
                assert!(LIVE_ACTIONS.contains(&expected), "{}", case["id"]);
                model_cases += 1;
            }
            other => panic!("unknown case kind {other}"),
        }
    }
    assert!(model_cases >= 40);
    let request = build_request(&facts("relay=errored"));
    assert_eq!(request["model"], REPAIR_DECISION_MODEL);
}

#[test]
fn repair_decision_route_is_the_ubiquity_gateway_decisions_surface() {
    assert_eq!(GATEWAY_DECISION_ENDPOINT, "https://ai.ubq.fi/v1/decisions");
    assert_eq!(REPAIR_DECISION_MODEL, "~liquid/d1-ultra-latest");
    assert_eq!(REPAIR_DECISION_RESOLVED_MODEL, "liquid/d1.3-ultra-20261130");
    assert!(!GATEWAY_DECISION_ENDPOINT.contains("openrouter.ai"));
}

#[test]
fn model_request_is_typed_and_carries_no_credentials() {
    let request = build_request(&facts("relay=errored"));
    assert_eq!(request["model"], "~liquid/d1-ultra-latest");
    assert_eq!(request["questions"]["repair_action"]["type"], "choice");
    let criteria = request["questions"]["repair_action"]["criteria"]
        .as_object()
        .unwrap();
    assert_eq!(criteria.len(), 4);
    for action in [
        "host_restart_daemon",
        "host_adopt_credential",
        "host_recover",
        "needs_human",
    ] {
        assert!(
            criteria.contains_key(action),
            "missing live option {action}"
        );
    }
    assert!(!criteria.contains_key("host_repair_pool"));
    assert!(!criteria.contains_key("host_ensure_config"));
    let text = request.to_string();
    assert!(!text.contains("access_token"));
    assert!(!text.contains("refresh_token"));
}

#[test]
fn probe_wire_fields_keep_null_optional_and_unknown_values() {
    let report = ProbeReport {
        status: ProbeStatus::DaemonDown,
        socket_present: false,
        codex_path: None,
        codex_version: None,
        app_server_version: None,
        managed_codex_version: None,
        initialize_ms: None,
        remote_control: None,
        account: None,
        rate_limits: None,
        threads: None,
        daemon_credential: None,
        catalog: None,
        detail: None,
        extra: serde_json::Map::from_iter([("futureMetric".to_owned(), json!(9))]),
    };
    let value = serde_json::to_value(&report).unwrap();
    assert_eq!(value["status"], "daemon_down");
    assert!(value.get("codexPath").is_some());
    assert!(value["codexPath"].is_null());
    assert!(value.get("managedCodexVersion").is_none());
    assert!(value.get("daemonCredential").is_none());
    assert!(value.get("catalog").is_none());
    assert_eq!(value["futureMetric"], 9);

    let decoded: ProbeReport = serde_json::from_value(value).unwrap();
    assert_eq!(decoded, report);
    assert_eq!(
        classify_probe(&ProbeInput {
            ssh_exit_code: Some(255),
            timed_out: false,
            report: Some(report.clone()),
        }),
        ProbeStatus::Unreachable
    );
    assert_eq!(
        classify_probe(&ProbeInput {
            ssh_exit_code: None,
            timed_out: true,
            report: Some(report),
        }),
        ProbeStatus::Timeout
    );
}

#[test]
fn usage_profile_uses_the_frozen_wire_token() {
    let validation = UsageValidation {
        profile: ProfileId::Pavlovcik,
        class: ValidationClass::Unknown,
        http_status: None,
        detail: Some("deferred".to_owned()),
        extra: Default::default(),
    };
    let value = serde_json::to_value(validation).unwrap();
    assert_eq!(value["profile"], "pavlovcik");
    assert_eq!(value["class"], "unknown");
    assert!(value["httpStatus"].is_null());
    let status = codex_version_status(Some("1.2.3"), Some("1.2.4"));
    assert_eq!(status.skew, Some(true));
    assert!(!status.restart);
}

#[test]
fn tri_state_probe_options_preserve_absent_null_and_value() {
    fn report() -> ProbeReport {
        ProbeReport {
            status: ProbeStatus::Ok,
            socket_present: true,
            codex_path: Some("/fixture/codex".to_owned()),
            codex_version: Some("0.163.0".to_owned()),
            app_server_version: Some("0.163.0".to_owned()),
            managed_codex_version: None,
            initialize_ms: Some(4),
            remote_control: None,
            account: None,
            rate_limits: None,
            threads: None,
            daemon_credential: None,
            catalog: None,
            detail: None,
            extra: Default::default(),
        }
    }

    let absent = serde_json::to_value(report()).unwrap();
    for key in ["managedCodexVersion", "daemonCredential", "catalog"] {
        assert!(absent.get(key).is_none(), "{key} absent was serialized");
    }
    let decoded: ProbeReport = serde_json::from_value(absent).unwrap();
    assert!(decoded.managed_codex_version.is_none());
    assert!(decoded.daemon_credential.is_none());
    assert!(decoded.catalog.is_none());

    let mut explicit_null = serde_json::to_value(report()).unwrap();
    explicit_null["managedCodexVersion"] = serde_json::Value::Null;
    explicit_null["daemonCredential"] = serde_json::Value::Null;
    explicit_null["catalog"] = serde_json::Value::Null;
    let decoded: ProbeReport = serde_json::from_value(explicit_null).unwrap();
    assert_eq!(decoded.managed_codex_version, Some(None));
    assert_eq!(decoded.daemon_credential, Some(None));
    assert_eq!(decoded.catalog, Some(None));
    let roundtrip = serde_json::to_value(decoded).unwrap();
    for key in ["managedCodexVersion", "daemonCredential", "catalog"] {
        assert!(roundtrip.get(key).is_some_and(serde_json::Value::is_null));
    }

    let mut explicit_value = serde_json::to_value(report()).unwrap();
    explicit_value["managedCodexVersion"] = json!("0.162.1");
    explicit_value["daemonCredential"] = json!({
        "daemonStartedMs": 10,
        "credentialMtimeMs": 20,
        "stale": false
    });
    explicit_value["catalog"] = json!({
        "status": "catalog_missing_model",
        "activeProvider": "uos",
        "configuredModel": "fixture",
        "configuredModelPresent": true,
        "modelCount": 1,
        "providerCatalogUrlSet": true,
        "providerCatalogUrlIsGateway": true,
        "apiKeyModelDiscovery": true,
        "detail": null
    });
    let decoded: ProbeReport = serde_json::from_value(explicit_value).unwrap();
    assert_eq!(
        decoded.managed_codex_version,
        Some(Some("0.162.1".to_owned()))
    );
    assert_eq!(
        decoded
            .daemon_credential
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .stale,
        false
    );
    assert_eq!(
        decoded
            .catalog
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .model_count,
        Some(1)
    );
    let roundtrip = serde_json::to_value(decoded).unwrap();
    assert_eq!(roundtrip["managedCodexVersion"], "0.162.1");
    assert_eq!(roundtrip["daemonCredential"]["daemonStartedMs"], 10);
    assert_eq!(roundtrip["catalog"]["activeProvider"], "uos");
}
