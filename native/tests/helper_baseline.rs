use serde_json::Value;
use watchdog_native::credentials::{
    classify_usage_status, helper_policy_blocks, parse_access_only_request, project_access,
    usage_payload_looks_valid, AccessOperation, CredentialMode,
};
use watchdog_native::gateway::{
    diagnose_gateway_auth, evaluate_vps_gateway, parse_gateway_account_health,
    parse_gateway_pool_facts, GatewayNativeAuth,
};
use watchdog_native::verb::Verb;

fn corpus() -> Value {
    serde_json::from_str(include_str!("../../verification/baseline.json")).unwrap()
}

fn cases() -> Vec<Value> {
    corpus()["cases"].as_array().unwrap().clone()
}

fn encode(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

#[test]
fn h_owned_baseline_cases_match_the_authoritative_typescript_values() {
    let mut checked = Vec::new();
    for case in cases() {
        let id = case["id"].as_str().unwrap();
        let operation = case["operation"].as_str().unwrap();
        let input = &case["input"];
        let expected = &case["expected"];
        let actual = match operation {
            "classifyUsageStatus" => {
                classify_usage_status(input["status"].as_u64().unwrap() as u16).as_json_for_test()
            }
            "usagePayloadLooksValid" => Value::Bool(usage_payload_looks_valid(&input["value"])),
            "parseGatewayPoolFacts" => {
                serde_json::to_value(parse_gateway_pool_facts(&input["value"])).unwrap()
            }
            "parseGatewayAccountHealth+diagnoseGatewayAuth" => {
                let health = parse_gateway_account_health(
                    &input["upstream"],
                    &input["capacity"],
                    &input["identities"],
                    input["nowMs"].as_i64().unwrap(),
                );
                let native: Vec<GatewayNativeAuth> = input["nativeAuth"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|entry| GatewayNativeAuth {
                        account_id_hash: entry["accountIdHash"].as_str().map(str::to_owned),
                        native: entry["native"].as_bool().unwrap(),
                        valid: entry["valid"].as_bool().unwrap(),
                    })
                    .collect();
                let diagnosis = diagnose_gateway_auth(Some(&health), &native);
                serde_json::json!({
                    "health": health,
                    "diagnosis": diagnosis,
                })
            }
            "evaluateVpsGateway" => {
                let listener = match input["listener"].as_str().unwrap() {
                    "ok" => watchdog_native::gateway::GatewayListenerState::Ok,
                    "loopback_only" => watchdog_native::gateway::GatewayListenerState::LoopbackOnly,
                    "absent" => watchdog_native::gateway::GatewayListenerState::Absent,
                    "unreachable" => watchdog_native::gateway::GatewayListenerState::Unreachable,
                    _ => watchdog_native::gateway::GatewayListenerState::Unknown,
                };
                serde_json::to_value(evaluate_vps_gateway(listener, None)).unwrap()
            }
            "credentialMutationBlocked" => {
                Value::Bool(watchdog_native::credentials::credential_mutation_blocked(
                    Verb::parse(input["op"].as_str().unwrap()).unwrap(),
                ))
            }
            "helperPolicyBlocks" => {
                let verb = Verb::parse(input["op"].as_str().unwrap()).unwrap();
                let bytes = input
                    .get("envelope")
                    .filter(|value| !value.is_null())
                    .map(encode);
                Value::Bool(helper_policy_blocks(
                    verb,
                    input["credentialPolicy"].as_str(),
                    bytes.as_deref(),
                ))
            }
            "projectAccess" => {
                let bytes = encode(&input["credential"]);
                let result = project_access(&bytes, input["nowMs"].as_i64().unwrap());
                result
                    .map(|auth| serde_json::to_value(auth).unwrap())
                    .unwrap_or(Value::Null)
            }
            _ if id.starts_with("policy.access-only-") => {
                let bytes = encode(&input["envelope"]);
                let verb = Verb::parse(input["op"].as_str().unwrap()).unwrap();
                let parsed =
                    parse_access_only_request(&bytes, AccessOperation::from_verb(verb).unwrap())
                        .is_ok();
                Value::Bool(!parsed)
            }
            _ => continue,
        };
        assert_eq!(
            &actual, expected,
            "case {id} mismatch; corpus input {}",
            input
        );
        checked.push(id.to_owned());
    }
    for required in [
        "usage.200",
        "usage.401",
        "usage.429",
        "usage.challenge-body",
        "pool.healthy",
        "pool.expired",
        "pool.empty",
        "pool.unknown",
        "gateway.native-drift",
        "gateway.independent",
        "gateway.stale",
        "gateway.cohort-mismatch",
        "gateway.unreachable",
        "policy.recover-host-local",
        "policy.recover-unknown",
        "policy.access-only-export",
        "policy.access-only-adopt",
        "access.projection",
        "access.expired",
        "access.identity-mismatch",
    ] {
        assert!(
            checked.iter().any(|id| id == required),
            "missing {required}"
        );
    }
}

trait JsonClass {
    fn as_json_for_test(&self) -> Value;
}
impl JsonClass for watchdog_native::protocol::ValidationClass {
    fn as_json_for_test(&self) -> Value {
        serde_json::to_value(self).unwrap()
    }
}

#[test]
fn access_projection_is_exact_and_never_carries_a_refresh_capable_secret() {
    let value = serde_json::json!({
        "auth_mode": "chatgpt",
        "tokens": {
            "access_token": "e30.eyJleHAiOjE4MDAwMDAwNjAsImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6eyJjaGF0Z3B0X2FjY291bnRfaWQiOiJmYWJyaWNhdGVkLWFjY291bnQiLCJjaGF0Z3B0X3VzZXJfaWQiOiJmYWJyaWNhdGVkLXVzZXIifX0.fabricated",
            "account_id": "fabricated-account",
            "refresh_token": "FABRICATED-NONFUNCTIONAL-REFRESH"
        },
        "last_refresh": "2027-01-15T07:00:00.000Z"
    });
    let auth = project_access(&encode(&value), 1_800_000_000_000).unwrap();
    assert_eq!(auth.tokens.refresh_token, "");
    assert_eq!(auth.tokens.id_token, auth.tokens.access_token);
    assert_eq!(auth.tokens.account_id, "fabricated-account");
    let identity = watchdog_native::credentials::access_identity(&encode(&value)).unwrap();
    assert_eq!(identity.mode, CredentialMode::Chatgpt);
    assert!(!format!("{auth:?}").contains("FABRICATED-NONFUNCTIONAL-REFRESH"));
    assert!(!format!("{auth:?}").contains(&identity.access));
    assert!(!format!("{identity:?}").contains(&identity.access));
    assert!(!format!("{identity:?}").contains(&identity.account));
    assert!(!format!("{identity:?}").contains(&identity.user));

    let mut explicit_null = serde_json::to_value(&auth).unwrap();
    explicit_null["last_refresh"] = Value::Null;
    assert!(watchdog_native::credentials::external_auth_from_bytes(
        &encode(&explicit_null),
        1_900_000_000_000
    )
    .is_none());
}

fn gateway_health(
    source_state: &str,
    failure_status: Value,
    owner: Value,
    identity_account: String,
) -> serde_json::Value {
    let cohort = "c".repeat(64);
    let health = parse_gateway_account_health(
        &serde_json::json!({
            "auth": {
                "account_count": 1,
                "accounts": [{"slot": 1, "native_owner_codex_home": owner}]
            }
        }),
        &serde_json::json!({
            "cache_state": "live",
            "sources": [{
                "source": "codex",
                "slot": 1,
                "state": source_state,
                "failure_status": failure_status,
                "account_cohort_id": cohort
            }]
        }),
        &serde_json::json!({
            "data": [{
                "slot": 1,
                "account_id_hash": identity_account,
                "account_cohort_id": cohort
            }]
        }),
        1_800_000_000_000,
    );
    serde_json::to_value(health).unwrap()
}

#[test]
fn gateway_genuine_positive_joins_prove_drift_healthy_independent_and_bound_owner() {
    let account = "a".repeat(64);
    let native = vec![GatewayNativeAuth {
        account_id_hash: Some(account[..16].to_owned()),
        native: true,
        valid: true,
    }];

    let drift_health: watchdog_native::gateway::GatewayAccountHealth =
        serde_json::from_value(gateway_health(
            "unavailable",
            serde_json::json!(401),
            Value::Null,
            account.clone(),
        ))
        .unwrap();
    let drift = diagnose_gateway_auth(Some(&drift_health), &native);
    assert_eq!(
        drift.state,
        watchdog_native::gateway::GatewayAuthDiagnosisState::AuthDrift
    );
    assert_eq!(drift.failed_slots, vec![1]);
    assert_eq!(drift.drift_slots, vec![1]);

    let independent_health: watchdog_native::gateway::GatewayAccountHealth =
        serde_json::from_value(gateway_health(
            "available",
            Value::Null,
            Value::Null,
            "b".repeat(64),
        ))
        .unwrap();
    assert_eq!(
        independent_health.state,
        watchdog_native::gateway::GatewayAccountHealthState::Ok
    );
    assert_eq!(
        diagnose_gateway_auth(Some(&independent_health), &native).state,
        watchdog_native::gateway::GatewayAuthDiagnosisState::Ok
    );

    let bound_health: watchdog_native::gateway::GatewayAccountHealth =
        serde_json::from_value(gateway_health(
            "available",
            Value::Null,
            Value::String("/home/codex/.codex".to_owned()),
            account,
        ))
        .unwrap();
    assert_eq!(
        bound_health.slots[0].native_owner_codex_home.as_deref(),
        Some("/home/codex/.codex")
    );
    assert_eq!(
        diagnose_gateway_auth(Some(&bound_health), &[]).state,
        watchdog_native::gateway::GatewayAuthDiagnosisState::Ok
    );
}

#[test]
fn persisted_capacity_is_fresh_only_with_matching_source_observation() {
    let cohort = "c".repeat(64);
    let account = "a".repeat(64);
    let observed = |source_observed: Value| {
        parse_gateway_account_health(
            &serde_json::json!({
                "auth": {"account_count": 1, "accounts": [{"slot": 1, "native_owner_codex_home": null}]}
            }),
            &serde_json::json!({
                "cache_state": "persisted",
                "snapshot_at_ms": 1_999_000,
                "stale_after_ms": 1_800_000,
                "sources": [{
                    "source": "codex",
                    "slot": 1,
                    "state": "available",
                    "failure_status": null,
                    "account_cohort_id": cohort,
                    "snapshot_at_ms": 1_999_000,
                    "source_observed_at_ms": source_observed
                }]
            }),
            &serde_json::json!({
                "data": [{"slot": 1, "account_id_hash": account, "account_cohort_id": cohort}]
            }),
            2_000_000,
        )
    };
    assert_eq!(
        observed(serde_json::json!(1_999_000)).state,
        watchdog_native::gateway::GatewayAccountHealthState::Ok
    );
    assert_eq!(
        observed(Value::Null).state,
        watchdog_native::gateway::GatewayAccountHealthState::Unknown
    );
}
