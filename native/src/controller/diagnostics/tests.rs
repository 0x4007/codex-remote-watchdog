use super::auth_health::ReadJsonClass;
use super::*;
use crate::process::ProcessOutput;
use serde_json::{json, Value};

const SECRET: &str = "SECRET_SENTINEL_NEVER_SERIALIZE";

fn process_run(
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    timed_out: bool,
    stdout_truncated: bool,
) -> HelperRun {
    HelperRun {
        process: ProcessOutput {
            code,
            timed_out,
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated: false,
            duration_ms: 1,
        },
        envelope: None,
    }
}

fn envelope_run(
    op: Option<&str>,
    ok: Option<bool>,
    detail: Option<&str>,
    fields: Value,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    timed_out: bool,
    stdout_truncated: bool,
) -> HelperRun {
    HelperRun {
        process: ProcessOutput {
            code: Some(0),
            timed_out,
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated: false,
            duration_ms: 1,
        },
        envelope: Some(HelperEnvelope {
            op: op.map(str::to_owned),
            ok,
            detail: detail.map(str::to_owned),
            fields: fields.as_object().cloned().unwrap_or_default(),
        }),
    }
}

fn observe(target: ExecutionTarget, result: &Result<HelperRun, RuntimeError>) -> Observation {
    match result {
        Ok(run) => model::observation_for(target, model::observe_host(run.clone())),
        Err(error) => model::failed_observation(target, model::status_for_runtime_error(*error)),
    }
}

fn record_json(target: ExecutionTarget, result: &Result<HelperRun, RuntimeError>) -> Value {
    let observation = observe(target, result);
    let record = record(target, 1000, 1001, result, &observation);
    serde_json::to_value(record).unwrap()
}

fn report(status: &str) -> Value {
    json!({"status": status, "socketPresent": true})
}

fn pool(state: &str, auth: &str) -> Value {
    json!({
        "state": state,
        "authHealth": {
            "state": auth,
            "slots": [{
                "slot": 1,
                "state": "available",
                "nativeOwnerKnown": true
            }]
        }
    })
}

#[test]
fn runtime_and_process_failures_have_distinct_safe_categories() {
    let target = ExecutionTarget::Remote(HostId::Vps);
    let denied = record_json(target, &Err(RuntimeError::Denied));
    assert_eq!(denied["status"], "helper_error");
    assert_eq!(denied["runtimeError"], "denied");
    assert_eq!(denied["envelope"], "absent");

    let deadline = record_json(target, &Err(RuntimeError::Deadline));
    assert_eq!(deadline["status"], "timeout");
    assert_eq!(deadline["runtimeError"], "deadline");

    let exit78 = record_json(
        target,
        &Ok(process_run(
            Some(78),
            Vec::new(),
            format!("platform=unresolved stage=prepare {SECRET}\n").into_bytes(),
            false,
            false,
        )),
    );
    assert_eq!(exit78["status"], "helper_error");
    assert_eq!(exit78["processCode"], 78);
    assert_eq!(exit78["stage"], "prepare");
    assert!(!exit78.to_string().contains(SECRET));

    let exit255 = record_json(
        target,
        &Ok(process_run(Some(255), Vec::new(), Vec::new(), false, false)),
    );
    assert_eq!(exit255["status"], "unreachable");
    assert_eq!(exit255["processCode"], 255);

    let timed_out = record_json(
        target,
        &Ok(process_run(Some(0), Vec::new(), Vec::new(), true, false)),
    );
    assert_eq!(timed_out["status"], "helper_error");
    assert_eq!(timed_out["timedOut"], true);
    assert_eq!(timed_out["envelope"], "truncated");
}

#[test]
fn envelope_and_health_classes_remain_distinct() {
    let target = ExecutionTarget::Remote(HostId::Vps);
    let malformed = record_json(
        target,
        &Ok(process_run(
            Some(0),
            format!("not-json {SECRET}").into_bytes(),
            Vec::new(),
            false,
            false,
        )),
    );
    assert_eq!(malformed["status"], "helper_error");
    assert_eq!(malformed["envelope"], "malformed");

    let truncated = record_json(
        target,
        &Ok(process_run(Some(0), Vec::new(), Vec::new(), false, true)),
    );
    assert_eq!(truncated["status"], "helper_error");
    assert_eq!(truncated["envelope"], "truncated");

    let wrong_op = record_json(
        target,
        &Ok(envelope_run(
            Some("inspect"),
            Some(true),
            None,
            json!({"protocolVersion": 1, "report": report("ok")}),
            Vec::new(),
            Vec::new(),
            false,
            false,
        )),
    );
    assert_eq!(wrong_op["status"], "helper_error");
    assert_eq!(wrong_op["op"], "inspect");
    assert_eq!(wrong_op["opMatch"], "mismatch");
    assert_eq!(wrong_op["protocolMatch"], "match");

    let wrong_protocol = record_json(
        target,
        &Ok(envelope_run(
            Some("cycle"),
            Some(true),
            None,
            json!({"protocolVersion": 2, "report": report("ok")}),
            Vec::new(),
            Vec::new(),
            false,
            false,
        )),
    );
    assert_eq!(wrong_protocol["status"], "helper_error");
    assert_eq!(wrong_protocol["protocolMatch"], "mismatch");

    let pool_failed = record_json(
        target,
        &Ok(envelope_run(
            Some("cycle"),
            Some(false),
            None,
            json!({
                "protocolVersion": 1,
                "report": report("ok"),
                "pool": pool("dead_slot", "ok")
            }),
            Vec::new(),
            Vec::new(),
            false,
            false,
        )),
    );
    assert_eq!(pool_failed["status"], "ok");
    assert_eq!(pool_failed["report"], "ok");
    assert_eq!(pool_failed["pool"], "dead_slot");
    assert_eq!(pool_failed["authHealth"], "ok");

    let daemon_failed = record_json(
        target,
        &Ok(envelope_run(
            Some("cycle"),
            Some(false),
            None,
            json!({"protocolVersion": 1, "report": report("daemon_down")}),
            Vec::new(),
            Vec::new(),
            false,
            false,
        )),
    );
    assert_eq!(daemon_failed["status"], "daemon_down");
    assert_eq!(daemon_failed["report"], "daemon_down");

    let all_ok = record_json(
        target,
        &Ok(envelope_run(
            Some("cycle"),
            Some(true),
            None,
            json!({
                "protocolVersion": 1,
                "report": report("ok"),
                "pool": pool("ok", "ok")
            }),
            Vec::new(),
            Vec::new(),
            false,
            false,
        )),
    );
    assert_eq!(all_ok["status"], "ok");
    assert_eq!(all_ok["report"], "ok");
    assert_eq!(all_ok["pool"], "ok");
    assert_eq!(all_ok["authHealth"], "ok");
    assert_eq!(all_ok["opMatch"], "match");
    assert_eq!(all_ok["protocolMatch"], "match");
    assert_eq!(all_ok["ok"], true);
}

#[test]
fn supervisor_broker_and_child_facts_are_closed_and_bounded() {
    let target = ExecutionTarget::Remote(HostId::Vps);
    let stderr = format!(
            "watchdog-broker-diagnostic {{\"schema\":1,\"phase\":\"authenticate\",\"cause\":\"denied\",\"error\":\"denied\"}}\n\
             watchdog-confined-failure {{\"schema\":1,\"error\":\"denied\",\"childPresent\":true,\"childCode\":78,\"childTimedOut\":false,\"childStdoutTruncated\":false,\"childStderrTruncated\":false,\"childEnvelope\":\"parsed\",\"childStage\":\"prepare\",\"secret\":\"{SECRET}\"}}\n\
             platform=unresolved stage=confined-run error={SECRET}\n"
        );
    let record = record_json(
        target,
        &Ok(process_run(
            Some(78),
            Vec::new(),
            stderr.into_bytes(),
            false,
            false,
        )),
    );
    assert_eq!(record["supervisorError"], "denied");
    assert_eq!(record["brokerPhase"], "authenticate");
    assert_eq!(record["brokerCause"], "denied");
    assert_eq!(record["childPresent"], true);
    assert_eq!(record["childCode"], 78);
    assert_eq!(record["childEnvelope"], "parsed");
    assert_eq!(record["childStage"], "prepare");
    assert_eq!(record["stage"], "confined_run");
    let line = serde_json::to_string(&record).unwrap();
    assert!(line.len() <= MAX_RECORD_BYTES);
    assert!(!line.contains(SECRET));

    for (phase, cause) in [
        ("receive", "protocol"),
        ("send", "io"),
        ("request_order", "protocol"),
        ("request_limit", "protocol"),
        ("authenticate", "denied"),
    ] {
        let stderr = format!(
                "watchdog-broker-diagnostic {{\"schema\":1,\"phase\":\"{phase}\",\"cause\":\"{cause}\",\"error\":\"protocol\"}}\n"
            );
        let record = record_json(
            target,
            &Ok(process_run(
                Some(78),
                Vec::new(),
                stderr.into_bytes(),
                false,
                false,
            )),
        );
        assert_eq!(record["brokerPhase"], phase);
        assert_eq!(record["brokerCause"], cause);
    }
}

#[test]
fn auth_health_cause_and_read_outcomes_are_closed_and_bounded() {
    let target = ExecutionTarget::Remote(HostId::Vps);
    let fields = json!({
        "protocolVersion": 1,
        "report": report("ok"),
        "pool": pool("ok", "unknown"),
        "authHealthCause": "slot_metadata_inconsistent",
        "capacityRead": {
            "kind": "http",
            "status": 65535,
            "truncated": false,
            "json": "valid"
        },
        "identityRead": {
            "kind": "http",
            "status": 401,
            "truncated": true,
            "json": "invalid"
        }
    });
    let record = record_json(
        target,
        &Ok(envelope_run(
            Some("cycle"),
            Some(false),
            None,
            fields,
            Vec::new(),
            Vec::new(),
            false,
            false,
        )),
    );
    assert_eq!(record["authHealthCause"], "slot_metadata_inconsistent");
    assert_eq!(record["capacityRead"]["kind"], "http");
    assert_eq!(record["capacityRead"]["status"], 65535);
    assert_eq!(record["identityRead"]["truncated"], true);
    let line = serde_json::to_string(&record).unwrap();
    eprintln!("auth_diagnostics_record_bytes={}", line.len());
    assert!(line.len() <= MAX_RECORD_BYTES);

    let malformed = record_json(
        target,
        &Ok(envelope_run(
            Some("cycle"),
            Some(false),
            None,
            json!({
                "protocolVersion": 1,
                "report": report("ok"),
                "authHealthCause": SECRET,
                "capacityRead": {"kind": "runtime", "error": SECRET},
                "identityRead": {"kind": SECRET}
            }),
            Vec::new(),
            Vec::new(),
            false,
            false,
        )),
    );
    assert_eq!(malformed["authHealthCause"], "unrecognized");
    assert_eq!(malformed["capacityRead"]["kind"], "malformed");
    assert_eq!(malformed["identityRead"]["kind"], "malformed");
    assert!(!serde_json::to_string(&malformed).unwrap().contains(SECRET));
}

#[test]
fn secret_sentinels_never_serialize() {
    let target = ExecutionTarget::Remote(HostId::Vps);
    let fields = json!({
        "protocolVersion": 1,
        "report": {
            "status": "ok",
            "socketPresent": true,
            "codexPath": SECRET,
            "detail": SECRET
        },
        "pool": {
            "state": "dead_slot",
            "source": SECRET,
            "detail": SECRET,
            "authHealth": {
                "state": "ok",
                "detail": SECRET,
                "slots": [{
                    "slot": 1,
                    "accountIdHash": SECRET,
                    "state": "available",
                    "nativeOwnerKnown": true,
                    "nativeOwnerCodexHome": SECRET
                }]
            }
        },
        "detail": SECRET
    });
    let result = Ok(envelope_run(
        Some(SECRET),
        Some(true),
        Some(SECRET),
        fields,
        format!("{SECRET}\n{}\n", json!({"op":"cycle","ok":true})).into_bytes(),
        format!("{SECRET}\n").into_bytes(),
        false,
        false,
    ));
    let record = record_json(target, &result);
    let line = serde_json::to_string(&record).unwrap();
    assert!(line.len() <= MAX_RECORD_BYTES);
    assert!(!line.contains(SECRET));
    assert_eq!(record["op"], "other");
}

#[test]
fn diagnostic_record_conservative_maximum_serializes_closed() {
    let record = DiagnosticRecord {
        schema: 1,
        target: TargetClass::Vps,
        verb: VerbClass::Cycle,
        admitted_ms: i64::MIN,
        finished_ms: i64::MIN,
        status: ProbeStatus::CodexMissing,
        runtime_error: Some(RuntimeErrorClass::InvalidRequest),
        process_code: Some(i32::MIN),
        timed_out: false,
        stdout_truncated: false,
        stderr_truncated: false,
        process_duration_ms: Some(u64::MAX),
        envelope: EnvelopeState::Malformed,
        op: OpClass::GatewayPoolRepair,
        op_match: MatchState::Mismatch,
        protocol_match: MatchState::Mismatch,
        ok: Some(false),
        report: ReportClass::CodexMissing,
        pool: PoolClass::Malformed,
        auth_health: AuthHealthClass::AuthFailed,
        auth_health_cause: AuthHealthCause::SlotMetadataInconsistent,
        capacity_read: ReadOutcome::Http {
            status: u16::MAX,
            truncated: false,
            json: ReadJsonClass::NotAttempted,
        },
        identity_read: ReadOutcome::Http {
            status: u16::MAX,
            truncated: false,
            json: ReadJsonClass::NotAttempted,
        },
        stage: Some(StageClass::ConfinedRun),
        supervisor_error: Some(SupervisorErrorClass::InvalidRequest),
        broker_phase: Some(BrokerPhaseClass::RequestOrder),
        broker_cause: Some(BrokerCauseClass::Protocol),
        child_present: false,
        child_code: Some(i32::MIN),
        child_timed_out: false,
        child_stdout_truncated: false,
        child_stderr_truncated: false,
        child_envelope: Some(EnvelopeState::Malformed),
        child_stage: Some(StageClass::ConfinedRun),
    };
    let line = serde_json::to_string(&record).unwrap();
    let expected = include_str!("../../../tests/fixtures/auth-health-diagnostics-maximum.json");
    assert_eq!(line, expected);
    assert_eq!(line.len(), 996);
    assert!(line.len() <= MAX_RECORD_BYTES);
    let value: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(value["schema"], 1);
    assert_eq!(value["target"], "vps");
    assert_eq!(value["authHealthCause"], "slot_metadata_inconsistent");
    assert_eq!(value["capacityRead"]["kind"], "http");
    assert_eq!(value["capacityRead"]["status"], 65535);
    assert_eq!(value["capacityRead"]["json"], "not_attempted");
    assert_eq!(value["childPresent"], false);
    assert!(!line.contains(SECRET));
}
