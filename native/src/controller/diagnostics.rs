//! Privacy-safe, closed diagnostics for one admitted helper cycle.

use super::model::{self, AccountHealthState, Observation, PoolState};
use crate::host::{ExecutionTarget, HostId};
use crate::platform::broker::BROKER_FAILURE_PREFIX;
use crate::platform::launch::CONFINED_FAILURE_PREFIX;
use crate::protocol::{HelperEnvelope, ProbeReport, ProbeStatus};
use crate::runtime::{HelperRun, RuntimeError, NATIVE_PROTOCOL_VERSION};
use serde::Serialize;
use serde_json::Value;
use std::io::Write;

const SCHEMA: u8 = 1;
const MAX_RECORD_BYTES: usize = 1024;
const PREFIX: &str = "watchdog-helper-diagnostic ";

mod auth_health;
use auth_health::{AuthHealthCause, ReadOutcome};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum TargetClass {
    Vps,
    Mac,
    Pi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum VerbClass {
    Cycle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum RuntimeErrorClass {
    Unresolved,
    Deadline,
    Denied,
    MissingApiKey,
    InvalidRequest,
    Transport,
    Protocol,
    Truncated,
    Io,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum EnvelopeState {
    Absent,
    Parsed,
    Malformed,
    Truncated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum MatchState {
    Absent,
    Match,
    Mismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum OpClass {
    Absent,
    Cycle,
    Inspect,
    Probe,
    Validate,
    ValidateAll,
    RefreshProfile,
    Adopt,
    Export,
    Import,
    Recover,
    RestartDaemon,
    Logs,
    Update,
    ConfigEnsure,
    GatewayReload,
    GatewayPool,
    GatewayPoolRepair,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReportClass {
    Absent,
    Malformed,
    Ok,
    DaemonDown,
    CodexMissing,
    FramingError,
    RpcError,
    HelperError,
    Unreachable,
    Timeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum PoolClass {
    Absent,
    Malformed,
    Ok,
    DeadSlot,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum AuthHealthClass {
    Absent,
    Malformed,
    Ok,
    AuthFailed,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum SupervisorErrorClass {
    Unresolved,
    Deadline,
    Denied,
    InvalidRequest,
    Transport,
    Protocol,
    Truncated,
    Io,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum BrokerPhaseClass {
    Receive,
    Authenticate,
    Send,
    RequestOrder,
    RequestLimit,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum BrokerCauseClass {
    Io,
    Protocol,
    Denied,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum StageClass {
    CurrentExe,
    Release,
    Grant,
    Prepare,
    Supervisor,
    ConfinedRun,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DiagnosticRecord {
    schema: u8,
    target: TargetClass,
    verb: VerbClass,
    admitted_ms: i64,
    finished_ms: i64,
    status: ProbeStatus,
    runtime_error: Option<RuntimeErrorClass>,
    process_code: Option<i32>,
    timed_out: bool,
    stdout_truncated: bool,
    stderr_truncated: bool,
    process_duration_ms: Option<u64>,
    envelope: EnvelopeState,
    op: OpClass,
    op_match: MatchState,
    protocol_match: MatchState,
    ok: Option<bool>,
    report: ReportClass,
    pool: PoolClass,
    auth_health: AuthHealthClass,
    auth_health_cause: AuthHealthCause,
    capacity_read: ReadOutcome,
    identity_read: ReadOutcome,
    stage: Option<StageClass>,
    supervisor_error: Option<SupervisorErrorClass>,
    broker_phase: Option<BrokerPhaseClass>,
    broker_cause: Option<BrokerCauseClass>,
    child_present: bool,
    child_code: Option<i32>,
    child_timed_out: bool,
    child_stdout_truncated: bool,
    child_stderr_truncated: bool,
    child_envelope: Option<EnvelopeState>,
    child_stage: Option<StageClass>,
}

pub(crate) fn emit(
    target: ExecutionTarget,
    admitted_ms: i64,
    finished_ms: i64,
    result: &Result<HelperRun, RuntimeError>,
    observation: &Observation,
) {
    let record = record(target, admitted_ms, finished_ms, result, observation);
    let Ok(payload) = serde_json::to_string(&record) else {
        return;
    };
    if payload.len() <= MAX_RECORD_BYTES {
        let _ = writeln!(std::io::stderr(), "{PREFIX}{payload}");
    }
}

fn record(
    target: ExecutionTarget,
    admitted_ms: i64,
    finished_ms: i64,
    result: &Result<HelperRun, RuntimeError>,
    observation: &Observation,
) -> DiagnosticRecord {
    let target = match target {
        ExecutionTarget::Remote(HostId::Vps) => TargetClass::Vps,
        ExecutionTarget::Remote(HostId::Mac) => TargetClass::Mac,
        ExecutionTarget::LocalPi => TargetClass::Pi,
    };
    match result {
        Ok(run) => {
            let failure = parse_failure_facts(&run.process.stderr);
            let (envelope_state, envelope) = envelope_with_state(run);
            let (pool, auth_health) = pool_classes(envelope.as_ref());
            let auth_health_cause = auth_health::auth_health_cause(
                envelope
                    .as_ref()
                    .and_then(|value| value.fields.get("authHealthCause")),
            );
            let capacity_read = auth_health::read_outcome(
                envelope
                    .as_ref()
                    .and_then(|value| value.fields.get("capacityRead")),
            );
            let identity_read = auth_health::read_outcome(
                envelope
                    .as_ref()
                    .and_then(|value| value.fields.get("identityRead")),
            );
            DiagnosticRecord {
                schema: SCHEMA,
                target,
                verb: VerbClass::Cycle,
                admitted_ms,
                finished_ms,
                status: observation.status,
                runtime_error: None,
                process_code: run.process.code,
                timed_out: run.process.timed_out,
                stdout_truncated: run.process.stdout_truncated,
                stderr_truncated: run.process.stderr_truncated,
                process_duration_ms: Some(run.process.duration_ms),
                envelope: envelope_state,
                op: op_class(envelope.as_ref().and_then(|value| value.op.as_deref())),
                op_match: op_match(envelope.as_ref()),
                protocol_match: protocol_match(envelope.as_ref()),
                ok: envelope.as_ref().and_then(|value| value.ok),
                report: report_class(envelope.as_ref()),
                pool,
                auth_health,
                auth_health_cause,
                capacity_read,
                identity_read,
                stage: failure_stage(run),
                supervisor_error: failure.supervisor_error,
                broker_phase: failure.broker_phase,
                broker_cause: failure.broker_cause,
                child_present: failure.child_present,
                child_code: failure.child_code,
                child_timed_out: failure.child_timed_out,
                child_stdout_truncated: failure.child_stdout_truncated,
                child_stderr_truncated: failure.child_stderr_truncated,
                child_envelope: failure.child_envelope,
                child_stage: failure.child_stage,
            }
        }
        Err(error) => DiagnosticRecord {
            schema: SCHEMA,
            target,
            verb: VerbClass::Cycle,
            admitted_ms,
            finished_ms,
            status: observation.status,
            runtime_error: Some(runtime_error_class(*error)),
            process_code: None,
            timed_out: false,
            stdout_truncated: false,
            stderr_truncated: false,
            process_duration_ms: None,
            envelope: EnvelopeState::Absent,
            op: OpClass::Absent,
            op_match: MatchState::Absent,
            protocol_match: MatchState::Absent,
            ok: None,
            report: ReportClass::Absent,
            pool: PoolClass::Absent,
            auth_health: AuthHealthClass::Absent,
            auth_health_cause: AuthHealthCause::Absent,
            capacity_read: ReadOutcome::Absent,
            identity_read: ReadOutcome::Absent,
            stage: None,
            supervisor_error: None,
            broker_phase: None,
            broker_cause: None,
            child_present: false,
            child_code: None,
            child_timed_out: false,
            child_stdout_truncated: false,
            child_stderr_truncated: false,
            child_envelope: None,
            child_stage: None,
        },
    }
}

fn runtime_error_class(error: RuntimeError) -> RuntimeErrorClass {
    match error {
        RuntimeError::Unresolved => RuntimeErrorClass::Unresolved,
        RuntimeError::Deadline => RuntimeErrorClass::Deadline,
        RuntimeError::Denied => RuntimeErrorClass::Denied,
        RuntimeError::MissingApiKey => RuntimeErrorClass::MissingApiKey,
        RuntimeError::InvalidRequest => RuntimeErrorClass::InvalidRequest,
        RuntimeError::Transport => RuntimeErrorClass::Transport,
        RuntimeError::Protocol => RuntimeErrorClass::Protocol,
        RuntimeError::Truncated => RuntimeErrorClass::Truncated,
        RuntimeError::Io => RuntimeErrorClass::Io,
    }
}

fn envelope_with_state(run: &HelperRun) -> (EnvelopeState, Option<HelperEnvelope>) {
    if run.process.timed_out || run.process.stdout_truncated {
        return (EnvelopeState::Truncated, None);
    }
    if let Some(envelope) = &run.envelope {
        return (EnvelopeState::Parsed, Some(envelope.clone()));
    }
    match model::last_json_value(&run.process.stdout) {
        Some(value) => match serde_json::from_value::<HelperEnvelope>(value) {
            Ok(envelope) => (EnvelopeState::Parsed, Some(envelope)),
            Err(_) => (EnvelopeState::Malformed, None),
        },
        None if run
            .process
            .stdout
            .iter()
            .any(|byte| !byte.is_ascii_whitespace()) =>
        {
            (EnvelopeState::Malformed, None)
        }
        None => (EnvelopeState::Absent, None),
    }
}

fn op_class(op: Option<&str>) -> OpClass {
    match op {
        Some("cycle") => OpClass::Cycle,
        Some("inspect") => OpClass::Inspect,
        Some("probe") => OpClass::Probe,
        Some("validate") => OpClass::Validate,
        Some("validate-all") => OpClass::ValidateAll,
        Some("refresh-profile") => OpClass::RefreshProfile,
        Some("adopt") => OpClass::Adopt,
        Some("export") => OpClass::Export,
        Some("import") => OpClass::Import,
        Some("recover") => OpClass::Recover,
        Some("restart-daemon") => OpClass::RestartDaemon,
        Some("logs") => OpClass::Logs,
        Some("update") => OpClass::Update,
        Some("config-ensure") => OpClass::ConfigEnsure,
        Some("gateway-reload") => OpClass::GatewayReload,
        Some("gateway-pool") => OpClass::GatewayPool,
        Some("gateway-pool-repair") => OpClass::GatewayPoolRepair,
        Some(_) => OpClass::Other,
        None => OpClass::Absent,
    }
}

fn op_match(envelope: Option<&HelperEnvelope>) -> MatchState {
    match envelope.and_then(|value| value.op.as_deref()) {
        None => MatchState::Absent,
        Some("cycle") => MatchState::Match,
        Some(_) => MatchState::Mismatch,
    }
}

fn protocol_match(envelope: Option<&HelperEnvelope>) -> MatchState {
    let Some(value) = envelope.and_then(|value| value.fields.get("protocolVersion")) else {
        return MatchState::Absent;
    };
    match value.as_u64() {
        Some(version) if version == u64::from(NATIVE_PROTOCOL_VERSION) => MatchState::Match,
        _ => MatchState::Mismatch,
    }
}

fn report_class(envelope: Option<&HelperEnvelope>) -> ReportClass {
    let Some(value) = envelope.and_then(|value| value.fields.get("report")) else {
        return ReportClass::Absent;
    };
    let Ok(report) = serde_json::from_value::<ProbeReport>(value.clone()) else {
        return ReportClass::Malformed;
    };
    match report.status {
        ProbeStatus::Ok => ReportClass::Ok,
        ProbeStatus::DaemonDown => ReportClass::DaemonDown,
        ProbeStatus::CodexMissing => ReportClass::CodexMissing,
        ProbeStatus::FramingError => ReportClass::FramingError,
        ProbeStatus::RpcError => ReportClass::RpcError,
        ProbeStatus::HelperError => ReportClass::HelperError,
        ProbeStatus::Unreachable => ReportClass::Unreachable,
        ProbeStatus::Timeout => ReportClass::Timeout,
    }
}

fn pool_classes(envelope: Option<&HelperEnvelope>) -> (PoolClass, AuthHealthClass) {
    let Some(value) = envelope.and_then(|value| value.fields.get("pool")) else {
        return (PoolClass::Absent, AuthHealthClass::Absent);
    };
    let Some(pool) = model::parse_pool(value) else {
        return (PoolClass::Malformed, AuthHealthClass::Absent);
    };
    let pool = match pool.state {
        PoolState::Ok => PoolClass::Ok,
        PoolState::DeadSlot => PoolClass::DeadSlot,
        PoolState::Unknown => PoolClass::Unknown,
    };
    let auth_health = match pool_auth_state(&value) {
        Some(AccountHealthState::Ok) => AuthHealthClass::Ok,
        Some(AccountHealthState::AuthFailed) => AuthHealthClass::AuthFailed,
        Some(AccountHealthState::Unknown) => AuthHealthClass::Unknown,
        None if value.get("authHealth").is_some() => AuthHealthClass::Malformed,
        None => AuthHealthClass::Absent,
    };
    (pool, auth_health)
}

fn pool_auth_state(value: &serde_json::Value) -> Option<AccountHealthState> {
    value
        .get("authHealth")
        .and_then(|health| health.get("state"))
        .and_then(serde_json::Value::as_str)
        .and_then(|state| match state {
            "ok" => Some(AccountHealthState::Ok),
            "auth_failed" => Some(AccountHealthState::AuthFailed),
            "unknown" => Some(AccountHealthState::Unknown),
            _ => None,
        })
}

fn failure_stage(run: &HelperRun) -> Option<StageClass> {
    if run.process.code == Some(0)
        && !run.process.timed_out
        && !run.process.stdout_truncated
        && !run.process.stderr_truncated
    {
        return None;
    }
    let text = std::str::from_utf8(&run.process.stderr).ok()?;
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("platform=unresolved stage=") else {
            continue;
        };
        let token = rest.split_whitespace().next().unwrap_or(rest);
        let stage = match token {
            "current-exe" => StageClass::CurrentExe,
            "release" | "release-identity" => StageClass::Release,
            "grant" => StageClass::Grant,
            "prepare" => StageClass::Prepare,
            "supervisor" => StageClass::Supervisor,
            "confined-run" => StageClass::ConfinedRun,
            _ => continue,
        };
        return Some(stage);
    }
    None
}

#[derive(Default)]
struct FailureFacts {
    supervisor_error: Option<SupervisorErrorClass>,
    broker_phase: Option<BrokerPhaseClass>,
    broker_cause: Option<BrokerCauseClass>,
    child_present: bool,
    child_code: Option<i32>,
    child_timed_out: bool,
    child_stdout_truncated: bool,
    child_stderr_truncated: bool,
    child_envelope: Option<EnvelopeState>,
    child_stage: Option<StageClass>,
}

fn parse_failure_facts(stderr: &[u8]) -> FailureFacts {
    let mut facts = FailureFacts::default();
    let Ok(text) = std::str::from_utf8(stderr) else {
        return facts;
    };
    for line in text.lines() {
        let line = line.trim();
        if let Some(json) = line.strip_prefix(CONFINED_FAILURE_PREFIX) {
            let Ok(value) = serde_json::from_str::<Value>(json) else {
                continue;
            };
            if let Some(error) = value.get("error").and_then(Value::as_str) {
                facts.supervisor_error = Some(supervisor_error_class(error));
            }
            facts.child_present = value
                .get("childPresent")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            facts.child_code = value
                .get("childCode")
                .and_then(Value::as_i64)
                .and_then(|code| i32::try_from(code).ok());
            facts.child_timed_out = value
                .get("childTimedOut")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            facts.child_stdout_truncated = value
                .get("childStdoutTruncated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            facts.child_stderr_truncated = value
                .get("childStderrTruncated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            facts.child_envelope = if facts.child_present {
                Some(
                    value
                        .get("childEnvelope")
                        .and_then(Value::as_str)
                        .map(envelope_state_from_name)
                        .unwrap_or(EnvelopeState::Malformed),
                )
            } else {
                None
            };
            facts.child_stage = value
                .get("childStage")
                .and_then(Value::as_str)
                .and_then(stage_from_name);
        } else if let Some(json) = line.strip_prefix(BROKER_FAILURE_PREFIX) {
            let Ok(value) = serde_json::from_str::<Value>(json) else {
                continue;
            };
            facts.broker_phase = value
                .get("phase")
                .and_then(Value::as_str)
                .map(broker_phase_class);
            facts.broker_cause = value
                .get("cause")
                .and_then(Value::as_str)
                .map(broker_cause_class);
            if facts.supervisor_error.is_none() {
                if let Some(error) = value.get("error").and_then(Value::as_str) {
                    facts.supervisor_error = Some(supervisor_error_class(error));
                }
            }
        }
    }
    facts
}

fn supervisor_error_class(value: &str) -> SupervisorErrorClass {
    match value {
        "unresolved" => SupervisorErrorClass::Unresolved,
        "deadline" => SupervisorErrorClass::Deadline,
        "denied" => SupervisorErrorClass::Denied,
        "invalid_request" => SupervisorErrorClass::InvalidRequest,
        "transport" => SupervisorErrorClass::Transport,
        "protocol" => SupervisorErrorClass::Protocol,
        "truncated" => SupervisorErrorClass::Truncated,
        "io" => SupervisorErrorClass::Io,
        _ => SupervisorErrorClass::Unknown,
    }
}

fn broker_phase_class(value: &str) -> BrokerPhaseClass {
    match value {
        "receive" => BrokerPhaseClass::Receive,
        "authenticate" => BrokerPhaseClass::Authenticate,
        "send" => BrokerPhaseClass::Send,
        "request_order" => BrokerPhaseClass::RequestOrder,
        "request_limit" => BrokerPhaseClass::RequestLimit,
        _ => BrokerPhaseClass::Unknown,
    }
}

fn broker_cause_class(value: &str) -> BrokerCauseClass {
    match value {
        "io" => BrokerCauseClass::Io,
        "protocol" => BrokerCauseClass::Protocol,
        "denied" => BrokerCauseClass::Denied,
        _ => BrokerCauseClass::Unknown,
    }
}

fn envelope_state_from_name(value: &str) -> EnvelopeState {
    match value {
        "absent" => EnvelopeState::Absent,
        "parsed" => EnvelopeState::Parsed,
        "malformed" => EnvelopeState::Malformed,
        "truncated" => EnvelopeState::Truncated,
        _ => EnvelopeState::Malformed,
    }
}

fn stage_from_name(value: &str) -> Option<StageClass> {
    match value {
        "current_exe" | "current-exe" => Some(StageClass::CurrentExe),
        "release" => Some(StageClass::Release),
        "grant" => Some(StageClass::Grant),
        "prepare" => Some(StageClass::Prepare),
        "supervisor" => Some(StageClass::Supervisor),
        "confined_run" | "confined-run" => Some(StageClass::ConfinedRun),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
