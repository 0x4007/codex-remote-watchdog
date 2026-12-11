//! Wire parsing for controller observations.
//!
//! This module reads the sanitized helper envelope. It never reads a host, a
//! credential store, or a raw gateway body; those effects remain in H/P. Every
//! malformed field degrades to unknown instead of inventing a healthy result.

use crate::credentials::AccessBinding;
use crate::gateway::{
    GatewayAuthExpectation, GatewayAuthFacts, GatewayAuthState, GatewayEvaluation,
    GatewayListenerState, GatewayStatus,
};
use crate::host::{ExecutionTarget, ProfileId};
use crate::protocol::{ProbeInput, ProbeReport, ProbeStatus, ValidationClass};
use crate::runtime::{HelperRun, HttpReply, NATIVE_PROTOCOL_VERSION};
use crate::verb::Verb;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProfileAuthMode {
    Chatgpt,
    ChatgptAuthTokens,
}

impl ProfileAuthMode {
    pub(crate) fn parse(value: Option<&str>) -> Option<Self> {
        match value {
            Some("chatgpt") => Some(Self::Chatgpt),
            Some("chatgptAuthTokens") => Some(Self::ChatgptAuthTokens),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProfileSummary {
    pub profile: ProfileId,
    pub exists: bool,
    pub mode: Option<String>,
    pub size_bytes: Option<u64>,
    pub sha256: Option<String>,
    pub account_id_hash: Option<String>,
    pub has_refresh_token: bool,
    pub access_expires_ms: Option<i64>,
    pub last_refresh_ms: Option<i64>,
    pub auth_mode: Option<ProfileAuthMode>,
    pub user_id_hash: Option<String>,
    pub leaf_sha256: Option<String>,
    pub access_owner: Option<AccessBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidationVerdict {
    pub class: ValidationClass,
    pub http_status: Option<u16>,
    pub detail: Option<String>,
}

impl ValidationVerdict {
    pub(crate) fn unknown(detail: impl Into<String>) -> Self {
        Self {
            class: ValidationClass::Unknown,
            http_status: None,
            detail: Some(detail.into()),
        }
    }

    pub(crate) fn invalid(detail: impl Into<String>) -> Self {
        Self {
            class: ValidationClass::Invalid,
            http_status: None,
            detail: Some(detail.into()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PoolState {
    Ok,
    DeadSlot,
    Unknown,
}

impl PoolState {
    pub(crate) fn parse(value: Option<&str>) -> Self {
        match value {
            Some("ok") => Self::Ok,
            Some("dead_slot") => Self::DeadSlot,
            _ => Self::Unknown,
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::DeadSlot => "dead_slot",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PoolSlot {
    pub slot: Option<u64>,
    pub expired: Option<bool>,
    pub refresh_recommended: Option<bool>,
    pub refresh_sha256: Option<String>,
    pub native_owner_codex_home: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AccountHealthState {
    Ok,
    AuthFailed,
    Unknown,
}

impl AccountHealthState {
    fn parse(value: Option<&str>) -> Self {
        match value {
            Some("ok") => Self::Ok,
            Some("auth_failed") => Self::AuthFailed,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AccountSlotState {
    Available,
    Unauthorized,
    Unknown,
}

impl AccountSlotState {
    fn parse(value: Option<&str>) -> Self {
        match value {
            Some("available") => Self::Available,
            Some("unauthorized") => Self::Unauthorized,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AccountHealthSlot {
    pub slot: u64,
    pub account_id_hash: Option<String>,
    pub state: AccountSlotState,
    pub native_owner_known: bool,
    pub native_owner_codex_home: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GatewayAccountHealth {
    pub state: AccountHealthState,
    pub slots: Vec<AccountHealthSlot>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PoolFacts {
    pub state: PoolState,
    pub source: Option<String>,
    pub account_count: Option<u64>,
    pub dead_slots: Vec<u64>,
    pub slots: Vec<PoolSlot>,
    pub empty: bool,
    pub detail: Option<String>,
    pub auth_health: Option<GatewayAccountHealth>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PoolLineageMatch {
    pub slot: u64,
    pub profile: ProfileId,
}

/// A sanitized diagnosis from helper account facts and validated native stores.
/// Raw gateway cohort/slot joins remain H-owned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GatewayAuthDiagnostic {
    pub state: String,
    pub failed_slots: Vec<u64>,
    pub drift_slots: Vec<u64>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Observation {
    pub target: ExecutionTarget,
    pub status: ProbeStatus,
    pub report: Option<ProbeReport>,
    pub profiles: Vec<ProfileSummary>,
    pub validations: BTreeMap<ProfileId, ValidationVerdict>,
    pub gateway: Option<GatewayEvaluation>,
    pub pool: Option<PoolFacts>,
    pub pool_lineage: Vec<PoolLineageMatch>,
    pub verbs: Option<Vec<String>>,
    pub credential_policy: Option<String>,
    pub access_sharing: Option<String>,
    pub gateway_auth: Option<GatewayAuthDiagnostic>,
}

impl Observation {
    pub(crate) fn profile(&self, profile: ProfileId) -> Option<&ProfileSummary> {
        self.profiles.iter().find(|entry| entry.profile == profile)
    }

    pub(crate) fn validation(&self, profile: ProfileId) -> Option<&ValidationVerdict> {
        self.validations.get(&profile)
    }

    pub(crate) fn relay_status(&self) -> Option<&str> {
        self.report
            .as_ref()
            .and_then(|report| report.remote_control.as_ref())
            .map(|facts| facts.status.as_str())
    }
}

pub(crate) struct CycleObservation {
    pub observation: Observation,
    /// Composite helper health is distinct from trust in its typed facts.
    pub aggregate_ok: Option<bool>,
}

pub(crate) fn observe_host(run: HelperRun) -> CycleObservation {
    observe_operation(run, Verb::Cycle)
}

pub(crate) fn observe_probe(run: HelperRun) -> CycleObservation {
    observe_operation(run, Verb::Probe)
}

fn observe_operation(run: HelperRun, expected_op: Verb) -> CycleObservation {
    let envelope = envelope_of(&run);
    let op_mismatch = envelope
        .as_ref()
        .and_then(|envelope| envelope.op.as_deref())
        != Some(expected_op.as_str());
    let protocol_mismatch = envelope
        .as_ref()
        .and_then(|envelope| envelope.fields.get("protocolVersion"))
        .is_some_and(|version| version.as_u64() != Some(u64::from(NATIVE_PROTOCOL_VERSION)));
    let report = envelope
        .as_ref()
        .and_then(|envelope| envelope.fields.get("report"))
        .and_then(|value| serde_json::from_value::<ProbeReport>(value.clone()).ok());
    let unreachable = run.process.code == Some(255);
    // `ok` describes observed health. Only a completed operation with a typed
    // report can authorize consuming its facts, including an unhealthy report.
    let untrusted = !process_success(&run)
        || op_mismatch
        || protocol_mismatch
        || envelope.as_ref().and_then(|envelope| envelope.ok).is_none()
        || report.is_none();
    let report = report.filter(|_| !untrusted);
    let status = if unreachable {
        ProbeStatus::Unreachable
    } else if untrusted {
        ProbeStatus::HelperError
    } else {
        crate::protocol::classify_probe(&ProbeInput {
            ssh_exit_code: run.process.code,
            timed_out: run.process.timed_out,
            report: report.clone(),
        })
    };
    let profiles = envelope
        .as_ref()
        .filter(|_| !untrusted)
        .map(|envelope| parse_profiles(envelope.fields.get("profiles")))
        .unwrap_or_default();
    let validations = envelope
        .as_ref()
        .filter(|_| !untrusted)
        .map(|envelope| parse_validations(envelope.fields.get("validations")))
        .unwrap_or_default();
    let gateway = envelope
        .as_ref()
        .filter(|_| !untrusted)
        .and_then(|envelope| envelope.fields.get("gateway"))
        .and_then(parse_gateway);
    let pool = envelope
        .as_ref()
        .filter(|_| !untrusted)
        .and_then(|envelope| envelope.fields.get("pool"))
        .and_then(parse_pool);
    let pool_lineage = envelope
        .as_ref()
        .filter(|_| !untrusted)
        .map(|envelope| parse_pool_lineage(envelope.fields.get("poolLineage")))
        .unwrap_or_default();
    let verbs = envelope
        .as_ref()
        .filter(|_| !untrusted)
        .and_then(|envelope| envelope.fields.get("verbs"))
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        });
    let credential_policy = envelope
        .as_ref()
        .filter(|_| !untrusted)
        .and_then(|envelope| envelope.fields.get("credentialPolicy"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let access_sharing = envelope
        .as_ref()
        .filter(|_| !untrusted)
        .and_then(|envelope| envelope.fields.get("accessSharing"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let gateway_auth = envelope
        .as_ref()
        .filter(|_| !untrusted)
        .and_then(|envelope| envelope.fields.get("gatewayAuth"))
        .and_then(parse_gateway_auth_diagnostic);
    CycleObservation {
        aggregate_ok: envelope
            .as_ref()
            .filter(|_| !untrusted)
            .and_then(|envelope| envelope.ok),
        observation: Observation {
            target: ExecutionTarget::LocalPi,
            status,
            report,
            profiles,
            validations,
            gateway,
            pool,
            pool_lineage,
            verbs,
            credential_policy,
            access_sharing,
            gateway_auth,
        },
    }
}

pub(crate) fn observation_for(target: ExecutionTarget, parsed: CycleObservation) -> Observation {
    Observation {
        target,
        ..parsed.observation
    }
}

pub(crate) fn failed_observation(target: ExecutionTarget, status: ProbeStatus) -> Observation {
    Observation {
        target,
        status,
        report: None,
        profiles: Vec::new(),
        validations: BTreeMap::new(),
        gateway: None,
        pool: None,
        pool_lineage: Vec::new(),
        verbs: None,
        credential_policy: None,
        access_sharing: None,
        gateway_auth: None,
    }
}

pub(crate) fn status_for_runtime_error(error: crate::runtime::RuntimeError) -> ProbeStatus {
    match error {
        crate::runtime::RuntimeError::Deadline => ProbeStatus::Timeout,
        crate::runtime::RuntimeError::Transport => ProbeStatus::Unreachable,
        _ => ProbeStatus::HelperError,
    }
}

pub(crate) fn inspect_profiles(run: &HelperRun) -> Vec<ProfileSummary> {
    envelope_of(run)
        .map(|envelope| parse_profiles(envelope.fields.get("profiles")))
        .unwrap_or_default()
}

pub(crate) fn envelope_of(run: &HelperRun) -> Option<crate::protocol::HelperEnvelope> {
    if let Some(envelope) = &run.envelope {
        return Some(envelope.clone());
    }
    let value = last_json_value(&run.process.stdout)?;
    serde_json::from_value::<crate::protocol::HelperEnvelope>(value).ok()
}

/// The deployed helper reports one JSON document as its last non-empty stdout
/// line. A malformed or truncated run yields none.
pub(crate) fn last_json_value(bytes: &[u8]) -> Option<Value> {
    let text = std::str::from_utf8(bytes).ok()?;
    let line = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .next_back()?;
    serde_json::from_str(line).ok()
}

pub(crate) fn process_success(run: &HelperRun) -> bool {
    run.process.code == Some(0) && !run.process.timed_out && !run.process.stdout_truncated
}

pub(crate) fn response_ok(run: &HelperRun, verb: Verb) -> bool {
    if !process_success(run) {
        return false;
    }
    let Some(envelope) = envelope_of(run) else {
        return false;
    };
    if envelope.op.as_deref().is_some_and(|op| op != verb.as_str()) {
        return false;
    }
    envelope.ok != Some(false)
}

pub(crate) fn response_ok_true(run: &HelperRun, verb: Verb) -> bool {
    response_ok(run, verb) && envelope_of(run).and_then(|envelope| envelope.ok) == Some(true)
}

pub(crate) fn parse_gateway(value: &Value) -> Option<GatewayEvaluation> {
    if serde_json::from_value::<GatewayEvaluation>(value.clone()).is_ok() {
        return serde_json::from_value(value.clone()).ok();
    }
    let object = value.as_object()?;
    let status = serde_json::from_value::<GatewayStatus>(object.get("status")?.clone()).ok()?;
    let applicable = object.get("applicable").and_then(Value::as_bool);
    let reachable = object.get("reachable").and_then(Value::as_bool);
    let listener = object
        .get("listener")
        .and_then(|value| serde_json::from_value::<GatewayListenerState>(value.clone()).ok())
        .unwrap_or(GatewayListenerState::Unknown);
    let health = object
        .get("health")
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok());
    let unit_state = object
        .get("unitState")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let auth = object.get("auth").and_then(parse_gateway_auth_facts);
    let mut extra = object.clone();
    for key in [
        "status",
        "applicable",
        "reachable",
        "listener",
        "health",
        "unitState",
        "auth",
        "plistTrusted",
        "jobFailedOrNotRunning",
        "staleDefinition",
        "recoveryEligible",
        "fingerprint",
        "detail",
    ] {
        extra.remove(key);
    }
    Some(GatewayEvaluation {
        status,
        applicable,
        reachable,
        listener,
        health,
        unit_state,
        auth,
        plist_trusted: object.get("plistTrusted").and_then(Value::as_bool),
        job_failed_or_not_running: object.get("jobFailedOrNotRunning").and_then(Value::as_bool),
        stale_definition: object.get("staleDefinition").and_then(Value::as_bool),
        recovery_eligible: object
            .get("recoveryEligible")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        fingerprint: object
            .get("fingerprint")
            .and_then(Value::as_str)
            .map(str::to_owned),
        detail: object
            .get("detail")
            .and_then(Value::as_str)
            .map(str::to_owned),
        extra,
    })
}

fn parse_gateway_auth_facts(value: &Value) -> Option<GatewayAuthFacts> {
    let object = value.as_object()?;
    let expected =
        serde_json::from_value::<GatewayAuthExpectation>(object.get("expected")?.clone()).ok()?;
    let state = serde_json::from_value::<GatewayAuthState>(object.get("state")?.clone()).ok()?;
    let status = object
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok());
    let detail = object
        .get("detail")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let mut extra = object.clone();
    for key in ["expected", "state", "status", "detail"] {
        extra.remove(key);
    }
    Some(GatewayAuthFacts {
        expected,
        state,
        status,
        detail,
        extra,
    })
}

pub(crate) fn parse_pool(value: &Value) -> Option<PoolFacts> {
    let object = value.as_object()?;
    let slots = object
        .get("slots")
        .and_then(Value::as_array)
        .map(|entries| entries.iter().filter_map(parse_pool_slot).collect())
        .unwrap_or_default();
    let mut dead_slots: Vec<u64> = object
        .get("deadSlots")
        .and_then(Value::as_array)
        .map(|entries| entries.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default();
    dead_slots.sort_unstable();
    Some(PoolFacts {
        state: PoolState::parse(object.get("state").and_then(Value::as_str)),
        source: text(object.get("source")),
        account_count: object.get("accountCount").and_then(Value::as_u64),
        dead_slots,
        slots,
        empty: object
            .get("empty")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        detail: text(object.get("detail")),
        auth_health: object.get("authHealth").and_then(parse_account_health),
    })
}

fn parse_pool_slot(value: &Value) -> Option<PoolSlot> {
    let object = value.as_object()?;
    Some(PoolSlot {
        slot: object.get("slot").and_then(Value::as_u64),
        expired: object.get("expired").and_then(Value::as_bool),
        refresh_recommended: object.get("refreshRecommended").and_then(Value::as_bool),
        refresh_sha256: object
            .get("refreshSha256")
            .and_then(Value::as_str)
            .filter(|value| is_hex(value, 64))
            .map(str::to_owned),
        native_owner_codex_home: object
            .get("nativeOwnerCodexHome")
            .and_then(Value::as_str)
            .filter(|value| value.starts_with('/'))
            .map(str::to_owned),
    })
}

fn parse_account_health(value: &Value) -> Option<GatewayAccountHealth> {
    let object = value.as_object()?;
    let slots: Vec<AccountHealthSlot> = object
        .get("slots")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(|raw| {
            let object = raw.as_object()?;
            let slot = object.get("slot").and_then(Value::as_u64)?;
            Some(AccountHealthSlot {
                slot,
                account_id_hash: object
                    .get("accountIdHash")
                    .and_then(Value::as_str)
                    .filter(|value| is_hex(value, 16))
                    .map(str::to_owned),
                state: AccountSlotState::parse(object.get("state").and_then(Value::as_str)),
                native_owner_known: object
                    .get("nativeOwnerKnown")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                native_owner_codex_home: object
                    .get("nativeOwnerCodexHome")
                    .and_then(Value::as_str)
                    .filter(|value| value.starts_with('/'))
                    .map(str::to_owned),
            })
        })
        .collect();
    Some(GatewayAccountHealth {
        state: AccountHealthState::parse(object.get("state").and_then(Value::as_str)),
        slots,
        detail: text(object.get("detail")),
    })
}

pub(crate) fn parse_profiles(value: Option<&Value>) -> Vec<ProfileSummary> {
    value
        .and_then(Value::as_array)
        .map(|entries| entries.iter().filter_map(parse_profile).collect())
        .unwrap_or_default()
}

fn parse_profile(value: &Value) -> Option<ProfileSummary> {
    let object = value.as_object()?;
    let profile = ProfileId::parse(object.get("profile")?.as_str()?)?;
    Some(ProfileSummary {
        profile,
        exists: object
            .get("exists")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        mode: text(object.get("mode")),
        size_bytes: object.get("sizeBytes").and_then(Value::as_u64),
        sha256: object
            .get("sha256")
            .and_then(Value::as_str)
            .filter(|value| is_hex(value, 64))
            .map(str::to_owned),
        account_id_hash: object
            .get("accountIdHash")
            .and_then(Value::as_str)
            .filter(|value| is_hex(value, 16))
            .map(str::to_owned),
        has_refresh_token: object
            .get("hasRefreshToken")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        access_expires_ms: object.get("accessExpiresMs").and_then(Value::as_i64),
        last_refresh_ms: object.get("lastRefreshMs").and_then(Value::as_i64),
        auth_mode: ProfileAuthMode::parse(object.get("authMode").and_then(Value::as_str)),
        user_id_hash: object
            .get("userIdHash")
            .and_then(Value::as_str)
            .filter(|value| is_hex(value, 16))
            .map(str::to_owned),
        leaf_sha256: object
            .get("leafSha256")
            .and_then(Value::as_str)
            .filter(|value| is_hex(value, 64))
            .map(str::to_owned),
        access_owner: object
            .get("accessOwner")
            .and_then(|value| serde_json::from_value::<AccessBinding>(value.clone()).ok())
            .filter(AccessBinding::has_valid_shape),
    })
}

fn parse_validations(value: Option<&Value>) -> BTreeMap<ProfileId, ValidationVerdict> {
    let mut out = BTreeMap::new();
    let Some(entries) = value.and_then(Value::as_array) else {
        return out;
    };
    for raw in entries {
        let Some(object) = raw.as_object() else {
            continue;
        };
        let Some(profile) = object
            .get("profile")
            .and_then(Value::as_str)
            .and_then(ProfileId::parse)
        else {
            continue;
        };
        let class = match object.get("class").and_then(Value::as_str) {
            Some("valid") => ValidationClass::Valid,
            Some("invalid") => ValidationClass::Invalid,
            _ => ValidationClass::Unknown,
        };
        out.insert(
            profile,
            ValidationVerdict {
                class,
                http_status: object
                    .get("httpStatus")
                    .and_then(Value::as_u64)
                    .and_then(|value| u16::try_from(value).ok()),
                detail: text(object.get("detail")),
            },
        );
    }
    out
}

pub(crate) fn parse_validation_result(
    envelope: &crate::protocol::HelperEnvelope,
) -> ValidationVerdict {
    let Some(result) = envelope.fields.get("result").and_then(Value::as_object) else {
        return ValidationVerdict::unknown("validation unreadable");
    };
    let class = match result.get("class").and_then(Value::as_str) {
        Some("valid") => ValidationClass::Valid,
        Some("invalid") => ValidationClass::Invalid,
        _ => ValidationClass::Unknown,
    };
    ValidationVerdict {
        class,
        http_status: result
            .get("httpStatus")
            .and_then(Value::as_u64)
            .and_then(|value| u16::try_from(value).ok()),
        detail: text(result.get("detail")),
    }
}

fn parse_pool_lineage(value: Option<&Value>) -> Vec<PoolLineageMatch> {
    value
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|raw| {
                    let object = raw.as_object()?;
                    let slot = object.get("slot").and_then(Value::as_u64)?;
                    let profile = object
                        .get("profile")
                        .and_then(Value::as_str)
                        .and_then(ProfileId::parse)?;
                    Some(PoolLineageMatch { slot, profile })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_gateway_auth_diagnostic(value: &Value) -> Option<GatewayAuthDiagnostic> {
    let object = value.as_object()?;
    Some(GatewayAuthDiagnostic {
        state: object.get("state")?.as_str()?.to_owned(),
        failed_slots: object
            .get("failedSlots")
            .and_then(Value::as_array)
            .map(|values| values.iter().filter_map(Value::as_u64).collect())
            .unwrap_or_default(),
        drift_slots: object
            .get("driftSlots")
            .and_then(Value::as_array)
            .map(|values| values.iter().filter_map(Value::as_u64).collect())
            .unwrap_or_default(),
        detail: text(object.get("detail")),
    })
}

pub(crate) struct RefreshFacts {
    pub result: Option<String>,
    pub mode: Option<String>,
    pub detail: Option<String>,
}

pub(crate) fn parse_refresh_facts(run: &HelperRun) -> RefreshFacts {
    let Some(envelope) =
        envelope_of(run).filter(|envelope| envelope.op.as_deref() == Some("refresh-profile"))
    else {
        return RefreshFacts {
            result: None,
            mode: None,
            detail: None,
        };
    };
    let result = envelope.fields.get("result").and_then(Value::as_str);
    RefreshFacts {
        result: result
            .filter(|value| matches!(*value, "rotated" | "fresh" | "failed" | "deferred"))
            .map(str::to_owned),
        mode: text(envelope.fields.get("mode")),
        detail: envelope
            .detail
            .clone()
            .or_else(|| text(envelope.fields.get("detail"))),
    }
}

pub(crate) fn gateway_status_text(status: GatewayStatus) -> &'static str {
    match status {
        GatewayStatus::Ok => "ok",
        GatewayStatus::NotApplicable => "not_applicable",
        GatewayStatus::Unknown => "unknown",
        GatewayStatus::Unavailable => "unavailable",
        GatewayStatus::LoopbackOnly => "loopback_only",
        GatewayStatus::AuthMismatch => "auth_mismatch",
        GatewayStatus::StaleDefinition => "stale_definition",
        GatewayStatus::UnsafePlist => "unsafe_plist",
        GatewayStatus::JobUnknown => "job_unknown",
    }
}

pub(crate) fn gateway_listener_text(listener: GatewayListenerState) -> &'static str {
    match listener {
        GatewayListenerState::Ok => "ok",
        GatewayListenerState::LoopbackOnly => "loopback_only",
        GatewayListenerState::Absent => "absent",
        GatewayListenerState::Unreachable => "unreachable",
        GatewayListenerState::Unknown => "unknown",
    }
}

pub(crate) fn probe_status_text(status: ProbeStatus) -> &'static str {
    match status {
        ProbeStatus::Ok => "ok",
        ProbeStatus::DaemonDown => "daemon_down",
        ProbeStatus::CodexMissing => "codex_missing",
        ProbeStatus::FramingError => "framing_error",
        ProbeStatus::RpcError => "rpc_error",
        ProbeStatus::HelperError => "helper_error",
        ProbeStatus::Unreachable => "unreachable",
        ProbeStatus::Timeout => "timeout",
    }
}

pub(crate) fn reply_json(reply: &HttpReply) -> Option<Value> {
    if reply.truncated {
        return None;
    }
    serde_json::from_slice(&reply.body).ok()
}

fn text(value: Option<&Value>) -> Option<String> {
    value.and_then(Value::as_str).map(str::to_owned)
}

fn is_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
