//! Gateway listener, launchd-definition, auth-pool, and recovery operations.
//! The only mutation is the explicitly gated stale Mac definition reload.

use super::config::gateway_provider_applicable;
use super::support::{current_uid, gateway_repo, read_state_json, state_file, write_state_json};
use super::{envelope, HelperScope};
use crate::gateway::{
    classify_gateway_auth, classify_gateway_listener, evaluate_gateway, evaluate_vps_gateway,
    inspect_trusted_plist, not_applicable_gateway, parse_gateway_account_health,
    parse_gateway_pool_facts, parse_launchctl_print, parse_listener_bind_scope,
    parse_plist_program_arguments, GatewayAuthExpectation, GatewayBindScope, GatewayEvaluation,
    GatewayInput, GatewayJobFacts, GatewayListenerFacts, GatewayPoolFacts, GatewayPoolRepairFacts,
    GatewayPoolState, GatewayStatus, GATEWAY_JOB_UID, GATEWAY_PLIST_PATH,
};
mod diagnostics;
use crate::host::{host_config, ExecutionTarget, HostId};
use crate::runtime::{
    Clock, FixedOperation, GatewayReadKind, NetworkRequest, RuntimeError, RuntimePort,
};
use crate::verb::VerbNeed;
use diagnostics::{auth_health_cause, read_gateway_payload};
pub(crate) use diagnostics::{GatewayPoolDiagnostics, GatewayPoolResult};
use serde_json::{Map, Value};
use std::fs;
use std::path::PathBuf;

const GATEWAY_PORT: u16 = 7999;
const GATEWAY_AUTH_PATH_STATUS_EXPECTATION: GatewayAuthExpectation =
    GatewayAuthExpectation::AuthRequired;

async fn auth_status<R: RuntimePort>(runtime: &mut R) -> Result<Option<u16>, RuntimeError> {
    let reply = runtime
        .network(NetworkRequest::GatewayRead {
            kind: GatewayReadKind::AuthStatus,
        })
        .await?;
    Ok(Some(reply.status))
}

async fn listener_facts<R: RuntimePort>(
    scope: &HelperScope,
    runtime: &mut R,
) -> (GatewayListenerFacts, Option<String>) {
    let expected = match scope.target {
        ExecutionTarget::Remote(HostId::Mac) => GatewayAuthExpectation::LocalNoAuth,
        ExecutionTarget::Remote(HostId::Vps) | ExecutionTarget::LocalPi => {
            GATEWAY_AUTH_PATH_STATUS_EXPECTATION
        }
    };
    let unknown = |detail: Option<String>| {
        (
            GatewayListenerFacts {
                bind: GatewayBindScope::Unknown,
                reachable: None,
                refused: false,
                health: None,
                auth: None,
            },
            detail,
        )
    };
    if !scope.allows(VerbNeed::ServiceRead) {
        return unknown(Some(
            "gateway listener capability denied: serviceRead".to_owned(),
        ));
    }
    let read = match runtime
        .fixed_operation(FixedOperation::GatewayListenerRead)
        .await
    {
        Ok(read) => read,
        Err(RuntimeError::Denied) => {
            return unknown(Some(
                "gateway listener capability denied: serviceRead".to_owned(),
            ))
        }
        Err(_) => return unknown(Some("gateway listener table was unreadable".to_owned())),
    };
    let mut bind = if read.timed_out || read.code.is_none() {
        GatewayBindScope::Unknown
    } else {
        parse_listener_bind_scope(&String::from_utf8_lossy(&read.stdout), GATEWAY_PORT)
    };
    if bind == GatewayBindScope::Absent && !matches!(read.code, Some(0) | Some(1)) {
        bind = GatewayBindScope::Unknown;
    }
    let mut skip_health = false;
    let mut force_unknown_reachability = false;
    let (auth, detail) = match auth_status(runtime).await {
        Ok(status) => (Some(classify_gateway_auth(status, expected)), None),
        Err(RuntimeError::Denied) => {
            skip_health = true;
            force_unknown_reachability = true;
            (
                Some(classify_gateway_auth(None, expected)),
                Some("gateway auth status read capability denied".to_owned()),
            )
        }
        Err(RuntimeError::Deadline) => {
            skip_health = true;
            force_unknown_reachability = true;
            (
                Some(classify_gateway_auth(None, expected)),
                Some("gateway auth status read timed out".to_owned()),
            )
        }
        Err(_) => (Some(classify_gateway_auth(None, expected)), None),
    };
    let reachable = if force_unknown_reachability {
        None
    } else {
        match bind {
            GatewayBindScope::Lan | GatewayBindScope::Loopback => Some(true),
            GatewayBindScope::Absent => Some(false),
            GatewayBindScope::Unknown => None,
        }
    };
    let health = if skip_health {
        None
    } else {
        match runtime
            .network(NetworkRequest::GatewayRead {
                kind: GatewayReadKind::Health,
            })
            .await
        {
            Ok(reply) => Some(reply.status),
            Err(_) => None,
        }
    };
    (
        GatewayListenerFacts {
            bind,
            reachable,
            refused: bind == GatewayBindScope::Absent,
            health,
            auth,
        },
        detail,
    )
}

async fn job_facts<R: RuntimePort>(runtime: &mut R) -> Option<GatewayJobFacts> {
    runtime
        .fixed_operation(FixedOperation::GatewayJobRead)
        .await
        .ok()
        .filter(|output| !output.timed_out && output.code == Some(0))
        .map(|output| parse_launchctl_print(&String::from_utf8_lossy(&output.stdout)))
}

fn gateway_paths(scope: &HelperScope) -> (PathBuf, PathBuf) {
    #[cfg(debug_assertions)]
    if scope.gateway_fixture {
        return (
            scope.home.clone(),
            scope
                .home
                .join("Library/LaunchAgents/com.ubiquity.ai.local.plist"),
        );
    }
    let _ = scope;
    (
        PathBuf::from(host_config(HostId::Mac).home),
        PathBuf::from(GATEWAY_PLIST_PATH),
    )
}

fn on_disk_arguments(scope: &HelperScope) -> Option<Vec<String>> {
    let bytes = fs::read(gateway_paths(scope).1).ok()?;
    parse_plist_program_arguments(&String::from_utf8_lossy(&bytes))
}

pub async fn host_gateway_evaluation<R: RuntimePort>(
    scope: &HelperScope,
    runtime: &mut R,
) -> GatewayEvaluation {
    match scope.target {
        ExecutionTarget::Remote(HostId::Vps) => {
            let (facts, detail) = listener_facts(scope, runtime).await;
            if detail.is_some() {
                let mut evaluation = evaluate_vps_gateway(
                    crate::gateway::GatewayListenerState::Unknown,
                    facts.auth.clone(),
                );
                evaluation.status = GatewayStatus::Unknown;
                evaluation.detail = detail;
                return evaluation;
            }
            let (listener, listener_detail) = classify_gateway_listener(&facts, false);
            let mut evaluation = evaluate_vps_gateway(listener, facts.auth.clone());
            evaluation.health = facts.health;
            apply_vps_health_fallback(&mut evaluation);
            if matches!(scope.invocation, crate::verb::HelperInvocation::Cycle) {
                let (state, _) = unit_state(scope, runtime).await;
                evaluation.unit_state = Some(state.as_str().to_owned());
            }
            if evaluation.detail.is_none() {
                evaluation.detail = listener_detail;
            }
            evaluation
        }
        ExecutionTarget::Remote(HostId::Mac) => {
            let (expected_home, plist) = gateway_paths(scope);
            let host_match = scope.home == expected_home;
            let uid_match = host_match && current_uid() == GATEWAY_JOB_UID;
            let mut input = GatewayInput {
                host_match,
                uid_match,
                applicable: None,
                listener: crate::gateway::GatewayListenerState::Unknown,
                health: None,
                auth: None,
                plist_trusted: None,
                plist_detail: None,
                loaded: None,
                on_disk_arguments: None,
            };
            if !host_match || !uid_match {
                return evaluate_gateway(input);
            }
            input.applicable = gateway_provider_applicable(&scope.home);
            if input.applicable != Some(true) {
                return evaluate_gateway(input);
            }
            let (facts, detail) = listener_facts(scope, runtime).await;
            if let Some(detail) = detail {
                input.plist_detail = Some(detail);
                return evaluate_gateway(input);
            }
            input.health = facts.health;
            input.auth = facts.auth.clone();
            let (listener, listener_detail) = classify_gateway_listener(&facts, true);
            input.listener = listener;
            input.plist_detail = listener_detail;
            if listener == crate::gateway::GatewayListenerState::Ok
                || listener == crate::gateway::GatewayListenerState::LoopbackOnly
                || listener == crate::gateway::GatewayListenerState::Unknown
            {
                let job = job_facts(runtime).await;
                let unit = parse_mac_job_state(job.clone());
                input.loaded = job;
                let mut evaluation = evaluate_gateway(input);
                evaluation.unit_state = Some(unit.as_str().to_owned());
                return evaluation;
            }
            let trust = inspect_trusted_plist(&plist, GATEWAY_JOB_UID);
            input.plist_trusted = Some(trust.trusted);
            if trust.detail.is_some() {
                input.plist_detail = trust.detail;
            }
            if trust.trusted {
                input.on_disk_arguments = on_disk_arguments(scope);
            }
            let job = job_facts(runtime).await;
            let unit = parse_mac_job_state(job.clone());
            input.loaded = job;
            let mut evaluation = evaluate_gateway(input);
            evaluation.unit_state = Some(unit.as_str().to_owned());
            evaluation
        }
        ExecutionTarget::LocalPi => not_applicable_gateway(),
    }
}

pub async fn gateway_pool_facts<R: RuntimePort, C: Clock>(
    scope: &HelperScope,
    runtime: &mut R,
    clock: &C,
) -> GatewayPoolFacts {
    gateway_pool_result(scope, runtime, clock).await.facts
}

pub(super) async fn gateway_pool_result<R: RuntimePort, C: Clock>(
    scope: &HelperScope,
    runtime: &mut R,
    clock: &C,
) -> GatewayPoolResult {
    let Some(_repo) = gateway_repo(scope) else {
        return GatewayPoolResult::not_attempted(super::gateway_unknown_pool(
            "this host owns no gateway repository",
        ));
    };
    let upstream = match runtime
        .network(NetworkRequest::GatewayRead {
            kind: GatewayReadKind::UpstreamHealth,
        })
        .await
    {
        Ok(reply) if reply.status == 200 && !reply.truncated => {
            match serde_json::from_slice::<Value>(&reply.body) {
                Ok(value) => value,
                Err(_) => {
                    return GatewayPoolResult::not_attempted(super::gateway_unknown_pool(
                        "pool health read was inconclusive",
                    ))
                }
            }
        }
        Ok(reply) if reply.status != 200 => {
            return GatewayPoolResult::not_attempted(super::gateway_unknown_pool(format!(
                "pool health read returned HTTP {}",
                reply.status
            )));
        }
        _ => {
            return GatewayPoolResult::not_attempted(super::gateway_unknown_pool(
                "pool health read was inconclusive",
            ))
        }
    };
    let mut pool = parse_gateway_pool_facts(&upstream);
    let (capacity, capacity_read) =
        read_gateway_payload(runtime, GatewayReadKind::AdminCapacity).await;
    let (identities, identity_read) =
        read_gateway_payload(runtime, GatewayReadKind::AdminIdentity).await;
    let auth_health = match (capacity.as_ref(), identities.as_ref()) {
        (Some(capacity), Some(identities)) => {
            parse_gateway_account_health(&upstream, capacity, identities, clock.wall_ms())
        }
        _ => crate::gateway::unknown_gateway_account_health(
            "gateway account health read was inconclusive",
        ),
    };
    let auth_health_cause = auth_health_cause(&auth_health);
    pool.auth_health = Some(auth_health);
    GatewayPoolResult {
        facts: pool,
        diagnostics: GatewayPoolDiagnostics {
            capacity_read,
            identity_read,
            auth_health_cause,
        },
    }
}

pub async fn gateway_pool<R, C>(
    scope: &HelperScope,
    runtime: &mut R,
    clock: &C,
) -> crate::protocol::HelperEnvelope
where
    R: RuntimePort,
    C: Clock,
{
    let applicable = gateway_repo(scope).is_some();
    let pool = if applicable {
        Some(gateway_pool_facts(scope, runtime, clock).await)
    } else {
        None
    };
    let ok = pool.as_ref().is_none_or(|pool| {
        pool.state == GatewayPoolState::Ok
            && pool
                .auth_health
                .as_ref()
                .is_some_and(|health| health.state == crate::gateway::GatewayAccountHealthState::Ok)
    });
    let mut fields = Map::new();
    fields.insert(
        "host".to_owned(),
        Value::String(scope.host_name().to_owned()),
    );
    fields.insert("applicable".to_owned(), Value::Bool(applicable));
    fields.insert(
        "pool".to_owned(),
        pool.map(|pool| serde_json::to_value(pool).unwrap_or(Value::Null))
            .unwrap_or(Value::Null),
    );
    envelope("gateway-pool", ok, None, fields)
}

fn attempt_record(scope: &HelperScope) -> Option<Value> {
    let path = state_file(scope, "gateway-recovery.json");
    let value = read_state_json(&path)?;
    (value.get("fingerprint").and_then(Value::as_str).is_some()
        && value.get("outcome").and_then(Value::as_str).is_some())
    .then_some(value)
}

fn write_attempt(
    scope: &HelperScope,
    fingerprint: &str,
    attempted_at_ms: i64,
    outcome: &str,
) -> std::io::Result<()> {
    write_state_json(
        &state_file(scope, "gateway-recovery.json"),
        &serde_json::json!({
            "schema": 1,
            "fingerprint": fingerprint,
            "attemptedAtMs": attempted_at_ms,
            "outcome": outcome
        }),
    )
}

async fn definition_current<R: RuntimePort>(scope: &HelperScope, runtime: &mut R) -> Option<bool> {
    let trust = inspect_trusted_plist(&gateway_paths(scope).1, GATEWAY_JOB_UID);
    if !trust.trusted {
        return None;
    }
    let on_disk = on_disk_arguments(scope)?;
    let loaded = job_facts(runtime).await?;
    if !loaded.known || loaded.state.is_none() {
        return None;
    }
    let arguments = loaded.arguments?;
    if loaded.plist_path.as_deref() != Some(GATEWAY_PLIST_PATH) {
        return None;
    }
    Some(crate::gateway::arguments_equal(&arguments, &on_disk))
}

async fn reload_job<R: RuntimePort>(
    scope: &HelperScope,
    runtime: &mut R,
) -> (bool, Option<String>) {
    let output = match runtime
        .fixed_operation(FixedOperation::MacGatewayDefinitionReload)
        .await
    {
        Ok(output) => output,
        Err(RuntimeError::Denied) => {
            return (false, Some("gateway reload capability denied".to_owned()))
        }
        Err(_) => return (false, Some("gateway reload failed".to_owned())),
    };
    if output.timed_out {
        return (false, Some("gateway reload timed out".to_owned()));
    }
    if output.code != Some(0) {
        return (
            false,
            Some(format!(
                "gateway reload exit {}",
                output
                    .code
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| "unknown".to_owned())
            )),
        );
    }
    match definition_current(scope, runtime).await {
        Some(true) => {}
        Some(false) => {
            return (
                false,
                Some("loaded arguments still differ after reload".to_owned()),
            )
        }
        None => return (false, Some("reload verification inconclusive".to_owned())),
    }
    for attempt in 0..3 {
        let (facts, detail) = listener_facts(scope, runtime).await;
        if detail.is_none()
            && classify_gateway_listener(&facts, true).0 == crate::gateway::GatewayListenerState::Ok
        {
            return (true, None);
        }
        if attempt < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }
    (
        true,
        Some("definition reloaded; required gateway listener still failing".to_owned()),
    )
}

pub async fn gateway_reload<R, C>(
    scope: &HelperScope,
    runtime: &mut R,
    clock: &C,
) -> crate::protocol::HelperEnvelope
where
    R: RuntimePort,
    C: Clock,
{
    let mut fields = Map::new();
    fields.insert("fingerprint".to_owned(), Value::Null);
    if !matches!(scope.target, ExecutionTarget::Remote(HostId::Mac)) {
        fields.insert(
            "result".to_owned(),
            Value::String("not-eligible".to_owned()),
        );
        return envelope(
            "gateway-reload",
            false,
            Some("no Mac gateway target on this host".to_owned()),
            fields,
        );
    }
    let evaluation = host_gateway_evaluation(scope, runtime).await;
    let Some(fingerprint) = evaluation
        .fingerprint
        .clone()
        .filter(|_| evaluation.recovery_eligible)
    else {
        fields.insert(
            "result".to_owned(),
            Value::String("not-eligible".to_owned()),
        );
        return envelope("gateway-reload", false, evaluation.detail, fields);
    };
    fields.insert(
        "fingerprint".to_owned(),
        Value::String(fingerprint[..fingerprint.len().min(16)].to_owned()),
    );
    if let Some(record) = attempt_record(scope).filter(|record| {
        record.get("fingerprint").and_then(Value::as_str) == Some(fingerprint.as_str())
    }) {
        let prior = record
            .get("outcome")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        fields.insert(
            "result".to_owned(),
            Value::String("already-attempted".to_owned()),
        );
        return envelope(
            "gateway-reload",
            false,
            Some(format!("prior outcome: {prior}")),
            fields,
        );
    }
    if write_attempt(scope, &fingerprint, clock.wall_ms(), "attempting").is_err() {
        fields.insert(
            "result".to_owned(),
            Value::String("record-failed".to_owned()),
        );
        return envelope(
            "gateway-reload",
            false,
            Some("attempt record could not be written".to_owned()),
            fields,
        );
    }
    let confirm = host_gateway_evaluation(scope, runtime).await;
    if !confirm.recovery_eligible || confirm.fingerprint.as_deref() != Some(fingerprint.as_str()) {
        let _ = write_attempt(scope, &fingerprint, clock.wall_ms(), "precondition-changed");
        fields.insert(
            "result".to_owned(),
            Value::String("precondition-changed".to_owned()),
        );
        return envelope(
            "gateway-reload",
            false,
            Some("signature changed before the reload".to_owned()),
            fields,
        );
    }
    let (ok, detail) = reload_job(scope, runtime).await;
    let _ = write_attempt(
        scope,
        &fingerprint,
        clock.wall_ms(),
        if ok { "reloaded" } else { "reload-failed" },
    );
    fields.insert(
        "result".to_owned(),
        Value::String(if ok { "reloaded" } else { "reload-failed" }.to_owned()),
    );
    envelope("gateway-reload", ok, detail, fields)
}

pub async fn gateway_pool_repair<R, C>(
    scope: &HelperScope,
    runtime: &mut R,
    clock: &C,
) -> crate::protocol::HelperEnvelope
where
    R: RuntimePort,
    C: Clock,
{
    let mut fields = Map::new();
    fields.insert(
        "host".to_owned(),
        Value::String(scope.host_name().to_owned()),
    );
    if gateway_repo(scope).is_none() {
        fields.insert("applicable".to_owned(), Value::Bool(false));
        fields.insert(
            "repair".to_owned(),
            serde_json::to_value(GatewayPoolRepairFacts {
                attempted: false,
                ok: false,
                detail: "no gateway on this host".to_owned(),
            })
            .unwrap_or(Value::Null),
        );
        return envelope(
            "gateway-pool-repair",
            false,
            Some("no gateway on this host".to_owned()),
            fields,
        );
    }
    fields.insert("applicable".to_owned(), Value::Bool(true));
    let before = gateway_pool_facts(scope, runtime, clock).await;
    let candidates: Vec<_> = [crate::host::ProfileId::Primary]
        .into_iter()
        .filter(|profile| {
            crate::credentials::read_regular_bytes(&crate::host::profile_path(
                &scope.home,
                *profile,
            ))
            .ok()
            .is_some_and(|bytes| {
                crate::credentials::inspect_access_binding(&scope.home, *profile, &bytes).is_some()
            })
        })
        .collect();
    if candidates.is_empty() {
        let repair = GatewayPoolRepairFacts {
            attempted: false,
            ok: false,
            detail: "no bound external consumer".to_owned(),
        };
        fields.insert(
            "repair".to_owned(),
            serde_json::to_value(&repair).unwrap_or(Value::Null),
        );
        fields.insert(
            "before".to_owned(),
            serde_json::to_value(&before).unwrap_or(Value::Null),
        );
        fields.insert(
            "after".to_owned(),
            serde_json::to_value(&before).unwrap_or(Value::Null),
        );
        return envelope(
            "gateway-pool-repair",
            false,
            Some("no bound external consumer".to_owned()),
            fields,
        );
    }
    let started = clock.wall_ms();
    let mut repair = None;
    for profile in candidates {
        let remaining = 120_000 - (clock.wall_ms() - started).clamp(0, 120_000);
        if remaining <= 0 {
            repair = Some(GatewayPoolRepairFacts {
                attempted: true,
                ok: false,
                detail: "gateway pool repair deadline exhausted".to_owned(),
            });
            break;
        }
        let facts = match runtime
            .fixed_operation(FixedOperation::ExternalOnlyGatewayPoolRepair {
                profile,
                timeout_ms: remaining as u64,
            })
            .await
        {
            Ok(output) if !output.timed_out && output.code == Some(0) => GatewayPoolRepairFacts {
                attempted: true,
                ok: true,
                detail: super::support::truncate_detail(
                    &format!(
                        "{}: {} {}",
                        profile.as_str(),
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    )
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" "),
                    300,
                ),
            },
            Ok(output) => GatewayPoolRepairFacts {
                attempted: true,
                ok: false,
                detail: if output.timed_out {
                    format!("{}: gateway pool repair timed out", profile.as_str())
                } else {
                    super::support::truncate_detail(
                        &format!(
                            "{}: {} {}",
                            profile.as_str(),
                            String::from_utf8_lossy(&output.stdout),
                            String::from_utf8_lossy(&output.stderr)
                        )
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" "),
                        300,
                    )
                },
            },
            Err(RuntimeError::Denied) => GatewayPoolRepairFacts {
                attempted: false,
                ok: false,
                detail: "gateway pool repair capability denied".to_owned(),
            },
            Err(_) => GatewayPoolRepairFacts {
                attempted: false,
                ok: false,
                detail: "gateway pool repair backend unavailable".to_owned(),
            },
        };
        let terminal = facts.ok || !facts.attempted || facts.detail.contains("deadline exhausted");
        repair = Some(facts);
        if terminal {
            break;
        }
    }
    let repair = repair.unwrap_or(GatewayPoolRepairFacts {
        attempted: false,
        ok: false,
        detail: "no bound external consumer".to_owned(),
    });
    let after = gateway_pool_facts(scope, runtime, clock).await;
    let ok = repair.ok && after.state == GatewayPoolState::Ok;
    fields.insert(
        "repair".to_owned(),
        serde_json::to_value(&repair).unwrap_or(Value::Null),
    );
    fields.insert(
        "before".to_owned(),
        serde_json::to_value(&before).unwrap_or(Value::Null),
    );
    fields.insert(
        "after".to_owned(),
        serde_json::to_value(&after).unwrap_or(Value::Null),
    );
    envelope("gateway-pool-repair", ok, None, fields)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GatewayUnitState {
    Active,
    Inactive,
    Unknown,
}

impl GatewayUnitState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Inactive => "inactive",
            Self::Unknown => "unknown",
        }
    }
}

fn apply_vps_health_fallback(evaluation: &mut crate::gateway::GatewayEvaluation) {
    // The VPS Cycle wrapper runs under PrivateUsers/ProtectSystem, where lsof
    // can fail to see the host listener even while the gateway serves
    // /health from the shared loopback namespace. A 200 health reply is
    // stronger evidence than an empty lsof table, so it resolves only the
    // listener-absent case; a stopped service still fails health and stays
    // unavailable for gateway-ensure.
    if evaluation.health == Some(200)
        && evaluation.status == crate::gateway::GatewayStatus::Unavailable
    {
        evaluation.status = crate::gateway::GatewayStatus::Ok;
        evaluation.detail = None;
    }
}

fn parse_vps_unit_state(output: &crate::process::ProcessOutput) -> GatewayUnitState {
    if output.timed_out || output.code != Some(0) {
        return GatewayUnitState::Unknown;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    match text.lines().next().unwrap_or_default().trim() {
        "active" | "activating" | "reloading" => GatewayUnitState::Active,
        "inactive" | "failed" => GatewayUnitState::Inactive,
        _ => GatewayUnitState::Unknown,
    }
}

fn parse_mac_job_state(facts: Option<GatewayJobFacts>) -> GatewayUnitState {
    match facts {
        Some(facts) if facts.known && facts.state.as_deref() == Some("running") => {
            GatewayUnitState::Active
        }
        Some(facts) if facts.known => GatewayUnitState::Inactive,
        _ => GatewayUnitState::Unknown,
    }
}

async fn unit_state<R: RuntimePort>(
    scope: &HelperScope,
    runtime: &mut R,
) -> (GatewayUnitState, Option<String>) {
    match scope.target {
        ExecutionTarget::Remote(HostId::Vps) => {
            match runtime
                .fixed_operation(FixedOperation::GatewayUnitRead)
                .await
            {
                Ok(output) => {
                    let state = parse_vps_unit_state(&output);
                    let detail = (state == GatewayUnitState::Unknown).then(|| {
                        if output.timed_out {
                            "gateway unit state read timed out".to_owned()
                        } else {
                            format!(
                                "gateway unit state read exit {}",
                                output
                                    .code
                                    .map(|code| code.to_string())
                                    .unwrap_or_else(|| "unknown".to_owned())
                            )
                        }
                    });
                    (state, detail)
                }
                Err(RuntimeError::Denied) => (
                    GatewayUnitState::Unknown,
                    Some("gateway unit state capability denied".to_owned()),
                ),
                Err(_) => (
                    GatewayUnitState::Unknown,
                    Some("gateway unit state backend unavailable".to_owned()),
                ),
            }
        }
        ExecutionTarget::Remote(HostId::Mac) => {
            let facts = job_facts(runtime).await;
            let state = parse_mac_job_state(facts);
            let detail = (state == GatewayUnitState::Unknown)
                .then(|| "gateway job state is not readable".to_owned());
            (state, detail)
        }
        ExecutionTarget::LocalPi => (
            GatewayUnitState::Unknown,
            Some("no gateway target on this host".to_owned()),
        ),
    }
}

fn command_failure(output: &crate::process::ProcessOutput) -> Option<String> {
    if output.timed_out {
        return Some("service command timed out".to_owned());
    }
    if output.code != Some(0) {
        return Some(format!(
            "service command exit {}",
            output
                .code
                .map(|code| code.to_string())
                .unwrap_or_else(|| "unknown".to_owned())
        ));
    }
    None
}

async fn state_after<R: RuntimePort>(scope: &HelperScope, runtime: &mut R) -> GatewayUnitState {
    let mut state = GatewayUnitState::Unknown;
    for attempt in 0..5 {
        state = unit_state(scope, runtime).await.0;
        if state == GatewayUnitState::Active {
            return state;
        }
        if attempt < 4 {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }
    state
}

fn gateway_envelope(
    op: &str,
    ok: bool,
    detail: Option<String>,
    host: &str,
    result: &str,
    action: &str,
    state: GatewayUnitState,
) -> crate::protocol::HelperEnvelope {
    let mut fields = Map::new();
    fields.insert("host".to_owned(), Value::String(host.to_owned()));
    fields.insert("result".to_owned(), Value::String(result.to_owned()));
    fields.insert("action".to_owned(), Value::String(action.to_owned()));
    fields.insert(
        "activeState".to_owned(),
        Value::String(state.as_str().to_owned()),
    );
    super::envelope(op, ok, detail, fields)
}

pub async fn gateway_ensure<R: RuntimePort>(
    scope: &HelperScope,
    runtime: &mut R,
) -> crate::protocol::HelperEnvelope {
    if !matches!(scope.target, ExecutionTarget::Remote(_)) {
        return gateway_envelope(
            "gateway-ensure",
            false,
            Some("no gateway target on this host".to_owned()),
            scope.host_name(),
            "not-eligible",
            "none",
            GatewayUnitState::Unknown,
        );
    }
    let (before, read_detail) = unit_state(scope, runtime).await;
    match before {
        GatewayUnitState::Active => gateway_envelope(
            "gateway-ensure",
            true,
            None,
            scope.host_name(),
            "running",
            "none",
            before,
        ),
        GatewayUnitState::Inactive => {
            let output = match runtime
                .fixed_operation(FixedOperation::GatewayEnsureStart)
                .await
            {
                Ok(output) => output,
                Err(RuntimeError::Denied) => {
                    return gateway_envelope(
                        "gateway-ensure",
                        false,
                        Some("gateway start capability denied".to_owned()),
                        scope.host_name(),
                        "start-failed",
                        "start",
                        before,
                    )
                }
                Err(_) => {
                    return gateway_envelope(
                        "gateway-ensure",
                        false,
                        Some("gateway start backend unavailable".to_owned()),
                        scope.host_name(),
                        "start-failed",
                        "start",
                        before,
                    )
                }
            };
            if let Some(detail) = command_failure(&output) {
                return gateway_envelope(
                    "gateway-ensure",
                    false,
                    Some(detail),
                    scope.host_name(),
                    "start-failed",
                    "start",
                    before,
                );
            }
            let after = state_after(scope, runtime).await;
            if after == GatewayUnitState::Active {
                gateway_envelope(
                    "gateway-ensure",
                    true,
                    None,
                    scope.host_name(),
                    "started",
                    "start",
                    after,
                )
            } else {
                gateway_envelope(
                    "gateway-ensure",
                    false,
                    Some("gateway unit did not become active after start".to_owned()),
                    scope.host_name(),
                    "start-failed",
                    "start",
                    after,
                )
            }
        }
        GatewayUnitState::Unknown => gateway_envelope(
            "gateway-ensure",
            false,
            read_detail,
            scope.host_name(),
            "state-unknown",
            "none",
            before,
        ),
    }
}

pub async fn gateway_restart<R: RuntimePort>(
    scope: &HelperScope,
    runtime: &mut R,
) -> crate::protocol::HelperEnvelope {
    if !matches!(scope.target, ExecutionTarget::Remote(_)) {
        return gateway_envelope(
            "gateway-restart",
            false,
            Some("no gateway target on this host".to_owned()),
            scope.host_name(),
            "not-eligible",
            "none",
            GatewayUnitState::Unknown,
        );
    }
    let (before, read_detail) = unit_state(scope, runtime).await;
    if before != GatewayUnitState::Active {
        return gateway_envelope(
            "gateway-restart",
            false,
            read_detail.or_else(|| Some("gateway unit is not active".to_owned())),
            scope.host_name(),
            if before == GatewayUnitState::Inactive {
                "not-active"
            } else {
                "state-unknown"
            },
            "none",
            before,
        );
    }
    let output = match runtime
        .fixed_operation(FixedOperation::GatewayRestart)
        .await
    {
        Ok(output) => output,
        Err(RuntimeError::Denied) => {
            return gateway_envelope(
                "gateway-restart",
                false,
                Some("gateway restart capability denied".to_owned()),
                scope.host_name(),
                "restart-failed",
                "restart",
                before,
            )
        }
        Err(_) => {
            return gateway_envelope(
                "gateway-restart",
                false,
                Some("gateway restart backend unavailable".to_owned()),
                scope.host_name(),
                "restart-failed",
                "restart",
                before,
            )
        }
    };
    if let Some(detail) = command_failure(&output) {
        return gateway_envelope(
            "gateway-restart",
            false,
            Some(detail),
            scope.host_name(),
            "restart-failed",
            "restart",
            before,
        );
    }
    let after = state_after(scope, runtime).await;
    if after == GatewayUnitState::Active {
        gateway_envelope(
            "gateway-restart",
            true,
            None,
            scope.host_name(),
            "restarted",
            "restart",
            after,
        )
    } else {
        gateway_envelope(
            "gateway-restart",
            false,
            Some("gateway unit is not active after restart".to_owned()),
            scope.host_name(),
            "restart-failed",
            "restart",
            after,
        )
    }
}

#[cfg(test)]
mod tests;
