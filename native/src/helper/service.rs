//! Helper verbs 1-6 and 10-14: inspection, validation, native refresh,
//! recovery/restart, bounded logs, managed update, and additive config repair.

use super::probe::probe_report;
use super::support::{
    active_session_count, cli_version, daemon_credential_report, inspect_profile_for,
    managed_codex_version, profile_home_for, read_refresh_info, read_state_json, rpc_or_null,
    state_file, truncate_detail, wait_socket_released, write_state_json,
};
use super::{envelope, HelperScope};
use crate::credentials::{
    read_regular_bytes, validate_credential_with_runtime, ACCESS_SHARING, AUTH_POLICY,
};
use crate::gateway::{shared_pool_lineage, GatewayAccountHealthState, GatewayPoolState};
use crate::host::{profile_path, ExecutionTarget, HostId, ProfileId, PROFILES};
use crate::protocol::{HelperEnvelope, UsageValidation, ValidationClass};
use crate::rpc::ClientInfo;
use crate::runtime::{Clock, DaemonLauncherAction, FixedOperation, RuntimeError, RuntimePort};
use crate::verb::ALL_VERBS;
use serde_json::{json, Map, Value};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use tokio::time::{sleep, Duration};

const REFRESH_FRESH_WINDOW_MS: i64 = 20 * 60 * 60 * 1_000;
const RECOVERY_COOLDOWN_MS: i64 = 30 * 60_000;
const DAEMON_RESTART_COOLDOWN_MS: i64 = 30 * 60_000;

pub async fn inspect<R: RuntimePort>(scope: &HelperScope, runtime: &mut R) -> HelperEnvelope {
    let profiles = PROFILES
        .iter()
        .map(|profile| inspect_profile_for(&scope.home, profile.id))
        .collect::<Vec<_>>();
    let verbs = ALL_VERBS
        .iter()
        .map(|verb| Value::String(verb.as_str().to_owned()))
        .collect::<Vec<_>>();
    let mut fields = Map::new();
    fields.insert(
        "host".to_owned(),
        Value::String(scope.host_name().to_owned()),
    );
    match runtime.socket_state(ProfileId::Primary).await {
        Ok(present) => {
            fields.insert("socketPresent".to_owned(), Value::Bool(present));
        }
        Err(_) => {
            fields.insert("socketPresent".to_owned(), Value::Null);
            fields.insert(
                "socketState".to_owned(),
                Value::String("unknown".to_owned()),
            );
        }
    }
    fields.insert("verbs".to_owned(), Value::Array(verbs));
    fields.insert(
        "profiles".to_owned(),
        serde_json::to_value(profiles).unwrap_or(Value::Null),
    );
    fields.insert(
        "accessSharing".to_owned(),
        Value::String(ACCESS_SHARING.to_owned()),
    );
    envelope("inspect", true, None, fields)
}

pub async fn cycle<R, C>(scope: &HelperScope, runtime: &mut R, clock: &C) -> HelperEnvelope
where
    R: RuntimePort,
    C: Clock,
{
    let (host, report) = probe_report(scope, runtime, clock).await;
    let profiles = PROFILES
        .iter()
        .map(|profile| inspect_profile_for(&scope.home, profile.id))
        .collect::<Vec<_>>();
    let gateway = super::gateway_ops::host_gateway_evaluation(scope, runtime).await;
    let pool_result = match scope.target {
        ExecutionTarget::Remote(_) => {
            Some(super::gateway_ops::gateway_pool_result(scope, runtime, clock).await)
        }
        ExecutionTarget::LocalPi => None,
    };
    let pool = pool_result.as_ref().map(|result| result.facts.clone());
    let mut pool_lineage = Vec::new();
    if let Some(pool) = pool.as_ref() {
        let digests = PROFILES
            .iter()
            .filter_map(|profile| {
                super::support::refresh_digest_for(&scope.home, profile.id)
                    .map(|digest| (profile.id, digest))
            })
            .collect::<Vec<_>>();
        let homes = PROFILES
            .iter()
            .map(|profile| {
                (
                    profile.id,
                    profile_home_for(scope, profile.id)
                        .to_string_lossy()
                        .into_owned(),
                )
            })
            .collect::<Vec<_>>();
        pool_lineage = shared_pool_lineage(&pool.slots, &digests, &homes);
    }
    let ok = report.status == crate::protocol::ProbeStatus::Ok
        && pool.as_ref().is_none_or(|pool| {
            pool.state == GatewayPoolState::Ok
                && pool
                    .auth_health
                    .as_ref()
                    .is_some_and(|health| health.state == GatewayAccountHealthState::Ok)
        });
    let verbs = ALL_VERBS
        .iter()
        .map(|verb| Value::String(verb.as_str().to_owned()))
        .collect::<Vec<_>>();
    let mut fields = Map::new();
    fields.insert(
        "credentialPolicy".to_owned(),
        Value::String(AUTH_POLICY.to_owned()),
    );
    fields.insert(
        "accessSharing".to_owned(),
        Value::String(ACCESS_SHARING.to_owned()),
    );
    fields.insert("host".to_owned(), Value::String(host));
    fields.insert("verbs".to_owned(), Value::Array(verbs));
    fields.insert(
        "report".to_owned(),
        serde_json::to_value(report).unwrap_or(Value::Null),
    );
    fields.insert(
        "profiles".to_owned(),
        serde_json::to_value(profiles).unwrap_or(Value::Null),
    );
    fields.insert("validations".to_owned(), Value::Array(Vec::new()));
    fields.insert(
        "gateway".to_owned(),
        serde_json::to_value(gateway).unwrap_or(Value::Null),
    );
    fields.insert(
        "pool".to_owned(),
        pool.map(|pool| serde_json::to_value(pool).unwrap_or(Value::Null))
            .unwrap_or(Value::Null),
    );
    if let Some(result) = pool_result.as_ref() {
        result.append_to(&mut fields);
    } else {
        super::gateway_ops::GatewayPoolDiagnostics::not_attempted().append_to(&mut fields);
    }
    fields.insert(
        "poolLineage".to_owned(),
        serde_json::to_value(pool_lineage).unwrap_or(Value::Null),
    );
    envelope("cycle", ok, None, fields)
}

async fn validate_profile<R: RuntimePort>(
    scope: &HelperScope,
    profile: ProfileId,
    runtime: &mut R,
) -> UsageValidation {
    let path = profile_path(&scope.home, profile);
    let bytes = match read_regular_bytes(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return UsageValidation {
                profile,
                class: ValidationClass::Invalid,
                http_status: None,
                detail: Some("credential file missing".to_owned()),
                extra: Default::default(),
            }
        }
        Err(_) => {
            return UsageValidation {
                profile,
                class: ValidationClass::Invalid,
                http_status: None,
                detail: Some("credential file is not a regular file".to_owned()),
                extra: Default::default(),
            }
        }
    };
    let sha = crate::credentials::sha256_hex(&bytes);
    let mut result = validate_credential_with_runtime(&bytes, profile, runtime).await;
    let unchanged = read_regular_bytes(&path)
        .map(|current| crate::credentials::sha256_hex(&current) == sha)
        .unwrap_or(false);
    if !unchanged {
        return UsageValidation {
            profile,
            class: ValidationClass::Unknown,
            http_status: None,
            detail: Some("credential generation changed during validation".to_owned()),
            extra: Default::default(),
        };
    }
    result
        .extra
        .insert("validatedSha256".to_owned(), Value::String(sha));
    result
}

pub async fn validate<R, C>(
    scope: &HelperScope,
    profile: ProfileId,
    runtime: &mut R,
    _clock: &C,
) -> HelperEnvelope
where
    R: RuntimePort,
    C: Clock,
{
    let result = validate_profile(scope, profile, runtime).await;
    let mut fields = Map::new();
    fields.insert(
        "result".to_owned(),
        serde_json::to_value(result).unwrap_or(Value::Null),
    );
    envelope("validate", true, None, fields)
}

pub async fn validate_all<R, C>(scope: &HelperScope, runtime: &mut R, _clock: &C) -> HelperEnvelope
where
    R: RuntimePort,
    C: Clock,
{
    let mut results = Vec::new();
    for profile in PROFILES {
        results.push(validate_profile(scope, profile.id, runtime).await);
    }
    let mut fields = Map::new();
    fields.insert(
        "results".to_owned(),
        serde_json::to_value(results).unwrap_or(Value::Null),
    );
    envelope("validate", true, None, fields)
}

async fn owner_refresh<R: RuntimePort>(
    scope: &HelperScope,
    profile: ProfileId,
    runtime: &mut R,
) -> Result<(), &'static str> {
    let mut session = runtime
        .rpc(profile)
        .await
        .map_err(|_| "control socket unavailable")?;
    let init = session
        .initialize(ClientInfo {
            name: "codex-remote-watchdog-refresh".to_owned(),
            version: "1.0.0".to_owned(),
            title: None,
        })
        .await
        .map_err(|_| "daemon did not initialize")?;
    let expected = profile_home_for(scope, profile);
    let Some(served) = init.codex_home.as_deref() else {
        return Err("daemon credential home is unproven");
    };
    let Ok(served) = fs::canonicalize(served) else {
        return Err("daemon credential home is unproven");
    };
    let Ok(expected) = fs::canonicalize(expected) else {
        return Err("daemon credential home is unproven");
    };
    if served != expected {
        return Err("daemon serves a different credential home");
    }
    if rpc_or_null(&mut session, "account/read", json!({"refreshToken": false}))
        .await
        .is_none()
    {
        return Err("daemon account read failed");
    }
    if rpc_or_null(&mut session, "account/read", json!({"refreshToken": true}))
        .await
        .is_none()
    {
        return Err("daemon refresh request failed");
    }
    session.close().await;
    Ok(())
}

pub async fn refresh_profile<R, C>(
    scope: &HelperScope,
    profile: ProfileId,
    runtime: &mut R,
    clock: &C,
) -> HelperEnvelope
where
    R: RuntimePort,
    C: Clock,
{
    let path = profile_path(&scope.home, profile);
    if let Ok(bytes) = read_regular_bytes(&path) {
        let is_external = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|value| {
                value
                    .get("auth_mode")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .as_deref()
            == Some("chatgptAuthTokens");
        if is_external {
            let mut fields = Map::new();
            fields.insert(
                "profile".to_owned(),
                Value::String(profile.as_str().to_owned()),
            );
            fields.insert("result".to_owned(), Value::String("deferred".to_owned()));
            return envelope(
                "refresh-profile",
                false,
                Some("external consumer never owns OAuth refresh".to_owned()),
                fields,
            );
        }
    }
    let before = read_refresh_info(&scope.home, profile);
    if !before.ok || before.account_id.as_deref().is_none_or(str::is_empty) {
        let mut fields = Map::new();
        fields.insert(
            "profile".to_owned(),
            Value::String(profile.as_str().to_owned()),
        );
        fields.insert("mode".to_owned(), Value::Null);
        fields.insert("result".to_owned(), Value::String("failed".to_owned()));
        return envelope(
            "refresh-profile",
            false,
            Some("credential file unreadable or account identity missing".to_owned()),
            fields,
        );
    }
    let now = clock.wall_ms();
    if before
        .last_refresh_ms
        .is_some_and(|last| now - last < REFRESH_FRESH_WINDOW_MS)
        && before.access_expires_ms.is_none_or(|expires| expires > now)
    {
        let mut fields = Map::new();
        fields.insert(
            "profile".to_owned(),
            Value::String(profile.as_str().to_owned()),
        );
        fields.insert("mode".to_owned(), Value::Null);
        fields.insert("result".to_owned(), Value::String("fresh".to_owned()));
        return envelope(
            "refresh-profile",
            true,
            Some("rotated within the freshness window".to_owned()),
            fields,
        );
    }
    let socket_present = runtime.socket_state(profile).await;
    if !matches!(socket_present, Ok(true)) {
        let mut fields = Map::new();
        fields.insert(
            "profile".to_owned(),
            Value::String(profile.as_str().to_owned()),
        );
        fields.insert("mode".to_owned(), Value::Null);
        fields.insert("result".to_owned(), Value::String("deferred".to_owned()));
        let detail = if matches!(socket_present, Ok(false)) {
            "dormant owner refresh deferred: generation-bound shutdown unavailable"
        } else {
            "control socket state unknown"
        };
        return envelope("refresh-profile", false, Some(detail.to_owned()), fields);
    }
    let owner = owner_refresh(scope, profile, runtime).await;
    let after = read_refresh_info(&scope.home, profile);
    let rotated =
        after.ok && after.digest != before.digest && after.account_id == before.account_id;
    let mut fields = Map::new();
    fields.insert(
        "profile".to_owned(),
        Value::String(profile.as_str().to_owned()),
    );
    fields.insert("mode".to_owned(), Value::String("daemon".to_owned()));
    fields.insert(
        "result".to_owned(),
        Value::String(if rotated { "rotated" } else { "failed" }.to_owned()),
    );
    fields.insert(
        "before_sha16".to_owned(),
        before
            .digest
            .as_deref()
            .map(|digest| Value::String(digest[..16].to_owned()))
            .unwrap_or(Value::Null),
    );
    fields.insert(
        "after_sha16".to_owned(),
        after
            .digest
            .as_deref()
            .map(|digest| Value::String(digest[..16].to_owned()))
            .unwrap_or(Value::Null),
    );
    fields.insert("start_exit".to_owned(), Value::Null);
    fields.insert("stop_exit".to_owned(), Value::Null);
    let detail = if rotated {
        None
    } else {
        Some(
            owner
                .err()
                .unwrap_or("credential generation did not advance")
                .to_owned(),
        )
    };
    envelope("refresh-profile", rotated, detail, fields)
}

async fn rpc_handshake<R: RuntimePort>(runtime: &mut R) -> Result<Option<String>, ()> {
    let mut session = runtime.rpc(ProfileId::Primary).await.map_err(|_| ())?;
    let result = if session
        .initialize(ClientInfo {
            name: "codex-remote-watchdog-recover".to_owned(),
            version: "1.0.0".to_owned(),
            title: None,
        })
        .await
        .is_ok()
    {
        Ok(
            rpc_or_null(&mut session, "remoteControl/status/read", Value::Null)
                .await
                .and_then(|status| {
                    status
                        .get("status")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                }),
        )
    } else {
        Err(())
    };
    session.close().await;
    result
}

mod recovery;
use recovery::repair_socket;

fn recovery_cooldown_path(scope: &HelperScope) -> PathBuf {
    state_file(scope, "recovery.json")
}

fn cooldown_active(path: &Path, field: &str, cooldown_ms: i64, now_ms: i64) -> bool {
    read_state_json(path)
        .and_then(|state| state.get(field).and_then(Value::as_i64))
        .is_some_and(|last| now_ms - last < cooldown_ms)
}

fn write_cooldown(path: &Path, field: &str, now_ms: i64) -> String {
    let mut object = Map::new();
    object.insert(field.to_owned(), Value::Number(now_ms.into()));
    match write_state_json(path, &Value::Object(object)) {
        Ok(()) => "ok".to_owned(),
        Err(_) => "failed:state write failed".to_owned(),
    }
}

pub async fn recover<R, C>(scope: &HelperScope, runtime: &mut R, clock: &C) -> HelperEnvelope
where
    R: RuntimePort,
    C: Clock,
{
    let repair = repair_socket(scope, runtime).await;
    if repair.healthy || repair.ok {
        if repair.relay.as_deref() == Some("connected") {
            let mut fields = Map::new();
            fields.insert(
                "host".to_owned(),
                Value::String(scope.host_name().to_owned()),
            );
            fields.insert(
                "socketRepair".to_owned(),
                repair.detail.map(Value::String).unwrap_or(Value::Null),
            );
            if let Some(target) = repair.repaired_to {
                fields.insert("repairedTo".to_owned(), Value::String(target));
                fields.insert(
                    "pid".to_owned(),
                    repair.pid.map(|pid| json!(pid)).unwrap_or(Value::Null),
                );
            }
            return envelope("recover", true, None, fields);
        }
        if !matches!(repair.relay.as_deref(), Some("disabled" | "errored")) {
            return envelope(
                "recover",
                false,
                Some("relay state unknown".to_owned()),
                Map::new(),
            );
        }
    }
    if repair.attempted && !repair.ok {
        let mut fields = Map::new();
        fields.insert(
            "host".to_owned(),
            Value::String(scope.host_name().to_owned()),
        );
        fields.insert(
            "socketRepair".to_owned(),
            repair.detail.map(Value::String).unwrap_or(Value::Null),
        );
        return envelope(
            "recover",
            false,
            Some("bound socket repair unsuccessful".to_owned()),
            fields,
        );
    }
    let cooldown_path = recovery_cooldown_path(scope);
    let now = clock.wall_ms();
    if cooldown_active(&cooldown_path, "lastRecoveryMs", RECOVERY_COOLDOWN_MS, now) {
        let mut fields = Map::new();
        fields.insert(
            "host".to_owned(),
            Value::String(scope.host_name().to_owned()),
        );
        fields.insert(
            "socketRepair".to_owned(),
            repair.detail.map(Value::String).unwrap_or(Value::Null),
        );
        return envelope("recover", false, Some("cooldown active".to_owned()), fields);
    }
    let active = active_session_count(runtime).await;
    let Some(active) = active else {
        let mut fields = Map::new();
        fields.insert(
            "host".to_owned(),
            Value::String(scope.host_name().to_owned()),
        );
        fields.insert(
            "socketRepair".to_owned(),
            repair.detail.map(Value::String).unwrap_or(Value::Null),
        );
        return envelope(
            "recover",
            false,
            Some("idle gate indeterminate".to_owned()),
            fields,
        );
    };
    if active > 0 {
        let mut fields = Map::new();
        fields.insert(
            "host".to_owned(),
            Value::String(scope.host_name().to_owned()),
        );
        fields.insert(
            "socketRepair".to_owned(),
            repair.detail.map(Value::String).unwrap_or(Value::Null),
        );
        return envelope(
            "recover",
            false,
            Some(format!("idle gate: {active} active session(s)")),
            fields,
        );
    }
    let absent = match runtime.socket_state(ProfileId::Primary).await {
        Ok(present) => !present,
        Err(_) => {
            let mut fields = Map::new();
            fields.insert(
                "host".to_owned(),
                Value::String(scope.host_name().to_owned()),
            );
            fields.insert(
                "socketRepair".to_owned(),
                repair.detail.map(Value::String).unwrap_or(Value::Null),
            );
            return envelope(
                "recover",
                false,
                Some("control socket state unknown".to_owned()),
                fields,
            );
        }
    };
    let cooldown = write_cooldown(&cooldown_path, "lastRecoveryMs", now);
    if cooldown != "ok" {
        let mut fields = Map::new();
        fields.insert("cooldown".to_owned(), Value::String(cooldown));
        return envelope(
            "recover",
            false,
            Some("recovery attempt record failed".to_owned()),
            fields,
        );
    }
    let (run, started_by) = if absent {
        match runtime
            .fixed_operation(FixedOperation::DaemonLauncher {
                action: DaemonLauncherAction::Start,
            })
            .await
        {
            Ok(output) if output.code == Some(0) && !output.timed_out => (Ok(output), "launcher"),
            _ => (
                runtime
                    .fixed_operation(FixedOperation::NativeRemoteRecover {
                        profile: ProfileId::Primary,
                    })
                    .await,
                "cli",
            ),
        }
    } else {
        (
            runtime
                .fixed_operation(FixedOperation::NativeRemoteEnable {
                    profile: ProfileId::Primary,
                })
                .await,
            "cli",
        )
    };
    let mut fields = Map::new();
    fields.insert(
        "host".to_owned(),
        Value::String(scope.host_name().to_owned()),
    );
    fields.insert("startedBy".to_owned(), Value::String(started_by.to_owned()));
    fields.insert("cooldown".to_owned(), Value::String(cooldown));
    fields.insert(
        "socketRepair".to_owned(),
        repair.detail.map(Value::String).unwrap_or(Value::Null),
    );
    match run {
        Ok(output) => {
            fields.insert(
                "exitCode".to_owned(),
                output.code.map(|code| json!(code)).unwrap_or(Value::Null),
            );
            fields.insert("timedOut".to_owned(), Value::Bool(output.timed_out));
            let command_ok = output.code == Some(0)
                && !output.timed_out
                && !output.stdout_truncated
                && !output.stderr_truncated;
            let ok = command_ok
                && rpc_handshake(runtime).await.ok().flatten().as_deref() == Some("connected");
            envelope(
                "recover",
                ok,
                if ok {
                    None
                } else {
                    Some("recovery command or relay readback failed".to_owned())
                },
                fields,
            )
        }
        Err(error) => envelope("recover", false, Some(runtime_detail(error)), fields),
    }
}

async fn remote_round_trip<R: RuntimePort>(runtime: &mut R) -> bool {
    let Ok(mut session) = runtime.rpc(ProfileId::Primary).await else {
        return false;
    };
    if session
        .initialize(ClientInfo {
            name: "codex-remote-watchdog-restart".to_owned(),
            version: "1.0.0".to_owned(),
            title: None,
        })
        .await
        .is_err()
    {
        session.close().await;
        return false;
    }
    let ok = rpc_or_null(&mut session, "remoteControl/status/read", Value::Null)
        .await
        .is_some();
    session.close().await;
    ok
}

fn runtime_detail(error: RuntimeError) -> String {
    match error {
        RuntimeError::Denied => "operation capability denied".to_owned(),
        RuntimeError::Deadline => "operation deadline exceeded".to_owned(),
        RuntimeError::Unresolved => "operation backend unresolved".to_owned(),
        RuntimeError::Truncated => "operation output was truncated".to_owned(),
        _ => "operation failed".to_owned(),
    }
}

async fn restart_cli_fallback<R: RuntimePort>(
    runtime: &mut R,
) -> (bool, &'static str, Option<i32>, Option<i32>, Option<bool>) {
    let stopped = runtime
        .fixed_operation(FixedOperation::NativeRemoteStop {
            profile: ProfileId::Primary,
        })
        .await;
    let stop_code = stopped.as_ref().ok().and_then(|output| output.code);
    let released = wait_socket_released(runtime).await;
    let started = runtime
        .fixed_operation(FixedOperation::NativeRemoteRecover {
            profile: ProfileId::Primary,
        })
        .await;
    let start_code = started.as_ref().ok().and_then(|output| output.code);
    (
        released == Some(true),
        "cli",
        stop_code,
        start_code,
        released,
    )
}

pub async fn restart_daemon<R, C>(scope: &HelperScope, runtime: &mut R, clock: &C) -> HelperEnvelope
where
    R: RuntimePort,
    C: Clock,
{
    let now = clock.wall_ms();
    let path = state_file(scope, "daemon-restart.json");
    let mut fields = Map::new();
    fields.insert(
        "host".to_owned(),
        Value::String(scope.host_name().to_owned()),
    );
    if cooldown_active(&path, "lastRestartMs", DAEMON_RESTART_COOLDOWN_MS, now) {
        return envelope(
            "restart-daemon",
            false,
            Some("cooldown active".to_owned()),
            fields,
        );
    }
    let credential = daemon_credential_report(&scope.home);
    if !credential.stale {
        return envelope(
            "restart-daemon",
            false,
            Some("credential-mtime daemon restart requires proven stale evidence".to_owned()),
            fields,
        );
    }
    let active = active_session_count(runtime).await;
    let Some(active) = active else {
        return envelope(
            "restart-daemon",
            false,
            Some("idle gate indeterminate".to_owned()),
            fields,
        );
    };
    if active > 0 {
        return envelope(
            "restart-daemon",
            false,
            Some(format!("idle gate: {active} active session(s)")),
            fields,
        );
    }
    let cooldown = write_cooldown(&path, "lastRestartMs", now);
    if cooldown != "ok" {
        fields.insert("cooldown".to_owned(), Value::String(cooldown));
        return envelope(
            "restart-daemon",
            false,
            Some("restart attempt record failed".to_owned()),
            fields,
        );
    }
    let (replaced, started_by, stop_code, start_code, socket_released) = match scope.target {
        ExecutionTarget::Remote(HostId::Vps) | ExecutionTarget::LocalPi => {
            let started = runtime
                .fixed_operation(FixedOperation::DaemonLauncher {
                    action: DaemonLauncherAction::Restart,
                })
                .await;
            let start_code = started.as_ref().ok().and_then(|output| output.code);
            if start_code == Some(0) {
                (true, "launcher", None, start_code, None)
            } else {
                restart_cli_fallback(runtime).await
            }
        }
        ExecutionTarget::Remote(HostId::Mac) => {
            let stopped = runtime
                .fixed_operation(FixedOperation::NativeRemoteStop {
                    profile: ProfileId::Primary,
                })
                .await;
            let stop_code = stopped.as_ref().ok().and_then(|output| output.code);
            let released = wait_socket_released(runtime).await;
            let start = runtime
                .fixed_operation(FixedOperation::DaemonLauncher {
                    action: DaemonLauncherAction::Restart,
                })
                .await;
            let start_code = start.as_ref().ok().and_then(|output| output.code);
            if start_code == Some(0) {
                (
                    released == Some(true),
                    "launcher",
                    stop_code,
                    start_code,
                    released,
                )
            } else {
                let fallback = runtime
                    .fixed_operation(FixedOperation::NativeRemoteRecover {
                        profile: ProfileId::Primary,
                    })
                    .await;
                let fallback_code = fallback.as_ref().ok().and_then(|output| output.code);
                (
                    released == Some(true),
                    "cli",
                    stop_code,
                    fallback_code,
                    released,
                )
            }
        }
    };
    let mut verified = false;
    for attempt in 0..30 {
        if matches!(runtime.socket_state(ProfileId::Primary).await, Ok(true))
            && remote_round_trip(runtime).await
        {
            verified = true;
            break;
        }
        if attempt + 1 < 30 {
            sleep(Duration::from_millis(500)).await;
        }
    }
    fields.insert(
        "stopExitCode".to_owned(),
        stop_code.map(|code| json!(code)).unwrap_or(Value::Null),
    );
    fields.insert(
        "startExitCode".to_owned(),
        start_code.map(|code| json!(code)).unwrap_or(Value::Null),
    );
    fields.insert("startedBy".to_owned(), Value::String(started_by.to_owned()));
    fields.insert(
        "socketReleased".to_owned(),
        socket_released.map(Value::Bool).unwrap_or(Value::Null),
    );
    fields.insert("cooldown".to_owned(), Value::String(cooldown));
    let detail = if verified && replaced {
        None
    } else if socket_released.is_none() {
        Some("control socket release state unknown".to_owned())
    } else if replaced {
        Some("the daemon was replaced but never answered".to_owned())
    } else {
        Some("the daemon was not replaced; its published socket stayed up".to_owned())
    };
    envelope("restart-daemon", verified && replaced, detail, fields)
}

pub fn logs(scope: &HelperScope, lines: u16) -> HelperEnvelope {
    let path = scope
        .home
        .join(".codex/app-server-daemon/app-server.stderr.log");
    let text = match File::open(&path).and_then(|mut file| {
        let size = file.metadata()?.len();
        let window = size.min(65_536);
        if size > window {
            file.seek(SeekFrom::Start(size - window))?;
        }
        let mut buffer = Vec::new();
        file.read_to_end(&mut buffer)?;
        Ok::<_, std::io::Error>(buffer)
    }) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => {
            let mut fields = Map::new();
            fields.insert(
                "host".to_owned(),
                Value::String(scope.host_name().to_owned()),
            );
            return envelope(
                "logs",
                false,
                Some("daemon log is unreadable".to_owned()),
                fields,
            );
        }
    };
    let mut tail: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let keep = usize::from(lines.clamp(1, 200));
    if tail.len() > keep {
        tail = tail.split_off(tail.len() - keep);
    }
    let mut fields = Map::new();
    fields.insert(
        "host".to_owned(),
        Value::String(scope.host_name().to_owned()),
    );
    fields.insert("lines".to_owned(), json!(tail.len()));
    fields.insert("text".to_owned(), Value::String(tail.join("\n")));
    envelope("logs", true, None, fields)
}

pub async fn update<R, C>(scope: &HelperScope, runtime: &mut R, _clock: &C) -> HelperEnvelope
where
    R: RuntimePort,
    C: Clock,
{
    let before = cli_version(runtime).await;
    let managed_before = managed_codex_version(runtime).await;
    let run = runtime.fixed_operation(FixedOperation::CodexUpdate).await;
    let after = cli_version(runtime).await;
    let managed_after = managed_codex_version(runtime).await;
    let mut fields = Map::new();
    fields.insert(
        "host".to_owned(),
        Value::String(scope.host_name().to_owned()),
    );
    fields.insert(
        "before".to_owned(),
        before.clone().map(Value::String).unwrap_or(Value::Null),
    );
    fields.insert(
        "after".to_owned(),
        after.clone().map(Value::String).unwrap_or(Value::Null),
    );
    fields.insert(
        "managedBefore".to_owned(),
        managed_before
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    fields.insert(
        "managedAfter".to_owned(),
        managed_after
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    fields.insert(
        "changed".to_owned(),
        Value::Bool(before.is_some() && after.is_some() && before != after),
    );
    match run {
        Ok(output) => {
            fields.insert(
                "exitCode".to_owned(),
                output.code.map(|code| json!(code)).unwrap_or(Value::Null),
            );
            fields.insert("timedOut".to_owned(), Value::Bool(output.timed_out));
            let ok = output.code == Some(0) && !output.timed_out;
            let detail = if ok {
                if before == after {
                    "already current".to_owned()
                } else {
                    "CLI updated; daemon package requires an independent version check".to_owned()
                }
            } else {
                truncate_detail(&String::from_utf8_lossy(&output.stderr), 200)
            };
            envelope("update", ok, Some(detail), fields)
        }
        Err(error) => envelope("update", false, Some(runtime_detail(error)), fields),
    }
}
