//! Shared helper-engine primitives. These functions read fixed local paths and
//! call only the closed `RuntimePort` operations supplied by the platform.

use super::HelperScope;
use crate::credentials::{
    access_identity, credential_is_stale, parse_version_token, read_regular_bytes, sha256_hex,
    ProfileSummary,
};
use crate::host::{
    host_config, profile_config, profile_path, profile_socket, state_root, ExecutionTarget,
    ProfileId,
};
use crate::process::ProcessOutput;
use crate::protocol::DaemonCredentialReport;
use crate::rpc::{ClientInfo, RpcSession};
use crate::runtime::{FixedOperation, RuntimePort, VersionReadKind};
use serde_json::{Map, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn profile_home_for(scope: &HelperScope, profile: ProfileId) -> PathBuf {
    scope.home.join(profile_config(profile).config_home)
}

pub fn profile_socket_for(scope: &HelperScope, profile: ProfileId) -> PathBuf {
    profile_socket(&scope.home, profile)
}

pub fn codex_candidates(home: &Path, target: ExecutionTarget) -> Vec<PathBuf> {
    let mut candidates = vec![
        home.join(".local/bin/codex"),
        home.join(".codex/packages/standalone/current/bin/codex"),
        PathBuf::from("/usr/local/bin/codex"),
        PathBuf::from("/opt/homebrew/bin/codex"),
    ];
    if let ExecutionTarget::Remote(host) = target {
        candidates.extend(host_config(host).codex.iter().map(PathBuf::from));
    }
    candidates
}

pub fn resolve_codex_path(scope: &HelperScope) -> Option<PathBuf> {
    for candidate in codex_candidates(&scope.home, scope.target) {
        if let Ok(metadata) = fs::symlink_metadata(&candidate) {
            if metadata.is_file() && !metadata.file_type().is_symlink() {
                return Some(candidate);
            }
        }
    }
    None
}

pub async fn version_read<R: RuntimePort>(
    runtime: &mut R,
    kind: VersionReadKind,
) -> Option<ProcessOutput> {
    let output = runtime
        .fixed_operation(FixedOperation::VersionRead { kind })
        .await
        .ok()?;
    (!output.timed_out && output.code == Some(0)).then_some(output)
}

pub async fn cli_version<R: RuntimePort>(runtime: &mut R) -> Option<String> {
    let output = version_read(runtime, VersionReadKind::Cli).await?;
    parse_version_token(&String::from_utf8_lossy(&output.stdout))
        .or_else(|| parse_version_token(&String::from_utf8_lossy(&output.stderr)))
}

pub async fn managed_codex_version<R: RuntimePort>(runtime: &mut R) -> Option<String> {
    let output = version_read(runtime, VersionReadKind::ManagedPackage).await?;
    let value = serde_json::from_slice::<Value>(&output.stdout).ok()?;
    let managed = value.get("managedCodexVersion")?.as_str()?;
    (parse_version_token(managed).as_deref() == Some(managed)).then(|| managed.to_owned())
}

pub fn file_mtime_ms(path: &Path) -> Option<i64> {
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
}

pub fn daemon_start_ms(home: &Path) -> Option<i64> {
    let path = home.join(".codex/app-server-daemon/app-server.pid");
    if let Ok(bytes) = fs::read(&path) {
        if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
            if let Some(seconds) = value
                .get("processIdentity")
                .and_then(Value::as_object)
                .and_then(|identity| identity.get("startSeconds"))
                .and_then(Value::as_f64)
            {
                if seconds.is_finite() && seconds > 0.0 {
                    return Some((seconds * 1_000.0).round() as i64);
                }
            }
        }
    }
    file_mtime_ms(&path)
}

pub fn daemon_pid(home: &Path) -> Option<u32> {
    let bytes = fs::read(home.join(".codex/app-server-daemon/app-server.pid")).ok()?;
    let value = serde_json::from_slice::<Value>(&bytes).ok()?;
    let pid = value.get("pid")?.as_u64()?;
    u32::try_from(pid).ok().filter(|pid| *pid > 0)
}

pub fn daemon_credential_report(home: &Path) -> DaemonCredentialReport {
    let credential_mtime_ms = file_mtime_ms(&profile_path(home, ProfileId::Primary));
    let daemon_started_ms = daemon_start_ms(home);
    DaemonCredentialReport {
        daemon_started_ms,
        credential_mtime_ms,
        stale: credential_is_stale(daemon_started_ms, credential_mtime_ms),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshInfo {
    pub ok: bool,
    pub digest: Option<String>,
    pub account_id: Option<String>,
    pub last_refresh_ms: Option<i64>,
    pub access_expires_ms: Option<i64>,
}

pub fn read_refresh_info(home: &Path, profile: ProfileId) -> RefreshInfo {
    let empty = RefreshInfo {
        ok: false,
        digest: None,
        account_id: None,
        last_refresh_ms: None,
        access_expires_ms: None,
    };
    let Ok(bytes) = read_regular_bytes(&profile_path(home, profile)) else {
        return empty;
    };
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return empty;
    };
    let Some(tokens) = value.get("tokens").and_then(Value::as_object) else {
        return empty;
    };
    let Some(refresh) = tokens.get("refresh_token").and_then(Value::as_str) else {
        return empty;
    };
    if refresh.is_empty() {
        return empty;
    }
    let identity = access_identity(&bytes);
    RefreshInfo {
        ok: true,
        digest: Some(sha256_hex(refresh.as_bytes())),
        account_id: tokens
            .get("account_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        last_refresh_ms: value
            .get("last_refresh")
            .and_then(Value::as_str)
            .and_then(crate::credentials::parse_rfc3339_ms),
        access_expires_ms: identity.as_ref().map(|identity| identity.expires_ms),
    }
}

pub fn refresh_digest_for(home: &Path, profile: ProfileId) -> Option<String> {
    let bytes = read_regular_bytes(&profile_path(home, profile)).ok()?;
    let value = serde_json::from_slice::<Value>(&bytes).ok()?;
    let refresh = value
        .get("tokens")
        .and_then(Value::as_object)
        .and_then(|tokens| tokens.get("refresh_token"))
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty())?;
    Some(sha256_hex(refresh.as_bytes()))
}

pub fn inspect_profile_for(home: &Path, profile: ProfileId) -> ProfileSummary {
    crate::credentials::inspect_profile(home, profile)
}

pub async fn rpc_or_null(session: &mut RpcSession, method: &str, params: Value) -> Option<Value> {
    session.request(method, params).await.ok()
}

pub fn as_record(value: &Value) -> Option<&Map<String, Value>> {
    value.as_object()
}

pub fn pick_string(source: Option<&Map<String, Value>>, key: &str) -> Option<String> {
    source?.get(key).and_then(Value::as_str).map(str::to_owned)
}

pub fn pick_number(source: Option<&Map<String, Value>>, key: &str) -> Option<f64> {
    source?.get(key).and_then(Value::as_f64)
}

pub fn truncate_detail(value: &str, limit: usize) -> String {
    if value.chars().count() <= limit {
        return value.to_owned();
    }
    value.chars().take(limit).collect()
}

pub fn read_state_json(path: &Path) -> Option<Value> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn write_state_json(path: &Path, value: &Value) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or(Path::new("."));
    prepare_private_dir(parent)?;
    let temp = parent.join(format!(".watchdog-state-{}.tmp", unique_suffix()));
    let bytes = serde_json::to_vec(value)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    file.write_all(&bytes)?;
    file.flush()?;
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))?;
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    Ok(())
}

pub fn prepare_private_dir(path: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => Err(
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a real directory"),
        ),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        }
        Err(error) => Err(error),
    }
}

pub async fn active_session_count<R: RuntimePort>(runtime: &mut R) -> Option<u64> {
    match runtime.socket_state(ProfileId::Primary).await {
        Ok(false) => return Some(0),
        Ok(true) => {}
        Err(_) => return None,
    }
    let mut session = runtime.rpc(ProfileId::Primary).await.ok()?;
    if session
        .initialize(ClientInfo {
            name: "codex-remote-watchdog-recovery".to_owned(),
            version: "1.0.0".to_owned(),
            title: None,
        })
        .await
        .is_err()
    {
        return None;
    }
    let threads = rpc_or_null(&mut session, "thread/list", serde_json::json!({})).await;
    let active = threads.as_ref().and_then(|threads| {
        let record = threads.as_object()?;
        // A partial page cannot prove idleness. A future paginated reader must
        // retain one bounded deadline and validate every page before returning zero.
        if record
            .get("nextCursor")
            .is_some_and(|cursor| !cursor.is_null())
        {
            return None;
        }
        let data = record.get("data")?.as_array()?;
        let mut active = 0_u64;
        for entry in data {
            match entry.get("status")?.get("type")?.as_str()? {
                "active" => active = active.checked_add(1)?,
                "idle" | "notLoaded" => {}
                _ => return None,
            }
        }
        Some(active)
    });
    session.close().await;
    active
}

pub async fn wait_socket_released<R: RuntimePort>(runtime: &mut R) -> Option<bool> {
    let mut unknown = false;
    for attempt in 0..20 {
        match runtime.socket_state(ProfileId::Primary).await {
            Ok(false) => return Some(true),
            Ok(true) => {}
            Err(_) => unknown = true,
        }
        if attempt + 1 < 20 {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }
    if unknown {
        None
    } else {
        Some(false)
    }
}

pub fn unique_suffix() -> u128 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let counter = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    (nanos << 16) | u128::from(counter & 0xffff)
}

pub fn state_file(scope: &HelperScope, name: &str) -> PathBuf {
    state_root(&scope.home).join(name)
}

pub fn gateway_repo(scope: &HelperScope) -> Option<&'static str> {
    match scope.target {
        ExecutionTarget::Remote(host) => Some(host_config(host).gateway_repo),
        ExecutionTarget::LocalPi => None,
    }
}

pub fn current_uid() -> u32 {
    // SAFETY: getuid has no preconditions and touches no process memory.
    unsafe { libc::getuid() }
}
