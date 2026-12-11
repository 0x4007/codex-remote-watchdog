//! Schema version 1 durable watchdog state.
//!
//! The file remains JSON at `<home>/.local/state/codex-remote-watchdog/state.json`.
//! Known fields keep the deployed camelCase names. Unknown fields at the root,
//! host, repair, release, and access-binding levels are retained so a migration
//! does not discard newer counters or identity metadata.

use crate::credentials::AccessBinding;
use crate::host::{due_ms, HostId, HOST_ORDER};
use crate::notifications::NotificationCooldown;
use crate::protocol::ValidationClass;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const STATE_VERSION: u64 = 1;
pub const REPAIR_ATTEMPT_COOLDOWN_MS: i64 = 60 * 60_000;
pub const CYCLE_LOCK_FILE: &str = "cycle.lock";
pub const VALIDATION_CACHE_ENTRIES: usize = 8;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HostState {
    pub next_due_ms: i64,
    pub last_check_ms: Option<i64>,
    pub last_status: String,
    pub relay: Option<String>,
    pub consecutive_failures: u64,
    /// Consecutive cycles whose bounded probe was Unreachable or Timeout.
    /// Any other result resets the count before a notification decision.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub consecutive_unobservable_failures: u32,
    /// Consecutive cycles whose probe facts reported relay=errored. The first
    /// cycle is log-only; a repair decision starts on the second.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub consecutive_relay_errored: u32,
    pub last_recovery_ms: Option<i64>,
    pub last_daemon_restart_ms: Option<i64>,
    pub last_update_ms: Option<i64>,
    /// Consecutive failed update attempts since the CLI last reached the
    /// requested stable release. The value is zero for a successful hourly
    /// update window and drives bounded failure retry backoff.
    pub update_failures: u32,
    pub installed_version: Option<String>,
    pub gateway: Option<String>,
    pub gateway_fingerprint: Option<String>,
    pub gateway_attempt_ms: Option<i64>,
    pub gateway_outcome: Option<String>,
    /// First sighting of the current gateway outage. Persisting it bounds the
    /// deployment grace to one cadence; recovery clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_outage_since_ms: Option<i64>,
    /// True once the current outage produced a delivered alert, so recovery
    /// and recurrence can alert again without repeating within one outage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_outage_alerted: Option<bool>,
    /// Consecutive cycles whose gateway listener/health was observably down.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub gateway_unhealthy_cycles: u32,
    /// Durable one-hour reservation for the start action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_ensure_attempt_ms: Option<i64>,
    /// Durable six-hour reservation for the stuck-unit restart action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_restart_attempt_ms: Option<i64>,
    /// Pending next-cycle verification outcome from gateway-ensure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_ensure_pending: Option<String>,
    /// Bounded reason retained until the next-cycle verification alert.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_ensure_detail: Option<String>,
    /// Last helper-reported service state: active, inactive or unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_unit_state: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for HostState {
    fn default() -> Self {
        Self {
            next_due_ms: 0,
            last_check_ms: None,
            last_status: "pending".to_owned(),
            relay: None,
            consecutive_failures: 0,
            consecutive_unobservable_failures: 0,
            consecutive_relay_errored: 0,
            last_recovery_ms: None,
            last_daemon_restart_ms: None,
            last_update_ms: None,
            update_failures: 0,
            installed_version: None,
            gateway: None,
            gateway_fingerprint: None,
            gateway_attempt_ms: None,
            gateway_outcome: None,
            gateway_outage_since_ms: None,
            gateway_outage_alerted: None,
            gateway_unhealthy_cycles: 0,
            gateway_ensure_attempt_ms: None,
            gateway_restart_attempt_ms: None,
            gateway_ensure_pending: None,
            gateway_ensure_detail: None,
            gateway_unit_state: None,
            extra: Map::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hosts {
    pub vps: HostState,
    pub mac: HostState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairAgentState {
    pub last_ms: i64,
    pub runner: String,
    pub outcome: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FixedRepairFault {
    PoolDeadSlot,
    ConfigMissingCatalog,
    HelperError,
    RepeatedProbeFailure,
    RelayErrored,
}

impl FixedRepairFault {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PoolDeadSlot => "pool-dead-slot",
            Self::ConfigMissingCatalog => "config-missing-catalog",
            Self::HelperError => "helper-error",
            Self::RepeatedProbeFailure => "repeated-probe-failure",
            Self::RelayErrored => "relay-errored",
        }
    }
}

pub const FIXED_REPAIR_FAULTS: [FixedRepairFault; 5] = [
    FixedRepairFault::PoolDeadSlot,
    FixedRepairFault::ConfigMissingCatalog,
    FixedRepairFault::HelperError,
    FixedRepairFault::RepeatedProbeFailure,
    FixedRepairFault::RelayErrored,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairAttemptState {
    pub last_ms: i64,
    pub runner: String,
    pub outcome: String,
    /// Consecutive failed gateway decision attempts for this host/fault.
    /// A successful decision or a cleared fault resets it to zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub consecutive_decision_failures: u32,
    /// True once the second-consecutive-failure alert was delivered. A failed
    /// delivery leaves it false so a later attempt can retry the alert.
    #[serde(default, skip_serializing_if = "is_false")]
    pub decision_failure_alerted: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseCheckState {
    pub checked_ms: i64,
    pub latest: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchdogState {
    pub version: u64,
    pub updated_ms: i64,
    pub hosts: Hosts,
    #[serde(default)]
    pub pins: BTreeMap<String, String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "read_access_owners"
    )]
    pub access_owners: Option<BTreeMap<String, AccessBinding>>,
    #[serde(default)]
    pub repair_agent: Option<RepairAgentState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair_attempts: Option<BTreeMap<String, RepairAttemptState>>,
    #[serde(default, deserialize_with = "read_timestamp_map")]
    pub credential_alerts: BTreeMap<String, i64>,
    #[serde(default, deserialize_with = "read_timestamp_map")]
    pub refresh_attempts: BTreeMap<String, i64>,
    #[serde(default)]
    pub release: Option<ReleaseCheckState>,
    /// Separate applied-share and pool-reconciliation receipts. Omitting this
    /// additive map keeps fresh state byte-compatible with schema 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sharing_receipts: Option<BTreeMap<String, SharingReceipt>>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharingReceipt {
    pub share_outcome: String,
    pub share_ms: i64,
    pub owner: Option<String>,
    pub pool_outcome: Option<String>,
    pub pool_ms: Option<i64>,
    pub pool_reason: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

pub fn fresh_host_state(now_ms: i64) -> HostState {
    HostState {
        next_due_ms: now_ms,
        ..HostState::default()
    }
}

pub fn fresh_state(now_ms: i64) -> WatchdogState {
    WatchdogState {
        version: STATE_VERSION,
        updated_ms: now_ms,
        hosts: Hosts {
            vps: fresh_host_state(now_ms),
            mac: fresh_host_state(now_ms),
        },
        pins: BTreeMap::new(),
        access_owners: None,
        repair_agent: None,
        repair_attempts: None,
        credential_alerts: BTreeMap::new(),
        refresh_attempts: BTreeMap::new(),
        release: None,
        sharing_receipts: None,
        extra: Map::new(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchdogPaths {
    pub root: PathBuf,
    pub state_file: PathBuf,
    pub lock_dir: PathBuf,
}

pub fn watchdog_paths(home: impl AsRef<Path>) -> WatchdogPaths {
    let root = home
        .as_ref()
        .join(".local")
        .join("state")
        .join("codex-remote-watchdog");
    WatchdogPaths {
        state_file: root.join("state.json"),
        lock_dir: root.join("lock.d"),
        root,
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("state I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("state JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("state schema version {0} is unsupported")]
    UnsupportedVersion(u64),
    #[error("state has no hosts object")]
    MissingHosts,
    #[error("state file is a symlink")]
    SymlinkState,
}

pub fn load_watchdog_state(
    paths: &WatchdogPaths,
    now_ms: i64,
) -> Result<WatchdogState, StateError> {
    let text = match fs::read_to_string(&paths.state_file) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(fresh_state(now_ms)),
        Err(error) => return Err(error.into()),
    };
    let mut root: Value = serde_json::from_str(&text)?;
    let version = root
        .get("version")
        .and_then(Value::as_u64)
        .unwrap_or_default();
    if version != STATE_VERSION {
        return Err(StateError::UnsupportedVersion(version));
    }
    let object = root.as_object_mut().ok_or(StateError::MissingHosts)?;
    object.entry("updatedMs").or_insert(Value::from(now_ms));
    let hosts = object
        .get_mut("hosts")
        .and_then(Value::as_object_mut)
        .ok_or(StateError::MissingHosts)?;
    for host in HOST_ORDER {
        let fresh = serde_json::to_value(fresh_host_state(now_ms))
            .expect("fresh host state is serializable");
        match hosts.get_mut(host.as_str()).and_then(Value::as_object_mut) {
            Some(existing) => merge_missing_object(existing, fresh),
            None => {
                hosts.insert(host.as_str().to_owned(), fresh);
            }
        }
    }
    let mut state: WatchdogState = serde_json::from_value(root)?;
    migrate_repair_attempts(&mut state);
    Ok(state)
}

/// A one-time additive migration from legacy repairAgent. All fixed host/fault
/// keys inherit the legacy timestamp; the existing one-hour window remains in
/// force per key, and later writes never refresh another key.
fn migrate_repair_attempts(state: &mut WatchdogState) {
    if state.repair_attempts.is_some() {
        return;
    }
    let mut attempts = BTreeMap::new();
    if let Some(legacy) = &state.repair_agent {
        if legacy.last_ms > 0 {
            for host in HOST_ORDER {
                for fault in FIXED_REPAIR_FAULTS {
                    attempts.insert(
                        repair_attempt_key(host, fault),
                        RepairAttemptState {
                            last_ms: legacy.last_ms,
                            runner: legacy.runner.clone(),
                            outcome: legacy.outcome.clone(),
                            consecutive_decision_failures: 0,
                            decision_failure_alerted: false,
                            extra: Map::new(),
                        },
                    );
                }
            }
        }
    }
    state.repair_attempts = Some(attempts);
}

pub fn repair_attempt_key(host: HostId, fault: FixedRepairFault) -> String {
    format!("{}:{}", host.as_str(), fault.as_str())
}

pub fn repair_attempt_due(
    state: &WatchdogState,
    host: HostId,
    fault: FixedRepairFault,
    now_ms: i64,
) -> bool {
    let key = repair_attempt_key(host, fault);
    state
        .repair_attempts
        .as_ref()
        .and_then(|attempts| attempts.get(&key))
        .is_none_or(|attempt| now_ms.saturating_sub(attempt.last_ms) >= REPAIR_ATTEMPT_COOLDOWN_MS)
}

pub fn record_repair_attempt(
    state: &mut WatchdogState,
    host: HostId,
    fault: FixedRepairFault,
    last_ms: i64,
    runner: impl Into<String>,
    outcome: impl Into<String>,
) {
    let key = repair_attempt_key(host, fault);
    let previous = state
        .repair_attempts
        .as_ref()
        .and_then(|attempts| attempts.get(&key));
    let consecutive_decision_failures = previous
        .map(|attempt| attempt.consecutive_decision_failures)
        .unwrap_or_default();
    let decision_failure_alerted = previous
        .map(|attempt| attempt.decision_failure_alerted)
        .unwrap_or_default();
    state
        .repair_attempts
        .get_or_insert_with(BTreeMap::new)
        .insert(
            key,
            RepairAttemptState {
                last_ms,
                runner: runner.into(),
                outcome: outcome.into(),
                consecutive_decision_failures,
                decision_failure_alerted,
                extra: Map::new(),
            },
        );
}

/// Record one failed gateway decision attempt and return its run length.
pub fn record_decision_failure(
    state: &mut WatchdogState,
    host: HostId,
    fault: FixedRepairFault,
) -> u32 {
    let key = repair_attempt_key(host, fault);
    let attempt = state
        .repair_attempts
        .get_or_insert_with(BTreeMap::new)
        .entry(key)
        .or_insert_with(|| RepairAttemptState {
            last_ms: 0,
            runner: host.as_str().to_owned(),
            outcome: "requested".to_owned(),
            consecutive_decision_failures: 0,
            decision_failure_alerted: false,
            extra: Map::new(),
        });
    attempt.consecutive_decision_failures = attempt.consecutive_decision_failures.saturating_add(1);
    attempt.consecutive_decision_failures
}

/// Reset the decision-failure run after a successful decision or a cleared fault.
pub fn reset_decision_failure(state: &mut WatchdogState, host: HostId, fault: FixedRepairFault) {
    let key = repair_attempt_key(host, fault);
    if let Some(attempt) = state
        .repair_attempts
        .as_mut()
        .and_then(|attempts| attempts.get_mut(&key))
    {
        attempt.consecutive_decision_failures = 0;
        attempt.decision_failure_alerted = false;
    }
}

pub fn mark_decision_failure_alerted(
    state: &mut WatchdogState,
    host: HostId,
    fault: FixedRepairFault,
) {
    let key = repair_attempt_key(host, fault);
    if let Some(attempt) = state
        .repair_attempts
        .as_mut()
        .and_then(|attempts| attempts.get_mut(&key))
    {
        attempt.decision_failure_alerted = true;
    }
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn merge_missing_object(existing: &mut Map<String, Value>, defaults: Value) {
    let Value::Object(defaults) = defaults else {
        return;
    };
    for (key, value) in defaults {
        existing.entry(key).or_insert(value);
    }
}

pub fn save_watchdog_state(paths: &WatchdogPaths, state: &WatchdogState) -> Result<(), StateError> {
    if fs::symlink_metadata(&paths.state_file)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(StateError::SymlinkState);
    }
    fs::create_dir_all(&paths.root)?;
    fs::set_permissions(&paths.root, fs::Permissions::from_mode(0o700))?;
    let bytes = serde_json::to_vec_pretty(state)?;
    atomic_write(&paths.state_file, &bytes, 0o600)?;
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let temp = parent.join(format!(
        ".{}.tmp-{}-{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("state"),
        std::process::id(),
        TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temp)?;
    let result = (|| {
        file.write_all(bytes)?;
        fs::set_permissions(&temp, fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn read_timestamp_map<'de, D>(deserializer: D) -> Result<BTreeMap<String, i64>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    let Value::Object(entries) = value else {
        return Ok(BTreeMap::new());
    };
    Ok(entries
        .into_iter()
        .filter_map(|(key, value)| {
            value
                .as_i64()
                .filter(|timestamp| *timestamp > 0)
                .map(|timestamp| (key, timestamp))
        })
        .collect())
}

fn read_access_owners<'de, D>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, AccessBinding>>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    let Value::Object(entries) = value else {
        return Ok(None);
    };
    let mut kept = BTreeMap::new();
    for (key, value) in entries {
        if !valid_access_owner_key(&key) {
            continue;
        }
        if let Ok(binding) = serde_json::from_value::<AccessBinding>(value) {
            if binding.has_valid_shape() {
                kept.insert(key, binding);
            }
        }
    }
    Ok(Some(kept))
}

fn valid_access_owner_key(key: &str) -> bool {
    matches!(key.split_once(':'), Some(("vps" | "mac" | "pi", "primary")))
}

pub fn due_hosts(state: &WatchdogState, now_ms: i64) -> Vec<HostId> {
    HOST_ORDER
        .into_iter()
        .filter(|host| {
            let entry = match host {
                HostId::Vps => &state.hosts.vps,
                HostId::Mac => &state.hosts.mac,
            };
            entry.next_due_ms <= now_ms
                || entry
                    .last_check_ms
                    .is_some_and(|last| now_ms - last >= due_ms(*host) as i64)
        })
        .collect()
}

pub fn next_due_slot_ms(interval_ms: u64, admitted_ms: i64, previous_due_ms: i64) -> i64 {
    let interval = interval_ms as i64;
    let admitted_slot = admitted_ms.div_euclid(interval) * interval;
    let previous_slot = if previous_due_ms > 0 {
        previous_due_ms.div_euclid(interval) * interval
    } else {
        admitted_slot
    };
    admitted_slot.max(previous_slot) + interval
}

pub fn advance_host_state(
    host: &HostState,
    admitted_ms: i64,
    host_id: HostId,
    status: &str,
    relay: Option<String>,
) -> HostState {
    HostState {
        next_due_ms: next_due_slot_ms(due_ms(host_id), admitted_ms, host.next_due_ms),
        last_check_ms: Some(admitted_ms),
        last_status: status.to_owned(),
        relay,
        consecutive_failures: if status == "ok" {
            0
        } else {
            host.consecutive_failures.saturating_add(1)
        },
        consecutive_unobservable_failures: host.consecutive_unobservable_failures,
        consecutive_relay_errored: host.consecutive_relay_errored,
        last_recovery_ms: host.last_recovery_ms,
        last_daemon_restart_ms: host.last_daemon_restart_ms,
        last_update_ms: host.last_update_ms,
        update_failures: host.update_failures,
        installed_version: host.installed_version.clone(),
        gateway: host.gateway.clone(),
        gateway_fingerprint: host.gateway_fingerprint.clone(),
        gateway_attempt_ms: host.gateway_attempt_ms,
        gateway_outcome: host.gateway_outcome.clone(),
        gateway_outage_since_ms: host.gateway_outage_since_ms,
        gateway_outage_alerted: host.gateway_outage_alerted,
        gateway_unhealthy_cycles: host.gateway_unhealthy_cycles,
        gateway_ensure_attempt_ms: host.gateway_ensure_attempt_ms,
        gateway_restart_attempt_ms: host.gateway_restart_attempt_ms,
        gateway_ensure_pending: host.gateway_ensure_pending.clone(),
        gateway_ensure_detail: host.gateway_ensure_detail.clone(),
        gateway_unit_state: host.gateway_unit_state.clone(),
        extra: host.extra.clone(),
    }
}

pub struct FileStateStore {
    pub paths: WatchdogPaths,
}

impl FileStateStore {
    pub fn load(&self, now_ms: i64) -> Result<WatchdogState, StateError> {
        load_watchdog_state(&self.paths, now_ms)
    }

    pub fn save(&self, state: &WatchdogState) -> Result<(), StateError> {
        save_watchdog_state(&self.paths, state)
    }

    /// Hold a private permanent inode for the complete cycle. The OS releases
    /// ownership when this descriptor closes, including after process death.
    /// A legacy directory is never removed without deployment reconciliation.
    pub fn acquire_lock(&self, _now_ms: i64) -> Result<WatchdogLock, StateError> {
        fs::create_dir_all(&self.paths.root)?;
        fs::set_permissions(&self.paths.root, fs::Permissions::from_mode(0o700))?;
        if legacy_lock_exists(&self.paths.lock_dir)? {
            return Ok(WatchdogLock::Busy);
        }
        let path = self.paths.root.join(CYCLE_LOCK_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        let metadata = file.metadata()?;
        // SAFETY: geteuid has no arguments or pointer preconditions.
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_file()
            || metadata.uid() != uid
            || metadata.mode() & 0o777 != 0o600
            || metadata.nlink() != 1
        {
            return Err(
                io::Error::new(io::ErrorKind::PermissionDenied, "unsafe cycle lock").into(),
            );
        }
        // SAFETY: file owns a valid descriptor for this complete lock lifetime;
        // flock never dereferences user memory and LOCK_NB cannot block.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::WouldBlock {
                Ok(WatchdogLock::Busy)
            } else {
                Err(error.into())
            };
        }
        let current = fs::symlink_metadata(&path)?;
        if current.file_type().is_symlink()
            || current.dev() != metadata.dev()
            || current.ino() != metadata.ino()
        {
            return Err(
                io::Error::new(io::ErrorKind::PermissionDenied, "cycle lock changed").into(),
            );
        }
        if legacy_lock_exists(&self.paths.lock_dir)? {
            return Ok(WatchdogLock::Busy);
        }
        Ok(WatchdogLock::Held { _file: file })
    }

    pub fn load_validation_cache(&self) -> Result<ValidationCache, StateError> {
        read_validation_cache(&self.paths.root)
    }

    pub fn save_validation_cache(&self, cache: &ValidationCache) -> Result<(), StateError> {
        write_validation_cache(&self.paths.root, cache)
    }

    pub fn notification_cooldown(&self) -> NotificationCooldown {
        NotificationCooldown::new(
            self.paths.root.join("notification-cooldowns.json"),
            Some(self.paths.state_file.clone()),
        )
    }
}

fn legacy_lock_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[derive(Debug)]
pub enum WatchdogLock {
    Held {
        _file: File,
    },
    Busy,
    /// No lock backend was supplied. Used only by non-production state ports.
    Unlocked,
}

impl WatchdogLock {
    pub fn is_busy(&self) -> bool {
        matches!(self, Self::Busy)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidationCacheEntry {
    pub sha256: String,
    pub class: ValidationClass,
    pub http_status: Option<u16>,
    pub detail: Option<String>,
    pub checked_ms: i64,
}

pub type ValidationCache = BTreeMap<String, ValidationCacheEntry>;

/// Tolerant cache read; a malformed file is an empty cache, never a state error
/// that would suppress the whole cycle. Credential bytes are never stored.
pub fn read_validation_cache(root: &Path) -> Result<ValidationCache, StateError> {
    let path = root.join("validation.json");
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error.into()),
    };
    let Ok(Value::Object(entries)) = serde_json::from_str::<Value>(&text) else {
        return Ok(BTreeMap::new());
    };
    let mut cache = ValidationCache::new();
    for (key, raw) in entries {
        let Some(object) = raw.as_object() else {
            continue;
        };
        let Some(sha256) = object.get("sha256").and_then(Value::as_str) else {
            continue;
        };
        let Some(class) = object
            .get("class")
            .and_then(Value::as_str)
            .and_then(|value| {
                serde_json::from_value::<ValidationClass>(Value::String(value.to_owned())).ok()
            })
        else {
            continue;
        };
        let Some(checked_ms) = object.get("checkedMs").and_then(Value::as_i64) else {
            continue;
        };
        let http_status = object
            .get("httpStatus")
            .and_then(Value::as_u64)
            .and_then(|value| u16::try_from(value).ok());
        let detail = object
            .get("detail")
            .and_then(Value::as_str)
            .map(str::to_owned);
        cache.insert(
            key,
            ValidationCacheEntry {
                sha256: sha256.to_owned(),
                class,
                http_status,
                detail,
                checked_ms,
            },
        );
    }
    Ok(cache)
}

/// Atomic 0600 cache write, newest eight generations retained.
pub fn write_validation_cache(root: &Path, cache: &ValidationCache) -> Result<(), StateError> {
    fs::create_dir_all(root)?;
    fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
    let mut entries: Vec<_> = cache.iter().collect();
    entries.sort_by(|left, right| right.1.checked_ms.cmp(&left.1.checked_ms));
    entries.truncate(VALIDATION_CACHE_ENTRIES);
    let body = serde_json::to_vec(&entries.into_iter().collect::<BTreeMap<_, _>>())?;
    atomic_write(&root.join("validation.json"), &body, 0o600)?;
    Ok(())
}
