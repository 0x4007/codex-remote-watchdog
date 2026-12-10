//! Notification request shape and durable successful-delivery cooldown.
//!
//! The sender is injected. This module owns the exclusive ledger lock, the
//! six-hour suppression window, legacy migration, and atomic receipt write.

use fd_lock::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const NOTIFICATION_COOLDOWN_MS: i64 = 6 * 60 * 60_000;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotifyPriority {
    Default,
    High,
    Urgent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotifyRequest {
    pub issue_key: String,
    pub title: String,
    pub message: String,
    pub priority: NotifyPriority,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryOutcome<E> {
    Sent,
    Cooldown,
    Failed(E),
}

#[derive(Debug, thiserror::Error)]
pub enum CooldownError {
    #[error("notification cooldown I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("notification cooldown JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported notification delivery state")]
    UnsupportedVersion,
    #[error("invalid notification delivery state")]
    InvalidState,
    #[error("notification issue key is empty")]
    EmptyIssue,
}

#[derive(Debug, Clone)]
pub struct NotificationCooldown {
    file: PathBuf,
    legacy_state_file: Option<PathBuf>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiskLedger {
    version: u64,
    delivered_at: BTreeMap<String, i64>,
}

impl NotificationCooldown {
    pub fn new(file: impl Into<PathBuf>, legacy_state_file: Option<PathBuf>) -> Self {
        Self {
            file: file.into(),
            legacy_state_file,
        }
    }

    pub fn file(&self) -> &Path {
        &self.file
    }

    /// Hold the OS lock through the send and its atomic success receipt.
    pub async fn deliver_with_cooldown<F, Fut, E>(
        &self,
        issue: &str,
        now_ms: i64,
        send: F,
    ) -> Result<DeliveryOutcome<E>, CooldownError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), E>>,
    {
        if issue.is_empty() {
            return Err(CooldownError::EmptyIssue);
        }
        let mut lock = self.open_lock()?;
        let _guard = lock.write()?;
        let mut delivered = self.load()?;
        if delivered
            .get(issue)
            .is_some_and(|previous| now_ms - previous < NOTIFICATION_COOLDOWN_MS)
        {
            self.persist(&delivered)?;
            return Ok(DeliveryOutcome::Cooldown);
        }
        match send().await {
            Ok(()) => {
                delivered.insert(issue.to_owned(), now_ms);
                self.persist(&delivered)?;
                Ok(DeliveryOutcome::Sent)
            }
            Err(error) => Ok(DeliveryOutcome::Failed(error)),
        }
    }

    pub fn seed(&self, seed: &BTreeMap<String, i64>) -> Result<(), CooldownError> {
        let mut lock = self.open_lock()?;
        let _guard = lock.write()?;
        let mut delivered = self.load()?;
        for (issue, at) in seed {
            if *at > 0 {
                delivered
                    .entry(issue.clone())
                    .and_modify(|existing| *existing = (*existing).max(*at))
                    .or_insert(*at);
            }
        }
        self.persist(&delivered)
    }

    fn open_lock(&self) -> Result<RwLock<File>, CooldownError> {
        let parent = self.file.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        let lock_path = lock_path(&self.file);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(lock_path)?;
        Ok(RwLock::new(file))
    }

    fn load(&self) -> Result<BTreeMap<String, i64>, CooldownError> {
        let mut delivered = match fs::read(&self.file) {
            Ok(bytes) => {
                let disk: DiskLedger = serde_json::from_slice(&bytes)?;
                if disk.version != 1 {
                    return Err(CooldownError::UnsupportedVersion);
                }
                validate_timestamps(disk.delivered_at)?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error.into()),
        };
        if let Some(legacy) = &self.legacy_state_file {
            if let Some(legacy_alerts) = read_legacy_alerts(legacy)? {
                for (key, at) in legacy_alerts {
                    let issue = format!("credential:{key}");
                    delivered
                        .entry(issue)
                        .and_modify(|existing| *existing = (*existing).max(at))
                        .or_insert(at);
                }
            }
        }
        Ok(delivered)
    }

    fn persist(&self, delivered: &BTreeMap<String, i64>) -> Result<(), CooldownError> {
        let parent = self.file.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        let body = serde_json::to_vec(&DiskLedger {
            version: 1,
            delivered_at: delivered.clone(),
        })?;
        let temp = parent.join(format!(
            ".notification-cooldowns.tmp-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temp)?;
        let result = (|| {
            file.write_all(&body)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))?;
            fs::rename(&temp, &self.file)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result.map_err(CooldownError::Io)
    }
}

fn lock_path(file: &Path) -> PathBuf {
    let mut value = file.as_os_str().to_os_string();
    value.push(".lock");
    PathBuf::from(value)
}

fn validate_timestamps(
    values: BTreeMap<String, i64>,
) -> Result<BTreeMap<String, i64>, CooldownError> {
    let mut valid = BTreeMap::new();
    for (key, at) in values {
        if at <= 0 {
            return Err(CooldownError::InvalidState);
        }
        valid.insert(key, at);
    }
    Ok(valid)
}

fn read_legacy_alerts(path: &Path) -> Result<Option<BTreeMap<String, i64>>, CooldownError> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    let value: Value = serde_json::from_str(&text)?;
    let Value::Object(root) = value else {
        return Err(CooldownError::InvalidState);
    };
    let Some(alerts) = root.get("credentialAlerts") else {
        return Ok(None);
    };
    let Value::Object(entries) = alerts else {
        return Err(CooldownError::InvalidState);
    };
    let mut valid = BTreeMap::new();
    for (key, at) in entries {
        let Some(at) = at.as_i64() else {
            return Err(CooldownError::InvalidState);
        };
        if at <= 0 {
            return Err(CooldownError::InvalidState);
        }
        valid.insert(key.clone(), at);
    }
    Ok(Some(valid))
}

pub fn fault_issue_key(host: &str, reason: &str) -> String {
    let category = reason
        .trim()
        .split(['=', ':', ' ', '\t', '\n'])
        .next()
        .filter(|value| !value.is_empty())
        .unwrap_or("unknown");
    format!("fault:{host}:{category}")
}

pub fn credential_issue_key(profiles: &[String], account_id_hash: Option<&str>) -> String {
    // The deployed controller passes `<host>/<profile>`.
    let mut hosts: Vec<String> = profiles
        .iter()
        .filter_map(|profile| profile.split_once('/').map(|(host, _)| host.to_owned()))
        .collect();
    hosts.sort();
    hosts.dedup();
    let identity = match account_id_hash {
        Some(account) => account.to_owned(),
        None => {
            let mut names: Vec<String> = profiles
                .iter()
                .map(|profile| {
                    profile
                        .rsplit_once('/')
                        .map(|(_, name)| name.to_owned())
                        .unwrap_or_else(|| profile.clone())
                })
                .collect();
            names.sort();
            format!("profile:{}", names.join(","))
        }
    };
    let prefix = if hosts.is_empty() {
        String::new()
    } else {
        format!("{}:", hosts.join(","))
    };
    format!("credential:{prefix}{identity}")
}

/// Outcome reported to the controller after a delivery attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationResult {
    Sent,
    Cooldown,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialAlertKind {
    RefreshUnverified,
    SharingUnverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayDecisionFailureKind {
    MissingKey,
    PermissionDenied,
    Timeout,
    TransportError,
    HttpError,
    TruncatedResponse,
    InvalidResponse,
    Unavailable,
    InvalidRequest,
    ProtocolError,
    IoError,
}

impl GatewayDecisionFailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MissingKey => "missing_key",
            Self::PermissionDenied => "permission_denied",
            Self::Timeout => "timeout",
            Self::TransportError => "transport_error",
            Self::HttpError => "http_error",
            Self::TruncatedResponse => "truncated_response",
            Self::InvalidResponse => "invalid_response",
            Self::Unavailable => "unavailable",
            Self::InvalidRequest => "invalid_request",
            Self::ProtocolError => "protocol_error",
            Self::IoError => "io_error",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::MissingKey,
            Self::PermissionDenied,
            Self::Timeout,
            Self::TransportError,
            Self::HttpError,
            Self::TruncatedResponse,
            Self::InvalidResponse,
            Self::Unavailable,
            Self::InvalidRequest,
            Self::ProtocolError,
            Self::IoError,
        ]
        .into_iter()
        .find(|kind| kind.as_str() == value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayDecisionFailure {
    pub kind: GatewayDecisionFailureKind,
    pub http_status: Option<u16>,
    pub truncated: bool,
}

impl GatewayDecisionFailure {
    pub fn from_runtime(error: crate::runtime::RuntimeError) -> Self {
        use crate::runtime::RuntimeError;
        let kind = match error {
            RuntimeError::MissingApiKey => GatewayDecisionFailureKind::MissingKey,
            RuntimeError::Denied => GatewayDecisionFailureKind::PermissionDenied,
            RuntimeError::Deadline => GatewayDecisionFailureKind::Timeout,
            RuntimeError::Transport => GatewayDecisionFailureKind::TransportError,
            RuntimeError::Unresolved => GatewayDecisionFailureKind::Unavailable,
            RuntimeError::InvalidRequest => GatewayDecisionFailureKind::InvalidRequest,
            RuntimeError::Protocol => GatewayDecisionFailureKind::ProtocolError,
            RuntimeError::Truncated => GatewayDecisionFailureKind::TruncatedResponse,
            RuntimeError::Io => GatewayDecisionFailureKind::IoError,
        };
        Self {
            kind,
            http_status: None,
            truncated: error == RuntimeError::Truncated,
        }
    }
}

/// One provider failure per durable repair attempt; no host or provider text is copied.
pub fn build_gateway_decision_failure_alert(
    host: &str,
    failure: GatewayDecisionFailure,
    attempt_ms: i64,
) -> NotifyRequest {
    let retry_ms = attempt_ms.saturating_add(crate::state::REPAIR_ATTEMPT_COOLDOWN_MS);
    let retry = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(retry_ms) * 1_000_000)
        .ok()
        .and_then(|at| {
            at.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| format!("Unix milliseconds {retry_ms}"));
    let status = failure
        .http_status
        .map(|status| status.to_string())
        .unwrap_or_else(|| "not observed".to_owned());
    let next = match (failure.kind, failure.http_status) {
        (GatewayDecisionFailureKind::MissingKey, _) => {
            "Configure UOS_AI_TOKEN in the watchdog environment."
        }
        (GatewayDecisionFailureKind::PermissionDenied, _) => {
            "Inspect the watchdog's gateway network permission."
        }
        (_, Some(401 | 403)) => {
            "Check the configured UOS_AI_TOKEN and gateway account permissions."
        }
        (_, Some(402)) => "Check the gateway account's available credit.",
        (_, Some(429)) => "Check gateway rate or capacity limits; retain the repair cooldown.",
        (_, Some(400 | 404 | 422)) => {
            "Check the configured model and gateway decisions request contract."
        }
        (
            GatewayDecisionFailureKind::TruncatedResponse
            | GatewayDecisionFailureKind::InvalidResponse,
            _,
        ) => "Inspect the bounded provider response handling.",
        _ => "Inspect ai.ubq.fi availability and watchdog connectivity.",
    };
    NotifyRequest {
        issue_key: format!("gateway-decision:{host}:{attempt_ms}"),
        title: format!("codex watchdog: gateway decision failed for {host}"),
        message: format!("Host: {host}\nModel: {}\nFailure: {}\nHTTP status: {status}\nTruncated: {}\nOutcome: repair routing deferred; no repair verb executed for this attempt.\nNext routing attempt eligible: {retry}, if the fault persists.\n{next}",
            crate::router::REPAIR_DECISION_MODEL, failure.kind.as_str(), failure.truncated),
        priority: NotifyPriority::High,
        tags: vec!["warning".to_owned(), "codex".to_owned()],
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateFailureKind {
    TimedOut,
    NonZeroExit,
    InstalledVersionBehind,
    HelperUnavailable,
}

impl UpdateFailureKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::TimedOut => "the updater timed out",
            Self::NonZeroExit => "the updater exited unsuccessfully",
            Self::InstalledVersionBehind => {
                "the updater returned success but the installed version remained behind"
            }
            Self::HelperUnavailable => "the host update helper was unavailable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateFailure {
    pub kind: UpdateFailureKind,
    pub exit_code: Option<i32>,
}

/// Build a failure-only alert for a supervised Codex update. The issue key is
/// stable per host, so retries stay quiet for six hours after successful
/// delivery while failed sends remain retryable.
pub fn build_update_failure_alert(
    host: &str,
    before: &str,
    latest: &str,
    after: &str,
    failure: UpdateFailure,
    retry_delay_ms: i64,
) -> NotifyRequest {
    let retry_minutes = retry_delay_ms.max(0).saturating_add(59_999) / 60_000;
    let exit_code = failure
        .exit_code
        .map(|code| format!("{code}"))
        .unwrap_or_else(|| "not observed".to_owned());
    NotifyRequest {
        issue_key: format!("update:{host}"),
        title: format!("codex watchdog: {host} Codex update failed"),
        message: format!(
            "Host: {host}\nInstalled before: {before}\nLatest stable: {latest}\nObserved after: {after}\nFailure: {}\nExit code: {exit_code}\nOutcome: the failed attempt does not consume a successful hourly update window.\nNext automatic attempt: about {retry_minutes} minute(s), with bounded retry backoff.\nIf it keeps failing, inspect `codex update` on the host and the watchdog journal.",
            failure.kind.as_str()
        ),
        priority: NotifyPriority::High,
        tags: vec!["warning".to_owned(), "codex".to_owned(), "update".to_owned()],
    }
}

/// Build the alert for a supervised host the watchdog cannot observe at all.
/// The issue key is stable per host, so a continuing outage repeats once per
/// notification cooldown instead of every cycle.
pub fn build_host_unobservable_alert(host: &str, status: &str) -> NotifyRequest {
    NotifyRequest {
        issue_key: format!("unobservable:{host}"),
        title: format!("codex watchdog: cannot reach {host}"),
        message: format!(
            "Host: {host}\nProbe result: {status}\nThe watchdog could not open its bounded SSH probe, so it is not monitoring this host: no health check, credential check, update or repair ran this cycle.\nCheck that the host is up and that its name still resolves to an address that accepts SSH from the Pi."
        ),
        priority: NotifyPriority::High,
        tags: vec!["warning".to_owned(), "codex".to_owned()],
    }
}

/// Build the report for one host that needs a person. The wording matches the
/// retained controller; no raw helper output is interpolated.
pub fn build_repair_alert(
    host: &str,
    reason: &str,
    detail: &str,
    confidence: Option<f64>,
) -> NotifyRequest {
    let mut lines = vec![
        format!("Host {host} has a fault the watchdog cannot repair by rule."),
        format!("Recorded reason: {reason}"),
    ];
    if !detail.is_empty() {
        lines.push(format!("Routing: {detail}"));
    }
    if let Some(confidence) = confidence {
        lines.push(format!("Model confidence: {confidence:.2}"));
    }
    lines.push(String::new());
    lines.push(
        "No automated action was taken. Recover this host by hand, then confirm the next watchdog cycle reports it healthy."
            .to_owned(),
    );
    NotifyRequest {
        issue_key: fault_issue_key(host, reason),
        title: format!("codex watchdog: {host} needs a person"),
        message: lines.join("\n"),
        priority: NotifyPriority::High,
        tags: vec!["warning".to_owned(), "codex".to_owned()],
    }
}

/// Build the report for a proven-unrecoverable credential. `repair_note` is
/// only included for ordinary login failures; refresh/sharing uncertainty says
/// what it does not know.
pub fn build_credential_alert(
    profiles: &[String],
    account_id_hash: Option<&str>,
    reason: &str,
    repair_note: Option<&str>,
    kind: Option<CredentialAlertKind>,
) -> NotifyRequest {
    let mut names = profiles.to_vec();
    names.sort();
    let joined = names.join(", ");
    let subject = match account_id_hash {
        Some(account) => format!("Credential profile(s) {joined} (account hash {account})"),
        None => format!("Credential profile(s) {joined}"),
    };
    let (suffix, tail, title) = match kind {
        Some(CredentialAlertKind::RefreshUnverified) => (
            " needs host-local refresh investigation.",
            "The last access check succeeded. The refresh attempt was not verified and needs investigation before choosing a recovery action.",
            "refresh not verified",
        ),
        Some(CredentialAlertKind::SharingUnverified) => (
            " has valid owner credentials; access sharing is unverified.",
            "A valid owner credential exists on another host. The watchdog will keep retrying the share. Do not sign in again; no action is needed unless sharing stays unverified.",
            "access sharing not verified",
        ),
        None => (
            " needs host-local authentication attention.",
            "Authorize each affected host separately with the SAME existing account. Keep each host's OAuth session local; the watchdog does not copy or restore rotating credentials. Usage validity alone does not prove refresh validity.",
            "sign in required",
        ),
    };
    let mut lines = vec![
        format!("{subject}{suffix}"),
        format!("Recorded reason: {reason}"),
    ];
    if kind.is_none() {
        if let Some(note) = repair_note.filter(|note| !note.is_empty()) {
            lines.push(note.to_owned());
        }
    }
    lines.push(String::new());
    lines.push(tail.to_owned());
    let mut tags = vec!["warning".to_owned(), "codex".to_owned()];
    if kind.is_none() {
        tags.push("login".to_owned());
    }
    NotifyRequest {
        issue_key: credential_issue_key(profiles, account_id_hash),
        title: format!("codex watchdog: {title} ({joined})"),
        message: lines.join("\n"),
        priority: NotifyPriority::High,
        tags,
    }
}

/// Publish through the runtime's fixed Notify destination under the durable
/// successful-delivery ledger. A runtime denial (including a public-topic
/// refusal in the platform transport) is a failed send, never a delivered one.
pub async fn deliver_notification<R>(
    runtime: &mut R,
    cooldown: &NotificationCooldown,
    request: NotifyRequest,
    now_ms: i64,
) -> Result<NotificationResult, CooldownError>
where
    R: crate::runtime::RuntimePort,
{
    let request_for_send = request.clone();
    let outcome = cooldown
        .deliver_with_cooldown(&request.issue_key, now_ms, || async {
            let reply = runtime
                .network(crate::runtime::NetworkRequest::Notify {
                    request: request_for_send,
                })
                .await
                .map_err(|_| ())?;
            if (200..300).contains(&reply.status) {
                Ok(())
            } else {
                Err(())
            }
        })
        .await?;
    Ok(match outcome {
        DeliveryOutcome::Sent => NotificationResult::Sent,
        DeliveryOutcome::Cooldown => NotificationResult::Cooldown,
        DeliveryOutcome::Failed(()) => NotificationResult::Failed,
    })
}
