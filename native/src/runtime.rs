//! Frozen shared runtime effects boundary.
//!
//! Engines receive only closed request types. They cannot supply a raw URL,
//! executable, argv array, environment override, or mutable sandbox profile.
//! Implementations belong to the platform lane; this module deliberately has no
//! successful production implementation.

use crate::host::{ExecutionTarget, ProfileId, ReleasePin};
use crate::notifications::NotifyRequest;
use crate::process::ProcessOutput;
use crate::protocol::HelperEnvelope;
use crate::router::RepairStateFacts;
use crate::rpc::RpcSession;
use crate::verb::HelperInvocation;
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const NATIVE_PROTOCOL_VERSION: u32 = 1;
pub const MAX_HELPER_STDIN_BYTES: usize = 256 * 1024;
pub const MAX_NETWORK_BODY_BYTES: usize = 256 * 1024;
pub const MAX_ADMIN_CAPACITY_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const NETWORK_DEADLINE_MS: u64 = crate::host::PROCESS_DEADLINE_MS;
pub const NETWORK_DEADLINE: Duration = Duration::from_millis(NETWORK_DEADLINE_MS);

/// Fixed safe categories. Details are intentionally absent so an implementation
/// cannot accidentally echo credentials, URLs, response bodies or host argv.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RuntimeError {
    #[error("runtime implementation is unresolved")]
    Unresolved,
    #[error("runtime deadline exceeded")]
    Deadline,
    #[error("runtime operation denied")]
    Denied,
    #[error("OpenRouter API key is missing")]
    MissingApiKey,
    #[error("runtime request is invalid")]
    InvalidRequest,
    #[error("runtime transport failed")]
    Transport,
    #[error("runtime protocol failed")]
    Protocol,
    #[error("runtime output was truncated")]
    Truncated,
    #[error("runtime I/O failed")]
    Io,
}

pub trait Clock: Send + Sync {
    fn wall_ms(&self) -> i64;
    /// Monotonic milliseconds used only for deadlines and fixture scheduling.
    fn monotonic_ms(&self) -> u64;
}

#[derive(Debug)]
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn wall_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis().min(i64::MAX as u128) as i64)
            .unwrap_or(0)
    }

    fn monotonic_ms(&self) -> u64 {
        self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64
    }
}

/// Full helper outcome. Process status, timeout, truncation and envelope parsing
/// remain independently observable; a missing or partial envelope is never an
/// automatic success.
#[derive(Clone, PartialEq)]
pub struct HelperRun {
    pub process: ProcessOutput,
    pub envelope: Option<HelperEnvelope>,
}

impl HelperRun {
    pub fn from_process(process: ProcessOutput) -> Self {
        let envelope = if process.timed_out || process.stdout_truncated {
            None
        } else {
            serde_json::from_slice(&process.stdout).ok()
        };
        Self { process, envelope }
    }
}

impl fmt::Debug for HelperRun {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelperRun")
            .field("process", &self.process)
            .field("envelope_present", &self.envelope.is_some())
            .field(
                "envelope_op",
                &self
                    .envelope
                    .as_ref()
                    .and_then(|envelope| envelope.op.as_deref()),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayReadKind {
    Models,
    AuthStatus,
    Health,
    AdminIdentity,
    AdminCapacity,
    UpstreamHealth,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SystemOneRequest {
    pub facts: RepairStateFacts,
}

impl fmt::Debug for SystemOneRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemOneRequest")
            .field("host", &self.facts.host)
            .field("reason", &self.facts.reason)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum NetworkRequest {
    Usage {
        profile: ProfileId,
        access_token: String,
        expected_sha256: String,
    },
    UsageCandidate {
        profile: ProfileId,
        envelope: crate::credentials::AccessEnvelope,
    },
    LatestStableRelease,
    SystemOne {
        typed_request: SystemOneRequest,
    },
    Notify {
        request: NotifyRequest,
    },
    GatewayRead {
        kind: GatewayReadKind,
    },
}

impl NetworkRequest {
    pub fn max_reply_body_bytes(&self) -> usize {
        match self {
            Self::GatewayRead {
                kind: GatewayReadKind::AdminCapacity,
            } => MAX_ADMIN_CAPACITY_BODY_BYTES,
            _ => MAX_NETWORK_BODY_BYTES,
        }
    }
}

impl fmt::Debug for NetworkRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage { profile, .. } => f
                .debug_struct("Usage")
                .field("profile", profile)
                .field("access_token", &"<redacted>")
                .finish(),
            Self::UsageCandidate { profile, .. } => f
                .debug_struct("UsageCandidate")
                .field("profile", profile)
                .field("envelope", &"<redacted>")
                .finish(),
            Self::LatestStableRelease => f.write_str("LatestStableRelease"),
            Self::SystemOne { typed_request } => f
                .debug_struct("SystemOne")
                .field("typed_request", typed_request)
                .finish(),
            Self::Notify { request } => f
                .debug_struct("Notify")
                .field("issue_key", &request.issue_key)
                .finish(),
            Self::GatewayRead { kind } => {
                f.debug_struct("GatewayRead").field("kind", kind).finish()
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SafeHeader {
    Location,
    ContentType,
}

#[derive(Clone, PartialEq, Eq)]
pub struct HttpReply {
    pub status: u16,
    pub body: Vec<u8>,
    pub headers: BTreeMap<SafeHeader, String>,
    pub truncated: bool,
}

impl fmt::Debug for HttpReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpReply")
            .field("status", &self.status)
            .field("body_bytes", &self.body.len())
            .field("headers", &self.headers)
            .field("truncated", &self.truncated)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionReadKind {
    Cli,
    ManagedPackage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonLauncherAction {
    Start,
    Stop,
    Restart,
    Kickstart,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSocketPath(pub PathBuf);

impl VerifiedSocketPath {
    pub fn new(path: PathBuf) -> Result<Self, RuntimeError> {
        if is_verified_daemon_socket(&path) {
            Ok(Self(path))
        } else {
            Err(RuntimeError::InvalidRequest)
        }
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

fn is_verified_daemon_socket(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let text = path.to_string_lossy();
    let rest = text
        .strip_prefix("/tmp/codex-daemon-")
        .or_else(|| text.strip_prefix("/private/tmp/codex-daemon-"));
    let Some(rest) = rest else {
        return false;
    };
    let Some((pid, socket)) = rest.split_once('/') else {
        return false;
    };
    !pid.is_empty()
        && pid.bytes().all(|byte| byte.is_ascii_digit())
        && socket.len() >= 16
        && socket
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixedOperation {
    VersionRead {
        kind: VersionReadKind,
    },
    NativeOwnerDaemonStart {
        profile: ProfileId,
    },
    NativeOwnerDaemonStop {
        profile: ProfileId,
    },
    NativeRemoteEnable {
        profile: ProfileId,
    },
    NativeRemoteRecover {
        profile: ProfileId,
    },
    NativeRemoteStop {
        profile: ProfileId,
    },
    CodexUpdate,
    DaemonLauncher {
        action: DaemonLauncherAction,
    },
    GatewayListenerRead,
    GatewayJobRead,
    GatewayUnitRead,
    GatewayEnsureStart,
    GatewayRestart,
    BoundSocketRead {
        daemon_pid: u32,
    },
    PublishBoundSocket {
        daemon_pid: u32,
        socket: VerifiedSocketPath,
    },
    ClearStalePrimarySocket,
    MacGatewayDefinitionReload,
    ExternalOnlyGatewayPoolRepair {
        profile: ProfileId,
        timeout_ms: u64,
    },
}

/// Abstract effects used by both engines. Implementations own confinement,
/// fixed destinations, command construction and bounded cleanup.
pub trait RuntimePort {
    fn run_helper(
        &mut self,
        target: ExecutionTarget,
        invocation: HelperInvocation,
        stdin: Option<Vec<u8>>,
        deadline: Duration,
    ) -> impl Future<Output = Result<HelperRun, RuntimeError>> + Send;

    fn network(
        &mut self,
        request: NetworkRequest,
    ) -> impl Future<Output = Result<HttpReply, RuntimeError>> + Send;

    fn rpc(
        &mut self,
        profile: ProfileId,
    ) -> impl Future<Output = Result<RpcSession, RuntimeError>> + Send;

    /// Read only the broker-resolved state of one fixed profile socket.
    ///
    /// `Ok(true)` means the selected profile socket passed the trusted
    /// canonical/PID/owner/private-mode checks. `Ok(false)` is an actual
    /// not-found, dangling, or non-socket result. Every refusal or unknown is
    /// an error; callers must never collapse it into absence.
    fn socket_state(
        &mut self,
        _profile: ProfileId,
    ) -> impl Future<Output = Result<bool, RuntimeError>> + Send {
        async { Err(RuntimeError::Unresolved) }
    }

    fn fixed_operation(
        &mut self,
        operation: FixedOperation,
    ) -> impl Future<Output = Result<ProcessOutput, RuntimeError>> + Send;
}

/// Release identity pinned for one execution cycle. Mixed release/protocol
/// identity is rejected by the controller/helper entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeIdentity {
    pub release: ReleasePin,
    pub protocol_version: u32,
}

impl NativeIdentity {
    pub fn compatible_with(&self, release: &ReleasePin) -> bool {
        self.protocol_version == NATIVE_PROTOCOL_VERSION && &self.release == release
    }
}
