//! Confined worker assembly and bootstrap.
//!
//! The trusted supervisor creates one socketpair, installs the child endpoint
//! at FD 3, and starts the pinned worker under the platform backend. The worker
//! obtains its release identity and role from the private channel before it can
//! construct an engine context. Any launch failure is fatal and never retried
//! without enforcement.

use crate::host::{resolve_native_release, state_root, NativeRelease};
use crate::host::{ExecutionTarget, NativeTarget, ReleasePin};
use crate::platform::broker::{BrokerRuntime, Supervisor};
use crate::platform::ipc::FdChannel;
use crate::platform::release::{verify_release, ReleaseManifest, MANIFEST_FILE};
use crate::platform::{
    EnforcedCapabilities, HelperContext, PlatformError, PlatformRole, WorkerGrant,
};
use crate::process::{run_bounded_with_fd, ProcessError, ProcessOutput, ProcessSpec};
use crate::protocol::HelperEnvelope;
use crate::runtime::{NativeIdentity, RuntimeError, NATIVE_PROTOCOL_VERSION};
use crate::verb::{verb_needs, HelperInvocation};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const WORKER_MARKER_ENV: &str = "WATCHDOG_PLATFORM_WORKER";
pub const WORKER_NONCE_ENV: &str = "WATCHDOG_WORKER_NONCE";
pub const WORKER_CHANNEL_FD: i32 = 3;
pub const WORKER_DEADLINE: Duration = Duration::from_secs(240);
pub(crate) const CONFINED_FAILURE_PREFIX: &str = "watchdog-confined-failure ";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfinedFailureFacts {
    schema: u8,
    error: &'static str,
    child_present: bool,
    child_code: Option<i32>,
    child_timed_out: bool,
    child_stdout_truncated: bool,
    child_stderr_truncated: bool,
    child_envelope: &'static str,
    child_stage: Option<&'static str>,
}

fn runtime_error_name(error: RuntimeError) -> &'static str {
    match error {
        RuntimeError::Unresolved => "unresolved",
        RuntimeError::Deadline => "deadline",
        RuntimeError::Denied => "denied",
        RuntimeError::MissingApiKey => "missing-api-key",
        RuntimeError::InvalidRequest => "invalid_request",
        RuntimeError::Transport => "transport",
        RuntimeError::Protocol => "protocol",
        RuntimeError::Truncated => "truncated",
        RuntimeError::Io => "io",
    }
}

fn child_envelope_state(output: &ProcessOutput) -> &'static str {
    if output.timed_out || output.stdout_truncated {
        return "truncated";
    }
    let Ok(text) = std::str::from_utf8(&output.stdout) else {
        return "malformed";
    };
    let Some(line) = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .next_back()
    else {
        return "absent";
    };
    if serde_json::from_str::<HelperEnvelope>(line).is_ok() {
        "parsed"
    } else {
        "malformed"
    }
}

fn child_stage(output: &ProcessOutput) -> Option<&'static str> {
    let text = std::str::from_utf8(&output.stderr).ok()?;
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("platform=unresolved stage=") else {
            continue;
        };
        let token = rest.split_whitespace().next().unwrap_or(rest);
        match token {
            "current-exe" => return Some("current_exe"),
            "release" | "release-identity" => return Some("release"),
            "grant" => return Some("grant"),
            "prepare" => return Some("prepare"),
            "supervisor" => return Some("supervisor"),
            "confined-run" => return Some("confined_run"),
            _ => {}
        }
    }
    None
}

fn emit_confined_failure(error: RuntimeError, child: Option<&ProcessOutput>) {
    let facts = ConfinedFailureFacts {
        schema: 1,
        error: runtime_error_name(error),
        child_present: child.is_some(),
        child_code: child.and_then(|output| output.code),
        child_timed_out: child.is_some_and(|output| output.timed_out),
        child_stdout_truncated: child.is_some_and(|output| output.stdout_truncated),
        child_stderr_truncated: child.is_some_and(|output| output.stderr_truncated),
        child_envelope: child.map(child_envelope_state).unwrap_or("absent"),
        child_stage: child.and_then(child_stage),
    };
    if let Ok(line) = serde_json::to_string(&facts) {
        let _ = writeln!(std::io::stderr(), "{CONFINED_FAILURE_PREFIX}{line}");
    }
}

pub struct WorkerLaunch {
    spec: ProcessSpec,
    parent: FdChannel,
    child: OwnedFd,
    nonce: String,
}

impl WorkerLaunch {
    #[doc(hidden)]
    #[cfg(debug_assertions)]
    pub fn set_fixture_deadline(&mut self, deadline: Duration) {
        self.spec.timeout = deadline;
    }
}

impl std::fmt::Debug for WorkerLaunch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerLaunch")
            .field("spec", &self.spec)
            .finish_non_exhaustive()
    }
}

pub fn is_worker_process() -> bool {
    std::env::var_os(WORKER_MARKER_ENV).is_some_and(|value| value == "1")
}

pub fn prepare(
    grant: &WorkerGrant,
    worker: &Path,
    release_root: &Path,
    policy_root: &Path,
    worker_args: &[String],
    stdin: Option<Vec<u8>>,
) -> Result<WorkerLaunch, PlatformError> {
    if !matches!(
        grant.role(),
        PlatformRole::Controller | PlatformRole::Helper
    ) {
        return Err(PlatformError::InvalidEntrypoint);
    }
    if grant.target().native_target() != platform_target() {
        #[cfg(debug_assertions)]
        eprintln!(
            "platform=unresolved stage=target-mismatch grant={:?} host={:?}",
            grant.target().native_target(),
            platform_target()
        );
        return Err(PlatformError::MixedReleaseTarget);
    }
    ensure_state_write_root(grant)?;
    let nonce = generate_worker_nonce()?;
    let mut env = BTreeMap::new();
    env.insert(
        "HOME".to_owned(),
        grant.home().to_string_lossy().into_owned(),
    );
    env.insert("TMPDIR".to_owned(), "/tmp".to_owned());
    env.insert("LANG".to_owned(), "C".to_owned());
    env.insert("RUST_BACKTRACE".to_owned(), "0".to_owned());
    env.insert(WORKER_MARKER_ENV.to_owned(), "1".to_owned());
    env.insert(WORKER_NONCE_ENV.to_owned(), nonce.clone());
    let (program, mut args) = if cfg!(target_os = "macos") {
        let plan = crate::platform::macos::plan(grant, worker, release_root, policy_root).map_err(
            |error| {
                #[cfg(debug_assertions)]
                eprintln!("platform=unresolved stage=macos-plan detail={error}");
                PlatformError::Unresolved
            },
        )?;
        (plan.program, plan.args)
    } else {
        let plan = crate::platform::linux::plan(grant, worker).map_err(|error| {
            #[cfg(debug_assertions)]
            eprintln!("platform=unresolved stage=linux-plan detail={error}");
            PlatformError::Unresolved
        })?;
        (plan.program, plan.args)
    };
    if let Some(index) = args.iter().rposition(|value| value == "--") {
        args.splice(
            index..index,
            [
                "--setenv".to_owned(),
                WORKER_NONCE_ENV.to_owned(),
                nonce.clone(),
            ],
        );
    }
    args.extend(worker_args.iter().cloned());
    let spec = ProcessSpec {
        program,
        args,
        timeout: WORKER_DEADLINE,
        stdin,
        max_output_bytes: 4 * 1024 * 1024,
        env: Some(env),
    };
    let (parent, child) = FdChannel::broker_pair().map_err(|_| PlatformError::Unresolved)?;
    Ok(WorkerLaunch {
        spec,
        parent,
        child: child.into_owned_fd(),
        nonce,
    })
}

pub async fn run_confined(
    supervisor: Supervisor,
    launch: WorkerLaunch,
) -> Result<ProcessOutput, RuntimeError> {
    let nonce = launch.nonce.clone();
    run_confined_with_nonce(supervisor, launch, nonce).await
}

#[doc(hidden)]
#[cfg(debug_assertions)]
pub async fn run_confined_with_bootstrap_nonce(
    supervisor: Supervisor,
    launch: WorkerLaunch,
    nonce: String,
) -> Result<ProcessOutput, RuntimeError> {
    run_confined_with_nonce(supervisor, launch, nonce).await
}

async fn run_confined_with_nonce(
    supervisor: Supervisor,
    launch: WorkerLaunch,
    nonce: String,
) -> Result<ProcessOutput, RuntimeError> {
    let supervisor = supervisor.with_bootstrap_nonce(nonce);
    let serving = supervisor.serve(launch.parent);
    let child = run_bounded_with_fd(&launch.spec, launch.child, WORKER_CHANNEL_FD);
    let (child_result, served) = tokio::join!(child, serving);
    if let Err(error) = served {
        emit_confined_failure(error, child_result.as_ref().ok());
        return Err(error);
    }
    match child_result {
        Ok(output) => Ok(output),
        Err(ProcessError::InvalidTimeout | ProcessError::InvalidOutputLimit) => {
            Err(RuntimeError::InvalidRequest)
        }
        Err(ProcessError::Spawn(_)) => Err(RuntimeError::Denied),
        Err(ProcessError::WaitTimeout | ProcessError::StdinTimeout) => Err(RuntimeError::Deadline),
        Err(_) => Err(RuntimeError::Io),
    }
}

pub fn inherited_channel() -> Result<FdChannel, RuntimeError> {
    // SAFETY: the supervisor installed this exact descriptor and the worker has
    // not closed it. Ownership is moved into the channel exactly once.
    let owned = unsafe { OwnedFd::from_raw_fd(WORKER_CHANNEL_FD) };
    let standard = UnixStream::from(owned);
    standard
        .set_nonblocking(false)
        .map_err(|_| RuntimeError::Io)?;
    Ok(FdChannel::from_worker_stream(standard))
}

pub async fn bootstrap_worker(
    runtime: &mut BrokerRuntime,
    expected_role: PlatformRole,
    expected_args: &[String],
) -> Result<(NativeIdentity, ExecutionTarget), RuntimeError> {
    let nonce = std::env::var(WORKER_NONCE_ENV).map_err(|_| RuntimeError::Protocol)?;
    if nonce.len() != 64 || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(RuntimeError::Protocol);
    }
    let bootstrap = runtime.bootstrap(nonce).await?;
    if bootstrap.role != role_name(expected_role) || bootstrap.args != expected_args {
        return Err(RuntimeError::Protocol);
    }
    let target = match bootstrap.target.as_str() {
        "linux-arm64" => NativeTarget::LinuxArm64,
        "macos-arm64" => NativeTarget::MacosArm64,
        _ => return Err(RuntimeError::Protocol),
    };
    if target != platform_target() {
        return Err(RuntimeError::Protocol);
    }
    let execution_target = match bootstrap.execution_target.as_str() {
        "vps" => ExecutionTarget::Remote(crate::HostId::Vps),
        "mac" => ExecutionTarget::Remote(crate::HostId::Mac),
        "pi" => ExecutionTarget::LocalPi,
        _ => return Err(RuntimeError::Protocol),
    };
    if execution_target.native_target() != target {
        return Err(RuntimeError::Protocol);
    }
    let release = ReleasePin::new(bootstrap.git_sha, bootstrap.policy_sha256, target)
        .map_err(|_| RuntimeError::Protocol)?;
    Ok((
        NativeIdentity {
            release,
            protocol_version: NATIVE_PROTOCOL_VERSION,
        },
        execution_target,
    ))
}

pub fn helper_context(
    identity: NativeIdentity,
    target: ExecutionTarget,
    invocation: HelperInvocation,
) -> Result<HelperContext, PlatformError> {
    let grant =
        crate::platform::worker_grant(target, PlatformRole::Worker, Some(invocation.clone()))?;
    let capabilities = EnforcedCapabilities::for_platform(grant.needs().iter().copied());
    HelperContext::from_platform(
        target,
        PathBuf::from(target.home()),
        identity.release,
        identity.protocol_version,
        capabilities,
        invocation,
    )
}

pub fn supervisor_identity() -> Result<(NativeRelease, PathBuf), PlatformError> {
    let executable = std::env::current_exe().map_err(|_| PlatformError::Unresolved)?;
    let executable = std::fs::canonicalize(executable).map_err(|_| PlatformError::Unresolved)?;
    let root = executable
        .parent()
        .ok_or(PlatformError::Unresolved)?
        .to_path_buf();
    let manifest_bytes =
        std::fs::read(root.join(MANIFEST_FILE)).map_err(|_| PlatformError::Unresolved)?;
    let manifest: ReleaseManifest =
        serde_json::from_slice(&manifest_bytes).map_err(|_| PlatformError::Unresolved)?;
    let target = match manifest.platform.as_str() {
        "linux-arm64" => NativeTarget::LinuxArm64,
        "macos-arm64" => NativeTarget::MacosArm64,
        _ => return Err(PlatformError::MixedReleaseTarget),
    };
    let pin = ReleasePin::new(
        manifest.source_sha.clone(),
        manifest.policy_sha256.clone(),
        target,
    )
    .map_err(|_| PlatformError::MixedProtocolIdentity)?;
    let home = root
        .ancestors()
        .nth(6)
        .ok_or(PlatformError::Unresolved)?
        .to_path_buf();
    let verified = verify_release(&home, &pin).map_err(|_| PlatformError::Unresolved)?;
    let release = resolve_native_release(&home, &pin).map_err(|_| PlatformError::Unresolved)?;
    let policy_root = verified.native.root.join("policies/macos");
    Ok((release, policy_root))
}

pub fn execution_target_from_environment() -> ExecutionTarget {
    if std::env::var_os("WATCHDOG_EXECUTION_TARGET").is_some_and(|value| value == "pi") {
        ExecutionTarget::LocalPi
    } else if cfg!(target_os = "macos") {
        ExecutionTarget::Remote(crate::HostId::Mac)
    } else {
        ExecutionTarget::Remote(crate::HostId::Vps)
    }
}

fn ensure_state_write_root(grant: &WorkerGrant) -> Result<(), PlatformError> {
    let state = state_root(grant.home());
    if !grant.write_roots().iter().any(|root| root == &state) {
        return Ok(());
    }
    std::fs::create_dir_all(&state).map_err(|_| PlatformError::Unresolved)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| PlatformError::Unresolved)
}

fn generate_worker_nonce() -> Result<String, PlatformError> {
    use std::io::Read;
    let mut bytes = [0_u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|_| PlatformError::Unresolved)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn role_name(role: PlatformRole) -> &'static str {
    match role {
        PlatformRole::Controller => "controller",
        PlatformRole::Helper => "helper",
        PlatformRole::Supervisor => "supervisor",
        PlatformRole::Worker => "worker",
    }
}

fn platform_target() -> NativeTarget {
    crate::platform::release::platform_target()
}

#[allow(dead_code)]
fn invocation(args: &[String]) -> Result<HelperInvocation, PlatformError> {
    HelperInvocation::parse(args).map_err(|_| PlatformError::InvalidEntrypoint)
}

#[allow(dead_code)]
fn capabilities(invocation: &HelperInvocation) -> EnforcedCapabilities {
    EnforcedCapabilities::for_platform(verb_needs(invocation.verb()).iter().copied())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::HostId;
    use crate::platform::worker_grant;

    #[test]
    fn prepared_worker_carries_a_random_nonce_only_in_private_launch_env() {
        if !cfg!(target_os = "macos") {
            return;
        }
        let fixture = tempfile::Builder::new()
            .prefix("wd-launch-")
            .tempdir_in("/tmp")
            .unwrap();
        let home = fixture.path().join("home");
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        let worker = fixture.path().join("run-helper");
        std::fs::write(&worker, b"worker").unwrap();
        let release = fixture.path().join("release");
        std::fs::create_dir_all(&release).unwrap();
        let grant = crate::platform::grant_for_fixture(
            home.clone(),
            ExecutionTarget::Remote(crate::HostId::Mac),
            PlatformRole::Helper,
            HelperInvocation::Inspect,
            vec![home.join(".codex")],
            Vec::new(),
        );
        let policy_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/macos");
        let launch = prepare(
            &grant,
            &worker,
            &release,
            &policy_root,
            &["inspect".to_owned()],
            None,
        )
        .unwrap();
        let nonce = launch
            .spec
            .env
            .as_ref()
            .and_then(|env| env.get(WORKER_NONCE_ENV))
            .unwrap();
        assert_eq!(nonce.len(), 64);
        assert!(nonce.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(!format!("{:?}", launch.spec).contains(nonce));
    }

    #[test]
    fn worker_launch_requires_a_worker_grant_and_matching_platform() {
        let target = if cfg!(target_os = "macos") {
            ExecutionTarget::Remote(HostId::Mac)
        } else {
            ExecutionTarget::Remote(HostId::Vps)
        };
        let bad = worker_grant(target, PlatformRole::Controller, None).unwrap();
        assert!(prepare(
            &bad,
            Path::new("/bin/true"),
            Path::new("/tmp"),
            Path::new("/tmp"),
            &[],
            None,
        )
        .is_err());
    }
}
