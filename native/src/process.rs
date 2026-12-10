//! Bounded subprocess execution with a total deadline and owned-group cleanup.
//!
//! No API accepts a shell command. Callers provide a program and an argv array.
//! Every child is spawned in its own process group. On timeout, or as soon as the
//! direct child exits, that group is signalled by its exact child PID; no process
//! table scan or unrelated process group is touched. Output is retained only up
//! to a fixed cap while excess bytes are drained within a cleanup grace window.

use libc::{ESRCH, SIGKILL};
use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, Command};
use tokio::task::JoinHandle;
use tokio::time::{timeout_at, Instant as TokioInstant};

const CLEANUP_GRACE: Duration = Duration::from_millis(250);

#[derive(Clone)]
pub struct ProcessSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub timeout: Duration,
    pub stdin: Option<Vec<u8>>,
    pub max_output_bytes: usize,
    /// `None` inherits the parent environment exactly as the deployed runner does.
    pub env: Option<BTreeMap<String, String>>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProcessOutput {
    pub code: Option<i32>,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// True when the cap was reached or the cleanup grace ended before EOF.
    pub stdout_truncated: bool,
    /// True when the cap was reached or the cleanup grace ended before EOF.
    pub stderr_truncated: bool,
    pub duration_ms: u64,
}

impl std::fmt::Debug for ProcessSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessSpec")
            .field("program", &self.program)
            .field("argument_count", &self.args.len())
            .field("timeout", &self.timeout)
            .field("stdin_bytes", &self.stdin.as_ref().map(Vec::len))
            .field("max_output_bytes", &self.max_output_bytes)
            .field("environment_override", &self.env.is_some())
            .finish()
    }
}

impl std::fmt::Debug for ProcessOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessOutput")
            .field("code", &self.code)
            .field("timed_out", &self.timed_out)
            .field("stdout_bytes", &self.stdout.len())
            .field("stderr_bytes", &self.stderr.len())
            .field("stdout_truncated", &self.stdout_truncated)
            .field("stderr_truncated", &self.stderr_truncated)
            .field("duration_ms", &self.duration_ms)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProcessError {
    #[error("process spawn failed: {0}")]
    Spawn(#[source] io::Error),
    #[error("process did not expose a PID after spawn")]
    MissingPid,
    #[error("process PID does not fit the Unix process-group range")]
    InvalidPid,
    #[error("process wait failed: {0}")]
    Wait(#[source] io::Error),
    #[error("process wait failed: {wait}; process-group cleanup failed: {kill}")]
    WaitAndKill { wait: io::Error, kill: io::Error },
    #[error("process descendant cleanup timed out")]
    WaitTimeout,
    #[error("process-group cleanup failed: {0}")]
    Kill(#[source] io::Error),
    #[error("process I/O failed: {0}")]
    Io(#[source] io::Error),
    #[error("process stdin write failed: {0}")]
    Stdin(#[source] io::Error),
    #[error("process stdin did not settle within the deadline")]
    StdinTimeout,
    #[error("process task failed: {0}")]
    Task(String),
    #[error("process output limit must be greater than zero")]
    InvalidOutputLimit,
    #[error("process timeout must be greater than zero")]
    InvalidTimeout,
}

#[derive(Default)]
struct OutputState {
    bytes: Vec<u8>,
    truncated: bool,
}

type SharedOutput = Arc<Mutex<OutputState>>;

pub async fn run_bounded(spec: &ProcessSpec) -> Result<ProcessOutput, ProcessError> {
    run_bounded_inner(spec, None).await
}

/// Run with exactly one inherited descriptor installed at `target_fd`.
/// The descriptor is cleared of close-on-exec for the spawned process only;
/// the parent copy is closed as soon as spawn completes. This is the private
/// worker-channel capability, not a general FD-passing API.
pub async fn run_bounded_with_fd(
    spec: &ProcessSpec,
    descriptor: OwnedFd,
    target_fd: RawFd,
) -> Result<ProcessOutput, ProcessError> {
    run_bounded_inner(spec, Some((descriptor, target_fd))).await
}

async fn run_bounded_inner(
    spec: &ProcessSpec,
    descriptor: Option<(OwnedFd, RawFd)>,
) -> Result<ProcessOutput, ProcessError> {
    if spec.max_output_bytes == 0 {
        return Err(ProcessError::InvalidOutputLimit);
    }
    if spec.timeout.is_zero() {
        return Err(ProcessError::InvalidTimeout);
    }
    let started = Instant::now();
    let deadline = TokioInstant::now() + spec.timeout;
    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .stdin(if spec.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .process_group(0);
    if let Some((descriptor, target_fd)) = descriptor.as_ref() {
        let source_fd = descriptor.as_raw_fd();
        let target = *target_fd;
        // SAFETY: this runs in the forked child before exec. dup2 and fcntl
        // operate only on the single descriptor the supervisor chose.
        unsafe {
            command.pre_exec(move || {
                if source_fd != target && libc::dup2(source_fd, target) < 0 {
                    return Err(io::Error::last_os_error());
                }
                let flags = libc::fcntl(target, libc::F_GETFD);
                if flags < 0 || libc::fcntl(target, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    if let Some(env) = &spec.env {
        command.env_clear();
        command.envs(env);
    }
    let mut child = command.spawn().map_err(ProcessError::Spawn)?;
    drop(descriptor);
    let raw_pid = child.id().ok_or(ProcessError::MissingPid)?;
    let pid = i32::try_from(raw_pid).map_err(|_| ProcessError::InvalidPid)?;

    let stdout = match child.stdout.take() {
        Some(stdout) => stdout,
        None => {
            cleanup_after_setup_failure(&mut child, pid).await?;
            return Err(ProcessError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stdout missing",
            )));
        }
    };
    let stderr = match child.stderr.take() {
        Some(stderr) => stderr,
        None => {
            cleanup_after_setup_failure(&mut child, pid).await?;
            return Err(ProcessError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stderr missing",
            )));
        }
    };

    let input_task = match (child.stdin.take(), spec.stdin.clone()) {
        (Some(stdin), Some(input)) => Some(tokio::spawn(write_input(stdin, input))),
        (None, Some(_)) => {
            cleanup_after_setup_failure(&mut child, pid).await?;
            return Err(ProcessError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stdin missing",
            )));
        }
        _ => None,
    };
    let stdout_state = Arc::new(Mutex::new(OutputState::default()));
    let stderr_state = Arc::new(Mutex::new(OutputState::default()));
    let stdout_task = tokio::spawn(read_bounded_into(
        stdout,
        spec.max_output_bytes,
        stdout_state.clone(),
    ));
    let stderr_task = tokio::spawn(read_bounded_into(
        stderr,
        spec.max_output_bytes,
        stderr_state.clone(),
    ));

    let wait = timeout_at(deadline, child.wait()).await;
    match wait {
        Ok(Ok(status)) => {
            terminate_group(pid)?;
            let cleanup_deadline = TokioInstant::now() + CLEANUP_GRACE;
            let (input_result, stdout_result, stderr_result) = tokio::join!(
                settle_input(input_task, cleanup_deadline),
                settle_output(stdout_task, stdout_state, cleanup_deadline),
                settle_output(stderr_task, stderr_state, cleanup_deadline),
            );
            input_result?;
            let (stdout, stdout_truncated) = stdout_result?;
            let (stderr, stderr_truncated) = stderr_result?;
            Ok(ProcessOutput {
                code: status.code(),
                timed_out: false,
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
                duration_ms: elapsed_ms(started),
            })
        }
        Ok(Err(error)) => {
            let kill = terminate_group(pid);
            abort_tasks(input_task, stdout_task, stderr_task).await;
            let wait_cleanup = timeout_at(TokioInstant::now() + CLEANUP_GRACE, child.wait()).await;
            match (kill, wait_cleanup) {
                (Ok(()), Ok(Ok(_))) | (Ok(()), Err(_)) => Err(ProcessError::Wait(error)),
                (Err(kill), _) => Err(ProcessError::WaitAndKill {
                    wait: error,
                    kill: kill_source(kill),
                }),
                (Ok(()), Ok(Err(cleanup))) => Err(ProcessError::Wait(cleanup)),
            }
        }
        Err(_) => {
            terminate_group(pid)?;
            let cleanup_deadline = TokioInstant::now() + CLEANUP_GRACE;
            let (status_result, input_result, stdout_result, stderr_result) = tokio::join!(
                timeout_at(cleanup_deadline, child.wait()),
                settle_input(input_task, cleanup_deadline),
                settle_output(stdout_task, stdout_state, cleanup_deadline),
                settle_output(stderr_task, stderr_state, cleanup_deadline),
            );
            let status: ExitStatus = match status_result {
                Ok(Ok(status)) => status,
                Ok(Err(error)) => return Err(ProcessError::Wait(error)),
                Err(_) => return Err(ProcessError::WaitTimeout),
            };
            input_result?;
            let (stdout, stdout_truncated) = stdout_result?;
            let (stderr, stderr_truncated) = stderr_result?;
            Ok(ProcessOutput {
                code: status.code(),
                timed_out: true,
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
                duration_ms: elapsed_ms(started),
            })
        }
    }
}

async fn write_input(mut stdin: ChildStdin, bytes: Vec<u8>) -> io::Result<()> {
    match stdin.write_all(&bytes).await {
        Ok(()) => stdin.shutdown().await,
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(error),
    }
}

async fn read_bounded_into<R>(mut reader: R, limit: usize, state: SharedOutput) -> io::Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        let mut output = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let remaining = limit.saturating_sub(output.bytes.len());
        if remaining > 0 {
            output
                .bytes
                .extend_from_slice(&buffer[..read.min(remaining)]);
        }
        if read > remaining {
            output.truncated = true;
        }
    }
}

async fn settle_input(
    task: Option<JoinHandle<io::Result<()>>>,
    deadline: TokioInstant,
) -> Result<(), ProcessError> {
    let Some(mut task) = task else {
        return Ok(());
    };
    match timeout_at(deadline, &mut task).await {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(error))) => Err(ProcessError::Stdin(error)),
        Ok(Err(error)) => Err(ProcessError::Task(format!("stdin join: {error}"))),
        Err(_) => {
            task.abort();
            let _ = task.await;
            Err(ProcessError::StdinTimeout)
        }
    }
}

async fn settle_output(
    mut task: JoinHandle<io::Result<()>>,
    state: SharedOutput,
    deadline: TokioInstant,
) -> Result<(Vec<u8>, bool), ProcessError> {
    let timed_out = match timeout_at(deadline, &mut task).await {
        Ok(Ok(Ok(()))) => false,
        Ok(Ok(Err(error))) => return Err(ProcessError::Io(error)),
        Ok(Err(error)) => {
            return Err(ProcessError::Task(format!("output join: {error}")));
        }
        Err(_) => {
            task.abort();
            let _ = task.await;
            true
        }
    };
    let output = state
        .lock()
        .map_err(|_| ProcessError::Task("output state poisoned".to_owned()))?;
    Ok((output.bytes.clone(), output.truncated || timed_out))
}

async fn abort_tasks(
    input: Option<JoinHandle<io::Result<()>>>,
    stdout: JoinHandle<io::Result<()>>,
    stderr: JoinHandle<io::Result<()>>,
) {
    if let Some(input) = input {
        input.abort();
        let _ = input.await;
    }
    stdout.abort();
    stderr.abort();
    let _ = stdout.await;
    let _ = stderr.await;
}

async fn cleanup_after_setup_failure(child: &mut Child, pid: i32) -> Result<(), ProcessError> {
    terminate_group(pid)?;
    match timeout_at(TokioInstant::now() + CLEANUP_GRACE, child.wait()).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(ProcessError::Wait(error)),
        Err(_) => Err(ProcessError::WaitTimeout),
    }
}

/// The child was spawned with `process_group(0)`, so its PID is its PGID.
/// A negative PID therefore targets exactly this runner's spawned group.
fn terminate_group(pid: i32) -> Result<(), ProcessError> {
    // SAFETY: `pid` is the positive PID returned by the just-spawned child and
    // is also its process-group ID. Negating it targets only that group.
    let result = unsafe { libc::kill(-pid, SIGKILL) };
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ESRCH) {
        Ok(())
    } else {
        Err(ProcessError::Kill(error))
    }
}

fn kill_source(error: ProcessError) -> io::Error {
    match error {
        ProcessError::Kill(source) => source,
        other => io::Error::other(other.to_string()),
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u64::MAX as u128) as u64
}
