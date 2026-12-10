use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::Builder;
use tokio::net::UnixStream;
use tokio_tungstenite::tungstenite::Message;
use watchdog_native::helper::{run_scope, HelperRequest, HelperScope};
use watchdog_native::host::ExecutionTarget;
use watchdog_native::process::ProcessOutput;
use watchdog_native::rpc::{RpcDeadlines, RpcSession};
use watchdog_native::runtime::{
    Clock, FixedOperation, HelperRun, HttpReply, NetworkRequest, RuntimeError, RuntimePort,
};
use watchdog_native::verb::{verb_needs, HelperInvocation, Verb};
use watchdog_native::ProfileId;

static SYNTHETIC_PID: AtomicU32 = AtomicU32::new(60_001);

struct FakeClock;

impl Clock for FakeClock {
    fn wall_ms(&self) -> i64 {
        1_800_000_000_000
    }

    fn monotonic_ms(&self) -> u64 {
        0
    }
}

struct SyntheticSocket {
    dir: PathBuf,
    path: PathBuf,
}

impl SyntheticSocket {
    fn new() -> Self {
        let pid = SYNTHETIC_PID.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        let dir = PathBuf::from(format!("/tmp/codex-daemon-{pid}"));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{nonce:016x}{:016x}", nonce.rotate_left(17)));
        Self { dir, path }
    }

    fn pid(&self) -> u32 {
        self.path
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("codex-daemon-"))
            .and_then(|pid| pid.parse().ok())
            .unwrap()
    }
}

impl Drop for SyntheticSocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_dir(&self.dir);
    }
}

async fn rpc_server(stream: UnixStream) {
    let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
    let initialize = ws.next().await.unwrap().unwrap();
    assert!(initialize.to_text().unwrap().contains("initialize"));
    ws.send(Message::Text(
        json!({"id":1,"result":{"codexHome":"/fixture/helper-home"}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let initialized = ws.next().await.unwrap().unwrap();
    assert!(initialized.to_text().unwrap().contains("initialized"));
    let status = ws.next().await.unwrap().unwrap();
    let request: serde_json::Value = serde_json::from_str(status.to_text().unwrap()).unwrap();
    assert_eq!(request["method"], "remoteControl/status/read");
    ws.send(Message::Text(
        json!({"id":request["id"],"result":{"status":"connected"}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let _ = ws.next().await;
}

#[derive(Default)]
struct RecordingRuntime {
    calls: Vec<FixedOperation>,
    bound: Option<Result<ProcessOutput, RuntimeError>>,
    publish: Option<Result<ProcessOutput, RuntimeError>>,
    clear: Option<Result<ProcessOutput, RuntimeError>>,
    rpc_client: Option<UnixStream>,
    rpc_calls: usize,
    socket_present: bool,
    socket_error: Option<RuntimeError>,
}

impl RecordingRuntime {
    fn success(socket: &SyntheticSocket, rpc_client: UnixStream) -> Self {
        Self {
            calls: Vec::new(),
            bound: Some(Ok(output(
                0,
                format!(
                    "p{}\nf3\nn{} type=STREAM\n",
                    socket.pid(),
                    socket.path.display()
                ),
            ))),
            publish: Some(Ok(output(0, Vec::new()))),
            clear: None,
            rpc_client: Some(rpc_client),
            rpc_calls: 0,
            socket_present: false,
            socket_error: None,
        }
    }
}

fn rpc_pair() -> (UnixStream, tokio::task::JoinHandle<()>) {
    let (client, server) = UnixStream::pair().unwrap();
    (client, tokio::spawn(rpc_server(server)))
}

fn output(code: i32, stdout: impl Into<Vec<u8>>) -> ProcessOutput {
    ProcessOutput {
        code: Some(code),
        timed_out: false,
        stdout: stdout.into(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: 1,
    }
}

impl RuntimePort for RecordingRuntime {
    fn run_helper(
        &mut self,
        _target: ExecutionTarget,
        _invocation: HelperInvocation,
        _stdin: Option<Vec<u8>>,
        _deadline: Duration,
    ) -> impl std::future::Future<Output = Result<HelperRun, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }

    fn network(
        &mut self,
        _request: NetworkRequest,
    ) -> impl std::future::Future<Output = Result<HttpReply, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }

    fn rpc(
        &mut self,
        _profile: ProfileId,
    ) -> impl std::future::Future<Output = Result<RpcSession, RuntimeError>> + Send {
        self.rpc_calls += 1;
        let stream = self.rpc_client.take().ok_or(RuntimeError::Denied);
        async move {
            let stream = stream?;
            RpcSession::from_stream(stream, RpcDeadlines::default())
                .await
                .map_err(|_| RuntimeError::Protocol)
        }
    }

    fn socket_state(
        &mut self,
        _profile: ProfileId,
    ) -> impl std::future::Future<Output = Result<bool, RuntimeError>> + Send {
        let result = match self.socket_error {
            Some(error) => Err(error),
            None => Ok(self.socket_present),
        };
        async move { result }
    }

    fn fixed_operation(
        &mut self,
        operation: FixedOperation,
    ) -> impl std::future::Future<Output = Result<ProcessOutput, RuntimeError>> + Send {
        self.calls.push(operation.clone());
        let result = match operation {
            FixedOperation::BoundSocketRead { .. } => {
                self.bound.take().unwrap_or(Err(RuntimeError::Denied))
            }
            FixedOperation::PublishBoundSocket { .. } => {
                self.publish.take().unwrap_or(Err(RuntimeError::Denied))
            }
            FixedOperation::ClearStalePrimarySocket => {
                self.clear.take().unwrap_or(Err(RuntimeError::Denied))
            }
            _ => Err(RuntimeError::Denied),
        };
        async move { result }
    }
}

fn scope(home: &Path) -> HelperScope {
    HelperScope::fixture(
        ExecutionTarget::LocalPi,
        home,
        HelperInvocation::Recover,
        verb_needs(Verb::Recover).iter().copied(),
    )
}

fn write_pid(home: &Path, pid: u32) {
    let dir = home.join(".codex/app-server-daemon");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("app-server.pid"), format!(r#"{{"pid":{pid}}}"#)).unwrap();
}

fn published_socket(home: &Path) -> PathBuf {
    home.join(".codex/app-server-control/app-server-control.sock")
}

async fn run_recover(
    home: &Path,
    runtime: &mut RecordingRuntime,
) -> watchdog_native::protocol::HelperEnvelope {
    let invocation = HelperInvocation::Recover;
    let request = HelperRequest::new(invocation, None).unwrap();
    run_scope(&scope(home), request, runtime, &FakeClock)
        .await
        .unwrap()
}

#[tokio::test]
async fn real_recover_orchestrates_bound_read_publication_and_rpc_verification() {
    let fixture = Builder::new()
        .prefix("wd-helper-recover-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let socket = SyntheticSocket::new();
    write_pid(&home, socket.pid());
    let (rpc_client, server) = rpc_pair();
    let mut runtime = RecordingRuntime::success(&socket, rpc_client);

    let envelope = run_recover(&home, &mut runtime).await;
    assert_eq!(envelope.op.as_deref(), Some("recover"));
    assert_eq!(envelope.ok, Some(true));
    assert_eq!(
        envelope.fields["repairedTo"].as_str(),
        Some(socket.path.to_string_lossy().as_ref())
    );
    assert_eq!(envelope.fields["pid"], json!(socket.pid()));
    assert_eq!(runtime.calls.len(), 2);
    assert!(matches!(
        runtime.calls[0],
        FixedOperation::BoundSocketRead { daemon_pid } if daemon_pid == socket.pid()
    ));
    assert!(matches!(
        &runtime.calls[1],
        FixedOperation::PublishBoundSocket { daemon_pid, socket: published }
            if *daemon_pid == socket.pid() && published.as_path() == socket.path
    ));
    assert_eq!(runtime.rpc_calls, 1);
    server.await.unwrap();
}

#[tokio::test]
async fn healthy_published_socket_is_a_no_op_with_no_fixed_mutation() {
    let fixture = Builder::new()
        .prefix("wd-helper-healthy-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    let published = published_socket(&home);
    fs::create_dir_all(published.parent().unwrap()).unwrap();
    let _listener = std::os::unix::net::UnixListener::bind(&published).unwrap();
    let (rpc_client, server) = rpc_pair();
    let mut runtime = RecordingRuntime {
        rpc_client: Some(rpc_client),
        socket_present: true,
        ..Default::default()
    };

    let envelope = run_recover(&home, &mut runtime).await;
    assert_eq!(envelope.ok, Some(true));
    assert_eq!(envelope.fields["socketRepair"], "published socket answers");
    assert!(runtime.calls.is_empty());
    assert_eq!(runtime.rpc_calls, 1);
    server.await.unwrap();
}

#[tokio::test]
async fn mismatched_pid_or_ambiguous_machine_output_never_publishes() {
    for machine in [
        "p432\nn/tmp/codex-daemon-432/0123456789abcdef\n".to_owned(),
        "p431\nn/tmp/codex-daemon-431/0123456789abcdef\nn/tmp/codex-daemon-431/fedcba9876543210\n"
            .to_owned(),
        "not valid machine output".to_owned(),
    ] {
        let fixture = Builder::new()
            .prefix("wd-helper-bad-read-")
            .tempdir_in("/tmp")
            .unwrap();
        let home = fixture.path().join("home");
        fs::create_dir_all(&home).unwrap();
        write_pid(&home, 431);
        let mut runtime = RecordingRuntime {
            bound: Some(Ok(output(0, machine))),
            ..Default::default()
        };
        let envelope = run_recover(&home, &mut runtime).await;
        assert_eq!(envelope.ok, Some(false));
        assert_eq!(
            envelope.detail.as_deref(),
            Some("bound socket repair unsuccessful")
        );
        assert_eq!(runtime.calls.len(), 1);
        assert!(matches!(
            runtime.calls[0],
            FixedOperation::BoundSocketRead { daemon_pid: 431 }
        ));
    }
}

#[tokio::test]
async fn failed_read_or_publication_returns_unsuccessful_without_guessing() {
    let fixture = Builder::new()
        .prefix("wd-helper-publish-fail-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let socket = SyntheticSocket::new();
    write_pid(&home, socket.pid());
    let (rpc_client, _unused_server) = rpc_pair();
    let mut runtime = RecordingRuntime::success(&socket, rpc_client);
    runtime.publish = Some(Err(RuntimeError::Denied));
    let envelope = run_recover(&home, &mut runtime).await;
    assert_eq!(envelope.ok, Some(false));
    assert!(envelope.fields["socketRepair"].as_str().is_some());
    assert_eq!(runtime.calls.len(), 2);
    assert_eq!(runtime.rpc_calls, 0);

    let mut denied = RecordingRuntime {
        bound: Some(Err(RuntimeError::Denied)),
        ..Default::default()
    };
    let envelope = run_recover(&home, &mut denied).await;
    assert_eq!(envelope.ok, Some(false));
    assert_eq!(denied.calls.len(), 1);
    assert!(matches!(
        denied.calls[0],
        FixedOperation::BoundSocketRead { .. }
    ));
}

#[tokio::test]
async fn stale_published_symlink_is_cleared_through_the_fixed_effect() {
    let fixture = Builder::new()
        .prefix("wd-helper-clear-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    let published = published_socket(&home);
    fs::create_dir_all(published.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("/tmp/codex-daemon-999/0123456789abcdef", &published).unwrap();
    let mut runtime = RecordingRuntime {
        clear: Some(Ok(output(0, Vec::new()))),
        ..Default::default()
    };
    let envelope = run_recover(&home, &mut runtime).await;
    assert_eq!(
        envelope.fields["socketRepair"],
        "stale published control socket removed"
    );
    assert!(runtime
        .calls
        .iter()
        .any(|call| matches!(call, FixedOperation::ClearStalePrimarySocket)));
}

#[tokio::test]
async fn regular_file_destination_is_refused_before_publication() {
    let fixture = Builder::new()
        .prefix("wd-helper-regular-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    let published = published_socket(&home);
    fs::create_dir_all(published.parent().unwrap()).unwrap();
    fs::write(&published, b"not a socket").unwrap();
    let socket = SyntheticSocket::new();
    write_pid(&home, socket.pid());
    let mut runtime = RecordingRuntime::success(&socket, UnixStream::pair().unwrap().0);
    let envelope = run_recover(&home, &mut runtime).await;
    assert_eq!(envelope.ok, Some(false));
    assert_eq!(
        envelope.fields["socketRepair"],
        "published control socket is a regular file"
    );
    assert_eq!(runtime.calls.len(), 1);
    assert!(matches!(
        runtime.calls[0],
        FixedOperation::BoundSocketRead { .. }
    ));
}
#[tokio::test]
async fn unknown_socket_metadata_never_authorizes_recovery_or_release() {
    let fixture = Builder::new()
        .prefix("wd-helper-unknown-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    fs::create_dir_all(&home).unwrap();
    write_pid(&home, 431);
    let mut runtime = RecordingRuntime {
        socket_error: Some(RuntimeError::Protocol),
        bound: Some(Ok(output(
            0,
            "p431\nn/tmp/codex-daemon-431/0123456789abcdef\n",
        ))),
        publish: Some(Ok(output(0, Vec::new()))),
        clear: Some(Ok(output(0, Vec::new()))),
        ..Default::default()
    };

    let envelope = run_recover(&home, &mut runtime).await;
    assert_eq!(envelope.ok, Some(false));
    assert_eq!(envelope.detail.as_deref(), Some("idle gate indeterminate"));
    assert_eq!(
        envelope.fields["socketRepair"],
        "control socket state unknown"
    );
    assert!(runtime.calls.is_empty());
    assert_eq!(runtime.rpc_calls, 0);
}
