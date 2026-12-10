use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UnixStream;
use tokio_tungstenite::tungstenite::Message;
use watchdog_native::helper::{run_scope, HelperRequest, HelperScope};
use watchdog_native::host::{ExecutionTarget, ProfileId};
use watchdog_native::process::ProcessOutput;
use watchdog_native::rpc::{RpcDeadlines, RpcSession};
use watchdog_native::runtime::{
    Clock, FixedOperation, HelperRun, HttpReply, NetworkRequest, RuntimeError, RuntimePort,
};
use watchdog_native::verb::{verb_needs, HelperInvocation};

struct FixtureClock;
impl Clock for FixtureClock {
    fn wall_ms(&self) -> i64 {
        1_800_000_000_000
    }
    fn monotonic_ms(&self) -> u64 {
        0
    }
}

struct Runtime {
    home: PathBuf,
    present: Result<bool, RuntimeError>,
    relay: Arc<Mutex<String>>,
    threads: Value,
    calls: Vec<FixedOperation>,
    bound: Option<ProcessOutput>,
    rpc_denied: bool,
    enable_connects: bool,
    servers: Vec<tokio::task::JoinHandle<()>>,
}
impl Runtime {
    fn new(home: &Path, present: bool, relay: &str) -> Self {
        Self {
            home: home.to_owned(),
            present: Ok(present),
            relay: Arc::new(Mutex::new(relay.to_owned())),
            threads: json!({"data":[],"nextCursor":null}),
            calls: Vec::new(),
            bound: None,
            rpc_denied: false,
            enable_connects: true,
            servers: Vec::new(),
        }
    }
    async fn settle(&mut self) {
        for server in self.servers.drain(..) {
            tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap();
        }
    }
}
impl RuntimePort for Runtime {
    fn run_helper(
        &mut self,
        _: ExecutionTarget,
        _: HelperInvocation,
        _: Option<Vec<u8>>,
        _: Duration,
    ) -> impl std::future::Future<Output = Result<HelperRun, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }
    fn network(
        &mut self,
        _: NetworkRequest,
    ) -> impl std::future::Future<Output = Result<HttpReply, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }
    fn socket_state(
        &mut self,
        _: ProfileId,
    ) -> impl std::future::Future<Output = Result<bool, RuntimeError>> + Send {
        let result = self.present;
        async move { result }
    }
    fn fixed_operation(
        &mut self,
        operation: FixedOperation,
    ) -> impl std::future::Future<Output = Result<ProcessOutput, RuntimeError>> + Send {
        self.calls.push(operation.clone());
        let result = match operation {
            FixedOperation::BoundSocketRead { .. } => self.bound.take().ok_or(RuntimeError::Denied),
            FixedOperation::NativeRemoteEnable { .. } => {
                if self.enable_connects {
                    *self.relay.lock().unwrap() = "connected".to_owned();
                }
                Ok(output(0))
            }
            FixedOperation::ClearStalePrimarySocket => Ok(output(0)),
            _ => Err(RuntimeError::Denied),
        };
        async move { result }
    }
    fn rpc(
        &mut self,
        _: ProfileId,
    ) -> impl std::future::Future<Output = Result<RpcSession, RuntimeError>> + Send {
        let denied = self.rpc_denied;
        let (client, server) = UnixStream::pair().unwrap();
        let home = self.home.join(".codex");
        let relay = self.relay.clone();
        let threads = self.threads.clone();
        self.servers.push(tokio::spawn(async move {
            let Ok(mut ws)=tokio_tungstenite::accept_async(server).await else { return; };
            while let Some(Ok(Message::Text(text)))=ws.next().await {
                let request:Value=serde_json::from_str(&text).unwrap();
                let Some(id)=request.get("id") else { continue; };
                let result=match request["method"].as_str().unwrap() {
                    "initialize" => json!({"codexHome":home}),
                    "remoteControl/status/read" => json!({"status":relay.lock().unwrap().clone()}),
                    "thread/list" => threads.clone(),
                    "account/read" => {
                        if request["params"]["refreshToken"]==true {
                            fs::write(home.join("auth.json"),br#"{"tokens":{"refresh_token":"fixture-after","account_id":"fixture-account"}}"#).unwrap();
                        }
                        json!({"accountId":"fixture-account"})
                    }
                    other => panic!("unexpected fixture method {other}"),
                };
                if ws.send(Message::Text(json!({"id":id,"result":result}).to_string().into())).await.is_err() {break;}
            }
        }));
        async move {
            if denied {
                return Err(RuntimeError::Protocol);
            }
            RpcSession::from_stream(client, RpcDeadlines::default())
                .await
                .map_err(|_| RuntimeError::Protocol)
        }
    }
}
fn output(code: i32) -> ProcessOutput {
    ProcessOutput {
        code: Some(code),
        timed_out: false,
        stdout: Vec::new(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: 1,
    }
}
async fn run(
    home: &Path,
    invocation: HelperInvocation,
    runtime: &mut Runtime,
) -> watchdog_native::protocol::HelperEnvelope {
    let scope = HelperScope::fixture(
        ExecutionTarget::LocalPi,
        home,
        invocation.clone(),
        verb_needs(invocation.verb()).iter().copied(),
    );
    run_scope(
        &scope,
        HelperRequest::new(invocation, None).unwrap(),
        runtime,
        &FixtureClock,
    )
    .await
    .unwrap()
}
fn home() -> tempfile::TempDir {
    let temp = tempfile::Builder::new().prefix("m3").tempdir().unwrap();
    fs::create_dir_all(temp.path().join(".codex")).unwrap();
    temp
}

#[test]
fn m03_marker_is_not_daemon_pid() {
    use watchdog_native::gateway::bound_socket_for_pid;
    assert_eq!(
        bound_socket_for_pid(b"p431\nn/tmp/codex-daemon-501/0123456789abcdef\n", 431),
        Some("/tmp/codex-daemon-501/0123456789abcdef".to_owned())
    );
}

#[test]
fn m03_maintenance_grants_are_state_only() {
    use watchdog_native::platform::{worker_grant, FixedOperationKind, PlatformRole};
    for invocation in [
        HelperInvocation::Recover,
        HelperInvocation::RestartDaemon,
        HelperInvocation::GatewayReload,
    ] {
        let grant = worker_grant(
            ExecutionTarget::Remote(watchdog_native::HostId::Mac),
            PlatformRole::Helper,
            Some(invocation.clone()),
        )
        .unwrap();
        assert_eq!(
            grant.write_roots(),
            [watchdog_native::host::state_root(grant.home())],
            "{invocation:?}"
        );
        if invocation == HelperInvocation::RestartDaemon {
            assert!(grant.allows_fixed(FixedOperationKind::NativeRemoteRecover));
        }
    }
}

#[tokio::test]
async fn m03_disabled_relay_requires_guarded_enable_and_connected_readback() {
    for (relay, connects) in [
        ("disabled", true),
        ("disabled", false),
        ("errored", true),
        ("errored", false),
    ] {
        let home = home();
        let mut runtime = Runtime::new(home.path(), true, relay);
        runtime.enable_connects = connects;
        let result = run(home.path(), HelperInvocation::Recover, &mut runtime).await;
        assert_eq!(
            runtime
                .calls
                .iter()
                .filter(|x| matches!(x, FixedOperation::NativeRemoteEnable { .. }))
                .count(),
            1
        );
        assert_eq!(result.ok, Some(connects));
        runtime.settle().await;
    }
}

#[tokio::test]
async fn m03_unknown_relay_never_mutates() {
    for relay in ["unknown", "connecting", ""] {
        let home = home();
        let mut runtime = Runtime::new(home.path(), true, relay);
        let result = run(home.path(), HelperInvocation::Recover, &mut runtime).await;
        assert_eq!(result.ok, Some(false));
        assert!(runtime.calls.is_empty());
        runtime.settle().await;
    }
}

#[tokio::test]
async fn m03_incomplete_or_unknown_thread_rows_never_enable_recovery() {
    for rows in [
        json!({"data":[{"status":{"type":"idle"}}],"nextCursor":"later-active-page"}),
        json!({"data":[{"status":{"type":"unrecognized"}}]}),
        json!({"data":[{}]}),
        json!({"data":null}),
        json!({"data":[{"status":{"type":"active"}}]}),
    ] {
        let home = home();
        let mut runtime = Runtime::new(home.path(), true, "errored");
        runtime.threads = rows;
        let result = run(home.path(), HelperInvocation::Recover, &mut runtime).await;
        assert_eq!(result.ok, Some(false));
        assert!(runtime.calls.is_empty());
        runtime.settle().await;
    }
}

#[tokio::test]
async fn m03_dormant_refresh_defers_before_launch_and_serving_refresh_still_rotates() {
    for present in [
        Ok(false),
        Err(RuntimeError::Denied),
        Err(RuntimeError::Protocol),
    ] {
        let home = home();
        let auth = home.path().join(".codex/auth.json");
        let original =
            br#"{"tokens":{"refresh_token":"fixture-before","account_id":"fixture-account"}}"#;
        fs::write(&auth, original).unwrap();
        let mut runtime = Runtime::new(home.path(), false, "connected");
        runtime.present = present;
        let result = run(
            home.path(),
            HelperInvocation::RefreshProfile {
                profile: ProfileId::Primary,
            },
            &mut runtime,
        )
        .await;
        assert_eq!(result.ok, Some(false));
        assert!(runtime.calls.is_empty());
        assert_eq!(fs::read(auth).unwrap(), original);
        runtime.settle().await;
    }
    let home = home();
    fs::write(
        home.path().join(".codex/auth.json"),
        br#"{"tokens":{"refresh_token":"fixture-before","account_id":"fixture-account"}}"#,
    )
    .unwrap();
    let mut runtime = Runtime::new(home.path(), true, "connected");
    let result = run(
        home.path(),
        HelperInvocation::RefreshProfile {
            profile: ProfileId::Primary,
        },
        &mut runtime,
    )
    .await;
    assert_eq!(result.ok, Some(true));
    assert_eq!(result.fields["result"], "rotated");
    assert!(runtime.calls.is_empty());
    runtime.settle().await;
}

#[tokio::test]
async fn m03_uncertain_discovery_preserves_published_socket() {
    for mode in 0..4 {
        let home = home();
        let control = home.path().join(".codex/app-server-control");
        fs::create_dir_all(&control).unwrap();
        let link = control.join("app-server-control.sock");
        std::os::unix::fs::symlink("/tmp/codex-daemon-501/0123456789abcdef", &link).unwrap();
        let record = home.path().join(".codex/app-server-daemon");
        fs::create_dir_all(&record).unwrap();
        fs::write(record.join("app-server.pid"), br#"{"pid":431}"#).unwrap();
        let mut runtime = Runtime::new(home.path(), true, "connected");
        runtime.rpc_denied = true;
        let mut read = output(0);
        match mode {
            0 => read.timed_out = true,
            1 => read.stdout_truncated = true,
            2 => read.code = Some(1),
            _ => read.stdout = b"ambiguous".to_vec(),
        };
        runtime.bound = Some(read);
        let result = run(home.path(), HelperInvocation::Recover, &mut runtime).await;
        assert_eq!(result.ok, Some(false));
        assert!(!runtime
            .calls
            .iter()
            .any(|x| matches!(x, FixedOperation::ClearStalePrimarySocket)));
        assert!(link.is_symlink());
        runtime.settle().await;
    }
}
