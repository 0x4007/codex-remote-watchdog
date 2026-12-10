use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use std::path::Path;
use tempfile::Builder;
use tokio::net::UnixListener;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::Message;
use watchdog_native::host::{NativeRelease, NativeTarget, ReleasePin};
use watchdog_native::platform::broker::{BrokerRuntime, Supervisor};
use watchdog_native::platform::grant_for_fixture;
use watchdog_native::platform::ipc::FdChannel;
use watchdog_native::platform::launch::{prepare, run_confined, run_confined_with_bootstrap_nonce};
use watchdog_native::platform::transport::{Endpoints, Transport};
use watchdog_native::platform::PlatformRole;
use watchdog_native::process::ProcessOutput;
use watchdog_native::rpc::ClientInfo;
use watchdog_native::runtime::{RuntimeError, RuntimePort};
use watchdog_native::verb::HelperInvocation;
use watchdog_native::HostId;

fn release(target: NativeTarget) -> NativeRelease {
    let root = std::path::PathBuf::from("/tmp/platform-broker-fixture");
    NativeRelease {
        pin: ReleasePin::new("a".repeat(40), "b".repeat(64), target).unwrap(),
        controller: root.join("run-controller"),
        helper: root.join("run-helper"),
        root,
    }
}

async fn ws_fixture(listener: UnixListener) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut ws =
        tokio_tungstenite::accept_hdr_async(stream, |_request: &Request, response: Response| {
            Ok(response)
        })
        .await
        .unwrap();
    let initialize = ws.next().await.unwrap().unwrap();
    assert!(initialize.to_text().unwrap().contains("initialize"));
    ws.send(Message::Text(
        json!({"id":1,"result":{"codexHome":"/fixture/home"}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let initialized = ws.next().await.unwrap().unwrap();
    assert!(initialized.to_text().unwrap().contains("initialized"));
    let _ = ws.next().await;
}

#[tokio::test]
async fn broker_transfers_one_rpc_descriptor_and_runs_the_real_upgrade() {
    let fixture = Builder::new()
        .prefix("wd-broker-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    let socket = home.join(".codex/app-server-control/app-server-control.sock");
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    let server = tokio::spawn(ws_fixture(listener));
    let grant = grant_for_fixture(
        home.clone(),
        watchdog_native::ExecutionTarget::Remote(HostId::Vps),
        PlatformRole::Controller,
        HelperInvocation::Inspect,
        vec![home.clone()],
        vec![home.clone()],
    );
    assert!(grant.allows_rpc(watchdog_native::ProfileId::Primary));
    let supervisor = Supervisor::fixture(
        grant,
        release(NativeTarget::LinuxArm64),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let (broker_channel, worker_channel) = FdChannel::pair().unwrap();
    let serving = tokio::spawn(supervisor.serve(broker_channel));
    let mut runtime = BrokerRuntime::new(worker_channel);
    runtime.bootstrap("fixture".to_owned()).await.unwrap();
    let mut session = runtime
        .rpc(watchdog_native::ProfileId::Primary)
        .await
        .unwrap();
    let initialized = session
        .initialize(ClientInfo {
            name: "broker-fixture".to_owned(),
            version: "1".to_owned(),
            title: None,
        })
        .await
        .unwrap();
    assert_eq!(initialized.codex_home.as_deref(), Some("/fixture/home"));
    session.close().await;
    drop(runtime);
    serving.await.unwrap().unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn prepared_confined_worker_authenticates_and_gets_a_real_broker_reply() {
    if cfg!(target_os = "linux") && !Path::new("/usr/bin/bwrap").is_file() {
        eprintln!("actual_supervisor=blocked_missing_bwrap");
        return;
    }
    let fixture = Builder::new()
        .prefix("wd-prepared-worker-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    let target = if cfg!(target_os = "macos") {
        watchdog_native::ExecutionTarget::Remote(HostId::Mac)
    } else {
        watchdog_native::ExecutionTarget::Remote(HostId::Vps)
    };
    let native_target = if cfg!(target_os = "macos") {
        NativeTarget::MacosArm64
    } else {
        NativeTarget::LinuxArm64
    };
    let grant = grant_for_fixture(
        home.clone(),
        target,
        PlatformRole::Helper,
        HelperInvocation::Inspect,
        vec![home.clone()],
        Vec::new(),
    );
    let supervisor = Supervisor::fixture(
        grant.clone(),
        release(native_target),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let release_root = fixture.path().join("release");
    std::fs::create_dir_all(&release_root).unwrap();
    let policy_root = if cfg!(target_os = "macos") {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/macos")
    } else {
        release_root.clone()
    };
    let worker = Path::new(env!("CARGO_BIN_EXE_watchdog-platform-canary"));
    let launch = prepare(
        &grant,
        worker,
        &release_root,
        &policy_root,
        &["broker-bootstrap".to_owned()],
        None,
    )
    .unwrap();
    let output = run_confined(supervisor, launch).await.unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.code == Some(71) && stderr.contains("sandbox_apply: Operation not permitted") {
        eprintln!("actual_supervisor=blocked_sandbox_apply_eperm");
        return;
    }
    assert_eq!(output.code, Some(0), "{stderr}");
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("started=1 broker=bootstrap request=denied"),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn run_actual_helper_with_cycle_grant_inspect_argv(
    stdin: Option<Vec<u8>>,
) -> Result<ProcessOutput, RuntimeError> {
    let fixture = Builder::new()
        .prefix("wd-actual-helper-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    let target = if cfg!(target_os = "macos") {
        watchdog_native::ExecutionTarget::Remote(HostId::Mac)
    } else {
        watchdog_native::ExecutionTarget::Remote(HostId::Vps)
    };
    let native_target = if cfg!(target_os = "macos") {
        NativeTarget::MacosArm64
    } else {
        NativeTarget::LinuxArm64
    };
    let grant = grant_for_fixture(
        home.clone(),
        target,
        PlatformRole::Helper,
        HelperInvocation::Cycle,
        vec![home.clone()],
        Vec::new(),
    );
    let supervisor = Supervisor::fixture(
        grant.clone(),
        release(native_target),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let release_root = fixture.path().join("release");
    std::fs::create_dir_all(&release_root).unwrap();
    let policy_root = if cfg!(target_os = "macos") {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/macos")
    } else {
        release_root.clone()
    };
    let worker = Path::new(env!("CARGO_BIN_EXE_run-helper"));
    let launch = prepare(
        &grant,
        worker,
        &release_root,
        &policy_root,
        &["inspect".to_owned()],
        stdin,
    )
    .unwrap();
    run_confined(supervisor, launch).await
}

#[tokio::test]
async fn actual_helper_bootstrap_args_mismatch_exits_78_before_context() {
    for stdin in [None, Some(b"fabricated-bounded-stdin".to_vec())] {
        let output = run_actual_helper_with_cycle_grant_inspect_argv(stdin)
            .await
            .expect("run_confined must return Ok for the intentional worker refusal");
        assert_eq!(
            output.code,
            Some(78),
            "stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!output.timed_out);
        assert!(!output.stdout_truncated);
        assert!(!output.stderr_truncated);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("stage=confined-run"),
            "worker refusal must not become a supervisor confined-run error: {stderr}"
        );
        assert!(
            output.stdout.is_empty(),
            "unexpected stdout: {:?}",
            output.stdout
        );
    }
}

async fn run_actual_helper_with_wrong_supervisor_nonce() -> Result<ProcessOutput, RuntimeError> {
    let fixture = Builder::new()
        .prefix("wd-actual-helper-wrong-nonce-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    let target = if cfg!(target_os = "macos") {
        watchdog_native::ExecutionTarget::Remote(HostId::Mac)
    } else {
        watchdog_native::ExecutionTarget::Remote(HostId::Vps)
    };
    let native_target = if cfg!(target_os = "macos") {
        NativeTarget::MacosArm64
    } else {
        NativeTarget::LinuxArm64
    };
    let grant = grant_for_fixture(
        home.clone(),
        target,
        PlatformRole::Helper,
        HelperInvocation::Cycle,
        vec![home.clone()],
        Vec::new(),
    );
    let supervisor = Supervisor::fixture(
        grant.clone(),
        release(native_target),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let release_root = fixture.path().join("release");
    std::fs::create_dir_all(&release_root).unwrap();
    let policy_root = if cfg!(target_os = "macos") {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/macos")
    } else {
        release_root.clone()
    };
    let worker = Path::new(env!("CARGO_BIN_EXE_run-helper"));
    let launch = prepare(
        &grant,
        worker,
        &release_root,
        &policy_root,
        &["inspect".to_owned()],
        None,
    )
    .unwrap();
    run_confined_with_bootstrap_nonce(supervisor, launch, "0".repeat(64)).await
}

#[tokio::test]
async fn actual_helper_wrong_nonce_returns_supervisor_error_before_context() {
    match run_actual_helper_with_wrong_supervisor_nonce().await {
        Err(RuntimeError::Denied) => {}
        other => panic!("expected supervisor Denied before helper context, got {other:?}"),
    }
}

#[tokio::test]
async fn broker_denies_an_unsupported_fixed_operation_before_effect() {
    let fixture = Builder::new()
        .prefix("wd-broker-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().into();
    let grant = grant_for_fixture(
        home,
        watchdog_native::ExecutionTarget::LocalPi,
        PlatformRole::Helper,
        HelperInvocation::Inspect,
        vec![],
        vec![],
    );
    let supervisor = Supervisor::fixture(
        grant,
        release(NativeTarget::LinuxArm64),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let (broker_channel, worker_channel) = FdChannel::pair().unwrap();
    let serving = tokio::spawn(supervisor.serve(broker_channel));
    let mut runtime = BrokerRuntime::new(worker_channel);
    runtime.bootstrap("fixture".to_owned()).await.unwrap();
    let error = runtime
        .fixed_operation(watchdog_native::runtime::FixedOperation::GatewayListenerRead)
        .await
        .unwrap_err();
    assert_eq!(error, watchdog_native::runtime::RuntimeError::Denied);
    drop(runtime);
    serving.await.unwrap().unwrap();
}

#[allow(dead_code)]
fn _path_anchor(path: &Path) -> bool {
    path.exists()
}

#[tokio::test]
async fn bound_socket_read_and_publish_are_closed_and_pid_bound_in_real_dispatch() {
    let fixture = Builder::new()
        .prefix("wd-bound-broker-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    let pid_dir = home.join(".codex/app-server-daemon");
    std::fs::create_dir_all(&pid_dir).unwrap();
    std::fs::write(pid_dir.join("app-server.pid"), br#"{"pid":431}"#).unwrap();
    let grant = grant_for_fixture(
        home.clone(),
        watchdog_native::ExecutionTarget::LocalPi,
        PlatformRole::Helper,
        HelperInvocation::Recover,
        vec![home.clone()],
        vec![home.clone()],
    );
    assert!(grant.allows_fixed(watchdog_native::platform::FixedOperationKind::BoundSocketRead));
    let supervisor = Supervisor::fixture(
        grant,
        release(NativeTarget::LinuxArm64),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let (broker_channel, worker_channel) = FdChannel::pair().unwrap();
    let serving = tokio::spawn(supervisor.serve(broker_channel));
    let mut runtime = BrokerRuntime::new(worker_channel);
    runtime.bootstrap("fixture".to_owned()).await.unwrap();

    match runtime
        .fixed_operation(watchdog_native::runtime::FixedOperation::BoundSocketRead {
            daemon_pid: 431,
        })
        .await
    {
        Ok(output) => assert_ne!(output.code, Some(0)),
        Err(error) => assert_ne!(
            error,
            watchdog_native::runtime::RuntimeError::InvalidRequest
        ),
    }
    assert_eq!(
        runtime
            .fixed_operation(watchdog_native::runtime::FixedOperation::BoundSocketRead {
                daemon_pid: 432
            })
            .await
            .unwrap_err(),
        watchdog_native::runtime::RuntimeError::Denied
    );
    assert_eq!(
        runtime
            .fixed_operation(watchdog_native::runtime::FixedOperation::BoundSocketRead {
                daemon_pid: 0
            })
            .await
            .unwrap_err(),
        watchdog_native::runtime::RuntimeError::InvalidRequest
    );
    assert_eq!(
        runtime
            .fixed_operation(watchdog_native::runtime::FixedOperation::BoundSocketRead {
                daemon_pid: u32::MAX
            })
            .await
            .unwrap_err(),
        watchdog_native::runtime::RuntimeError::InvalidRequest
    );

    let verified = watchdog_native::runtime::VerifiedSocketPath::new(std::path::PathBuf::from(
        "/tmp/codex-daemon-431/0123456789abcdef",
    ))
    .unwrap();
    match runtime
        .fixed_operation(
            watchdog_native::runtime::FixedOperation::PublishBoundSocket {
                daemon_pid: 431,
                socket: verified.clone(),
            },
        )
        .await
    {
        Ok(output) => assert_ne!(output.code, Some(0)),
        Err(error) => assert_ne!(
            error,
            watchdog_native::runtime::RuntimeError::InvalidRequest
        ),
    }
    assert_eq!(
        runtime
            .fixed_operation(
                watchdog_native::runtime::FixedOperation::PublishBoundSocket {
                    daemon_pid: 432,
                    socket: verified,
                }
            )
            .await
            .unwrap_err(),
        watchdog_native::runtime::RuntimeError::Denied
    );

    drop(runtime);
    serving.await.unwrap().unwrap();
}
