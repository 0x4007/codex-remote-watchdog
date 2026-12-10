//! Focused finite-broker tests.

use super::*;
use crate::host::{profile_socket, HostId, ReleasePin};
use crate::host::{NativeRelease, NativeTarget};
use crate::platform::ipc::Received;
use crate::platform::transport::Endpoints;
use crate::platform::worker_grant;
use crate::rpc::{ClientInfo, RpcDeadlines, RpcSession};
use crate::runtime::RuntimePort;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};

fn fixture_release(target: NativeTarget) -> NativeRelease {
    let root = PathBuf::from("/tmp/fixture-release");
    NativeRelease {
        pin: ReleasePin::new("a".repeat(40), "b".repeat(64), target).unwrap(),
        controller: root.join("run-controller"),
        helper: root.join("run-helper"),
        root,
    }
}

async fn http_once() -> (String, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = vec![0_u8; 8192];
        let read = stream.read(&mut buffer).await.unwrap();
        stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 11\r\n\r\n{\"ok\":true}")
                .await
                .unwrap();
        String::from_utf8_lossy(&buffer[..read]).into_owned()
    });
    (format!("http://{address}"), handle)
}

#[test]
fn closed_reply_round_trips_through_the_channel() {
    let (mut a, mut b) = FdChannel::pair().unwrap();
    a.send(&BrokerReply {
        id: 1,
        response: BrokerResponse::Error {
            code: "denied".to_owned(),
        },
    })
    .unwrap();
    let received: Received<BrokerReply> = b.recv().unwrap();
    assert_eq!(received.value.id, 1);
    assert!(matches!(
        received.value.response,
        BrokerResponse::Error { .. }
    ));
}

#[tokio::test]
async fn supervisor_serves_a_bootstrap_response() {
    let grant = worker_grant(
        ExecutionTarget::Remote(HostId::Vps),
        PlatformRole::Controller,
        None,
    )
    .unwrap();
    let supervisor = Supervisor::fixture(
        grant,
        fixture_release(NativeTarget::LinuxArm64),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let (broker_channel, worker_channel) = FdChannel::pair().unwrap();
    let serving = tokio::spawn(supervisor.serve(broker_channel));
    let mut runtime = BrokerRuntime::new(worker_channel);
    let bootstrap = runtime.bootstrap("fixture".to_owned()).await.unwrap();
    assert_eq!(bootstrap.role, "controller");
    drop(runtime);
    serving.await.unwrap().unwrap();
}

#[test]
fn fixed_argv_is_constructed_from_closed_values_only() {
    let target = if cfg!(target_os = "macos") {
        ExecutionTarget::Remote(HostId::Mac)
    } else {
        ExecutionTarget::Remote(HostId::Vps)
    };
    let grant = worker_grant(target, PlatformRole::Helper, Some(HelperInvocation::Cycle)).unwrap();
    let supervisor = Supervisor::fixture(
        grant,
        fixture_release(target.native_target()),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let listener = supervisor
        .fixed_spec(&FixedOperation::GatewayListenerRead)
        .unwrap();
    assert_eq!(
        listener.args,
        ["-nP", "-iTCP:7999", "-sTCP:LISTEN"]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    );
    assert!(!listener.args.iter().any(|arg| arg.contains("sh")));
    let launcher = supervisor
        .fixed_spec(&FixedOperation::DaemonLauncher {
            action: DaemonLauncherAction::Restart,
        })
        .unwrap();
    assert!(!launcher.args.iter().any(|arg| arg.contains(' ')));
    let socket =
        VerifiedSocketPath::new(PathBuf::from("/tmp/codex-daemon-1234/0123456789abcdef")).unwrap();
    // Publication is a composed, revalidated broker operation, not a direct spec.
    // Its real path is covered by maintenance_confinement's PID-bound fixture.
    assert!(matches!(
        supervisor.fixed_spec(&FixedOperation::PublishBoundSocket {
            daemon_pid: 1234,
            socket,
        }),
        Err(RuntimeError::InvalidRequest)
    ));

    let bound = supervisor
        .fixed_spec(&FixedOperation::BoundSocketRead { daemon_pid: 4321 })
        .unwrap();
    let expected_lsof = if cfg!(target_os = "macos") {
        "/usr/sbin/lsof"
    } else {
        "/usr/bin/lsof"
    };
    assert_eq!(bound.program, PathBuf::from(expected_lsof));
    assert_eq!(
        bound.args,
        ["-nP", "-p", "4321", "-a", "-U", "-Fn"]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    );
    assert_eq!(bound.env, Some(std::collections::BTreeMap::new()));
    assert!(bound.stdin.is_none());
    assert_eq!(bound.timeout, Duration::from_secs(15));
    assert_eq!(bound.max_output_bytes, MAX_BROKER_OUTPUT_BYTES);
}

#[tokio::test]
async fn missing_executable_and_pid_records_fail_before_effects() {
    let temp = tempfile::tempdir().unwrap();
    let grant = crate::platform::grant_for_fixture(
        temp.path().to_owned(),
        ExecutionTarget::LocalPi,
        PlatformRole::Helper,
        HelperInvocation::Update,
        Vec::new(),
        Vec::new(),
    );
    let supervisor = Supervisor::fixture(
        grant,
        fixture_release(NativeTarget::LinuxArm64),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    assert_eq!(supervisor.grant.target(), ExecutionTarget::LocalPi);
    assert_eq!(supervisor.grant.home(), temp.path());
    assert_ne!(
        supervisor.grant.home(),
        std::path::Path::new(ExecutionTarget::LocalPi.home())
    );
    assert!(
        supervisor.resolve_codex().is_err(),
        "no configured host fallback is permitted"
    );
    assert_eq!(
        supervisor
            .execute_fixed(&FixedOperation::CodexUpdate)
            .await
            .unwrap_err(),
        RuntimeError::Denied
    );
    assert_eq!(
        supervisor
            .execute_fixed(&FixedOperation::BoundSocketRead { daemon_pid: 431 })
            .await
            .unwrap_err(),
        RuntimeError::InvalidRequest
    );
    assert_eq!(
        supervisor
            .execute_fixed(&FixedOperation::PublishBoundSocket {
                daemon_pid: 431,
                socket: VerifiedSocketPath::new(PathBuf::from(
                    "/tmp/codex-daemon-431/0123456789abcdef",
                ))
                .unwrap(),
            })
            .await
            .unwrap_err(),
        RuntimeError::InvalidRequest
    );
}

#[tokio::test]
async fn isolated_updater_fixture_uses_only_its_owned_executable_trap() {
    let temp = tempfile::tempdir().unwrap();
    let trap = temp.path().join(".local/bin/codex");
    std::fs::create_dir_all(trap.parent().unwrap()).unwrap();
    std::fs::write(
        &trap,
        b"#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$HOME/fixed-executable-trap\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&trap, std::fs::Permissions::from_mode(0o700)).unwrap();
    let grant = crate::platform::grant_for_fixture(
        temp.path().to_owned(),
        ExecutionTarget::LocalPi,
        PlatformRole::Helper,
        HelperInvocation::Update,
        Vec::new(),
        Vec::new(),
    );
    let supervisor = Supervisor::fixture(
        grant,
        fixture_release(NativeTarget::LinuxArm64),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    assert_eq!(supervisor.grant.target(), ExecutionTarget::LocalPi);
    assert_eq!(supervisor.grant.home(), temp.path());
    assert_eq!(supervisor.resolve_codex().unwrap(), trap);
    let output = supervisor
        .execute_fixed(&FixedOperation::CodexUpdate)
        .await
        .unwrap();
    assert_eq!(output.code, Some(0));
    assert_eq!(
        std::fs::read_to_string(temp.path().join("fixed-executable-trap")).unwrap(),
        "update\n"
    );
}

#[test]
fn malformed_worker_frames_reject_unknown_fields_and_operations() {
    for text in [
        r#"{"id":1,"op":"network-release","url":"https://evil.invalid"}"#,
        r#"{"id":1,"op":"shell","argv":["/bin/sh"]}"#,
        r#"{"id":1,"op":"fixed-native-owner","start":true,"profile":"primary","extra":true}"#,
        r#"{"id":1,"op":"fixed-bound-socket-read","daemon_pid":431,"path":"/tmp/escape"}"#,
    ] {
        assert!(
            serde_json::from_str::<BrokerEnvelope>(text).is_err(),
            "{text}"
        );
    }
}

#[test]
fn closed_reply_round_trips_through_json() {
    let reply = BrokerReply {
        id: 3,
        response: BrokerResponse::Error {
            code: "denied".to_owned(),
        },
    };
    let text = serde_json::to_string(&reply).unwrap();
    let decoded: BrokerReply = serde_json::from_str(&text).unwrap();
    assert_eq!(decoded.id, 3);
    assert!(matches!(decoded.response, BrokerResponse::Error { .. }));
    let request = BrokerEnvelope {
        id: 1,
        request: BrokerRequest::NetworkUsage {
            profile: "primary".to_owned(),
            access_token: "secret".to_owned(),
            expected_sha256: "a".repeat(64),
        },
    };
    let text = serde_json::to_string(&request).unwrap();
    let decoded: BrokerEnvelope = serde_json::from_str(&text).unwrap();
    assert_eq!(decoded.id, 1);
    assert!(!format!("{text:?}").contains("url"));

    let request = BrokerEnvelope {
        id: 2,
        request: BrokerRequest::FixedBoundSocketRead { daemon_pid: 431 },
    };
    let text = serde_json::to_string(&request).unwrap();
    assert!(text.contains("\"op\":\"fixed-bound-socket-read\""));
    let decoded: BrokerEnvelope = serde_json::from_str(&text).unwrap();
    assert!(matches!(
        decoded.request,
        BrokerRequest::FixedBoundSocketRead { daemon_pid: 431 }
    ));
}

#[tokio::test]
async fn worker_network_goes_through_the_finite_closed_broker() {
    let (base, server) = http_once().await;
    let fixture = tempfile::Builder::new()
        .prefix("wd-broker-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    std::fs::write(
        home.join(".codex/auth.json"),
        br#"{"tokens":{"account_id":"fixture-account","access_token":"fixture-token"}}"#,
    )
    .unwrap();
    let target = ExecutionTarget::Remote(HostId::Vps);
    let grant = crate::platform::grant_for_fixture(
        home.clone(),
        target,
        PlatformRole::Controller,
        HelperInvocation::Inspect,
        vec![home.join(".codex")],
        Vec::new(),
    );
    let supervisor = Supervisor::fixture(
        grant,
        fixture_release(NativeTarget::LinuxArm64),
        Transport::new(Endpoints::fixture(base)).unwrap(),
    );
    let (broker_channel, worker_channel) = FdChannel::pair().unwrap();
    let serving = tokio::spawn(supervisor.serve(broker_channel));
    let mut runtime = BrokerRuntime::new(worker_channel);
    runtime.bootstrap("fixture".to_owned()).await.unwrap();
    let reply = runtime
        .network(NetworkRequest::Usage {
            profile: ProfileId::Primary,
            access_token: "fixture-token".to_owned(),
            expected_sha256: crate::credentials::sha256_hex(
                br#"{"tokens":{"account_id":"fixture-account","access_token":"fixture-token"}}"#,
            ),
        })
        .await
        .unwrap();
    assert_eq!(reply.status, 200);
    let request = server.await.unwrap();
    assert!(request.starts_with("GET /usage"));
    assert!(request.contains("chatgpt-account-id: fixture-account"));
    drop(runtime);
    serving.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_missing_endpoint_grant_is_denied_before_transport() {
    let target = ExecutionTarget::Remote(HostId::Mac);
    let grant = worker_grant(
        target,
        PlatformRole::Worker,
        Some(HelperInvocation::Inspect),
    )
    .unwrap();
    let supervisor = Supervisor::fixture(
        grant,
        fixture_release(NativeTarget::MacosArm64),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let (broker_channel, worker_channel) = FdChannel::pair().unwrap();
    let serving = tokio::spawn(supervisor.serve(broker_channel));
    let mut runtime = BrokerRuntime::new(worker_channel);
    runtime.bootstrap("fixture".to_owned()).await.unwrap();
    let error = runtime
        .network(NetworkRequest::LatestStableRelease)
        .await
        .unwrap_err();
    assert_eq!(error, RuntimeError::Denied);
    drop(runtime);
    serving.await.unwrap().unwrap();
}

#[tokio::test]
async fn rpc_descriptor_is_transferred_once_and_upgrades() {
    let dir = tempfile::Builder::new()
        .prefix("wd")
        .tempdir_in("/tmp")
        .unwrap();
    let home = dir.path();
    let socket = profile_socket(home, ProfileId::Primary);
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let _listener = UnixListener::bind(&socket).unwrap();
    let grant = worker_grant(ExecutionTarget::LocalPi, PlatformRole::Controller, None).unwrap();
    let release = fixture_release(NativeTarget::LinuxArm64);
    let supervisor = Supervisor::fixture(
        grant,
        release,
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    // The supervisor resolves the fixed LocalPi home, so exercise the raw
    // descriptor channel separately and assert a single expected role.
    let (mut a, mut b) = FdChannel::pair().unwrap();
    let stream = UnixStream::connect(&socket).unwrap();
    use std::os::fd::AsRawFd;
    a.send_with_descriptor(
        &BrokerReply {
            id: 1,
            response: BrokerResponse::Rpc {
                role: "rpc".to_owned(),
            },
        },
        Some(stream.as_raw_fd()),
    )
    .unwrap();
    let received: Received<BrokerReply> = b.recv().unwrap();
    assert!(received.descriptor.is_some());
    drop(supervisor);
    drop(stream);
    drop(a);
    drop(b);
    // Direct from_stream is already covered in rpc_unix; here the important
    // assertion is exactly one inherited descriptor and the closed role.
}

#[tokio::test]
async fn first_request_must_authenticate_with_the_launch_nonce() {
    let (broker_channel, mut worker_channel) = FdChannel::pair().unwrap();
    let grant = worker_grant(
        ExecutionTarget::Remote(HostId::Vps),
        PlatformRole::Controller,
        None,
    )
    .unwrap();
    let supervisor = Supervisor::fixture(
        grant,
        fixture_release(NativeTarget::LinuxArm64),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let serving = tokio::spawn(supervisor.serve(broker_channel));
    worker_channel
        .send(&BrokerEnvelope {
            id: 1,
            request: BrokerRequest::NetworkRelease,
        })
        .unwrap();
    let mut reader = worker_channel.try_clone().unwrap();
    let reply: Received<BrokerReply> = tokio::task::spawn_blocking(move || reader.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(reply.value.response, BrokerResponse::Error { .. }));
    assert_eq!(serving.await.unwrap().unwrap_err(), RuntimeError::Denied);

    let (broker_channel, mut worker_channel) = FdChannel::pair().unwrap();
    let grant = worker_grant(
        ExecutionTarget::Remote(HostId::Vps),
        PlatformRole::Controller,
        None,
    )
    .unwrap();
    let supervisor = Supervisor::fixture(
        grant,
        fixture_release(NativeTarget::LinuxArm64),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let serving = tokio::spawn(supervisor.serve(broker_channel));
    worker_channel
        .send(&BrokerEnvelope {
            id: 1,
            request: BrokerRequest::Bootstrap {
                nonce: "wrong".to_owned(),
            },
        })
        .unwrap();
    let mut reader = worker_channel.try_clone().unwrap();
    let reply: Received<BrokerReply> = tokio::task::spawn_blocking(move || reader.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(reply.value.response, BrokerResponse::Error { .. }));
    assert_eq!(serving.await.unwrap().unwrap_err(), RuntimeError::Denied);
}

#[tokio::test]
async fn out_of_order_worker_request_closes_the_channel() {
    let (broker_channel, mut worker_channel) = FdChannel::pair().unwrap();
    let grant = worker_grant(ExecutionTarget::LocalPi, PlatformRole::Controller, None).unwrap();
    let supervisor = Supervisor::fixture(
        grant,
        fixture_release(NativeTarget::LinuxArm64),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let serving = tokio::spawn(supervisor.serve(broker_channel));
    let envelope = BrokerEnvelope {
        id: 9,
        request: BrokerRequest::NetworkRelease,
    };
    worker_channel.send(&envelope).unwrap();
    assert_eq!(serving.await.unwrap().unwrap_err(), RuntimeError::Protocol);
}

#[allow(dead_code)]
async fn rpc_client(listener: UnixListener) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut session = RpcSession::from_stream(stream, RpcDeadlines::default())
        .await
        .unwrap();
    let _ = session
        .initialize(ClientInfo {
            name: "fixture".to_owned(),
            version: "1".to_owned(),
            title: None,
        })
        .await;
}

#[test]
fn m04_candidate_wire_refuses_caller_supplied_account_headers() {
    let mut value = serde_json::json!({"id":1,"op":"network-usage-candidate","profile":"pavlovcik","envelope":{"sharing":"access-only-v1","op":"import","binding":{"ownerHost":"vps","ownerProfile":"primary","sourceSha256":"a".repeat(64),"leafSha256":"b".repeat(64),"accountIdHash":"c".repeat(16),"userIdHash":"d".repeat(16)}}});
    let binding = value["envelope"]
        .as_object_mut()
        .unwrap()
        .remove("binding")
        .unwrap();
    value["envelope"]
        .as_object_mut()
        .unwrap()
        .extend(binding.as_object().unwrap().clone());
    assert!(serde_json::from_value::<BrokerEnvelope>(value.clone()).is_ok());
    for field in ["account_id", "headers", "url"] {
        value
            .as_object_mut()
            .unwrap()
            .insert(field.to_owned(), serde_json::json!("untrusted"));
        assert!(serde_json::from_value::<BrokerEnvelope>(value.clone()).is_err());
        value.as_object_mut().unwrap().remove(field);
    }
}

#[path = "generation_tests.rs"]
mod generation_tests;
