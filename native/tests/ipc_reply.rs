use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::Builder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use watchdog_native::host::{NativeRelease, NativeTarget, ReleasePin};
use watchdog_native::platform::broker::{
    recv_test_http_reply, recv_test_process_reply, send_test_http_reply, send_test_process_reply,
    BrokerRuntime, Supervisor,
};
use watchdog_native::platform::grant_for_fixture;
use watchdog_native::platform::ipc::{
    FdChannel, IpcError, MAX_FRAME_BYTES, MAX_SUPERVISOR_REPLY_FRAME_BYTES,
};
use watchdog_native::platform::launch::{
    bootstrap_worker, inherited_channel, prepare, run_confined,
};
use watchdog_native::platform::transport::{Endpoints, Transport};
use watchdog_native::platform::PlatformRole;
use watchdog_native::process::ProcessOutput;
use watchdog_native::runtime::{
    GatewayReadKind, HttpReply, NetworkRequest, RuntimePort, SafeHeader,
};
use watchdog_native::verb::HelperInvocation;
use watchdog_native::HostId;

fn platform_release() -> NativeRelease {
    let target = if cfg!(target_os = "macos") {
        NativeTarget::MacosArm64
    } else {
        NativeTarget::LinuxArm64
    };
    let root = std::path::Path::new("/tmp/ipc-reply-platform-fixture");
    NativeRelease {
        pin: ReleasePin::new("c".repeat(40), "d".repeat(64), target).unwrap(),
        controller: root.join("run-controller"),
        helper: root.join("run-helper"),
        root: root.to_path_buf(),
    }
}

fn release() -> NativeRelease {
    let root = std::path::Path::new("/tmp/ipc-reply-fixture");
    NativeRelease {
        pin: ReleasePin::new("a".repeat(40), "b".repeat(64), NativeTarget::LinuxArm64).unwrap(),
        controller: root.join("run-controller"),
        helper: root.join("run-helper"),
        root: root.to_path_buf(),
    }
}

async fn large_http_fixture(body: Vec<u8>) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0_u8; 4096];
        let _ = socket.read(&mut request).await;
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        socket.write_all(header.as_bytes()).await.unwrap();
        socket.write_all(&body).await.unwrap();
    });
    (address, server)
}

#[tokio::test]
async fn oversized_auth_status_reply_is_delivered_under_bounded_reply_limit() {
    let model = br#"{"id":"fixture-model","object":"model"}"#;
    let body = format!(
        "{{\"data\":[{}]}}",
        (0..3000)
            .map(|_| String::from_utf8_lossy(model))
            .collect::<Vec<_>>()
            .join(",")
    )
    .into_bytes();
    let body_json_bytes = serde_json::to_vec(&body).unwrap().len();
    assert!(
        body_json_bytes > MAX_FRAME_BYTES,
        "body JSON array must exceed the frame cap: {body_json_bytes} <= {MAX_FRAME_BYTES}"
    );

    let expected_body = body.clone();
    let (address, server) = large_http_fixture(body).await;
    let fixture = Builder::new()
        .prefix("wd-ipc-reply-")
        .tempdir_in("/tmp")
        .unwrap();
    let home: std::path::PathBuf = fixture.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let grant = grant_for_fixture(
        home.clone(),
        watchdog_native::ExecutionTarget::Remote(HostId::Vps),
        PlatformRole::Controller,
        HelperInvocation::Inspect,
        vec![home.clone()],
        Vec::new(),
    );
    let supervisor = Supervisor::fixture(
        grant,
        release(),
        Transport::new(Endpoints::fixture(format!("http://{address}"))).unwrap(),
    );
    let (broker_channel, worker_channel) = FdChannel::broker_pair().unwrap();
    let serving = tokio::spawn(supervisor.serve(broker_channel));
    let mut runtime = BrokerRuntime::new(worker_channel);
    runtime.bootstrap("fixture".to_owned()).await.unwrap();

    let client_result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        runtime.network(NetworkRequest::GatewayRead {
            kind: GatewayReadKind::AuthStatus,
        }),
    )
    .await
    .expect("client network call timed out");
    drop(runtime);
    let serving_result = tokio::time::timeout(std::time::Duration::from_secs(10), serving)
        .await
        .expect("supervisor serve timed out")
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), server)
        .await
        .expect("fixture HTTP server timed out")
        .unwrap();
    eprintln!(
        "ipc_reply body={} bodyJson={} maxFrame={} client={client_result:?} supervisor={serving_result:?}",
        expected_body.len(),
        body_json_bytes,
        MAX_FRAME_BYTES,
    );

    let reply = client_result.expect("large bounded reply must reach the worker");
    assert_eq!(reply.status, 200);
    assert!(
        reply.body == expected_body,
        "HTTP body bytes changed; received_len={} expected_len={}",
        reply.body.len(),
        expected_body.len()
    );
    assert!(!reply.truncated);
    assert_eq!(
        reply
            .headers
            .get(&SafeHeader::ContentType)
            .map(String::as_str),
        Some("application/json")
    );
    assert_eq!(serving_result, Ok(()));
}

fn small_send_buffer(stream: &UnixStream) -> i32 {
    let size: libc::c_int = 4096;
    let result = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            &size as *const _ as *const libc::c_void,
            std::mem::size_of_val(&size) as libc::socklen_t,
        )
    };
    assert_eq!(result, 0);
    let mut actual: libc::c_int = 0;
    let mut length = std::mem::size_of_val(&actual) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            &mut actual as *mut _ as *mut libc::c_void,
            &mut length,
        )
    };
    assert_eq!(result, 0);
    actual
}

#[test]
fn directional_request_and_reply_limits_are_exact_and_directional() {
    let (mut supervisor, mut worker) = FdChannel::broker_pair().unwrap();
    let exact_request = "r".repeat(MAX_FRAME_BYTES - 2);
    let expected_request = exact_request.clone();
    let reader = std::thread::spawn(move || supervisor.recv::<String>().unwrap().value);
    worker.send(&exact_request).unwrap();
    assert_eq!(reader.join().unwrap(), expected_request);
    let too_large_request = "r".repeat(MAX_FRAME_BYTES - 1);
    assert!(matches!(
        worker.send(&too_large_request),
        Err(IpcError::FrameTooLarge)
    ));

    let (mut supervisor, mut worker) = FdChannel::broker_pair().unwrap();
    let exact_reply = "s".repeat(MAX_SUPERVISOR_REPLY_FRAME_BYTES - 2);
    let expected_reply = exact_reply.clone();
    let reader = std::thread::spawn(move || worker.recv::<String>().unwrap().value);
    supervisor.send(&exact_reply).unwrap();
    assert_eq!(reader.join().unwrap(), expected_reply);
    let too_large_reply = "s".repeat(MAX_SUPERVISOR_REPLY_FRAME_BYTES - 1);
    assert!(matches!(
        supervisor.send(&too_large_reply),
        Err(IpcError::FrameTooLarge)
    ));
}

#[test]
fn typed_process_and_http_replies_preserve_bytes_and_flags() {
    let process = ProcessOutput {
        code: Some(0),
        timed_out: false,
        stdout: vec![255; 1024 * 1024],
        stderr: vec![255; 1024 * 1024],
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: 7,
    };
    let expected_process = process.clone();
    let (supervisor, worker) = FdChannel::broker_pair().unwrap();
    let reader = std::thread::spawn(move || recv_test_process_reply(worker).unwrap());
    send_test_process_reply(supervisor, 41, process).unwrap();
    let received = reader.join().unwrap();
    assert_eq!(received.code, expected_process.code);
    assert_eq!(received.timed_out, expected_process.timed_out);
    assert!(
        received.stdout == expected_process.stdout,
        "process stdout bytes changed; received_len={} expected_len={}",
        received.stdout.len(),
        expected_process.stdout.len()
    );
    assert!(
        received.stderr == expected_process.stderr,
        "process stderr bytes changed; received_len={} expected_len={}",
        received.stderr.len(),
        expected_process.stderr.len()
    );
    assert_eq!(received.stdout_truncated, expected_process.stdout_truncated);
    assert_eq!(received.stderr_truncated, expected_process.stderr_truncated);
    assert_eq!(received.duration_ms, expected_process.duration_ms);

    let http = HttpReply {
        status: 200,
        body: vec![255; 256 * 1024],
        headers: BTreeMap::from([(SafeHeader::ContentType, "application/json".to_owned())]),
        truncated: false,
    };
    let expected_http = http.clone();
    let (supervisor, worker) = FdChannel::broker_pair().unwrap();
    let reader = std::thread::spawn(move || recv_test_http_reply(worker).unwrap());
    send_test_http_reply(supervisor, 42, http).unwrap();
    let received = reader.join().unwrap();
    assert!(
        received == expected_http,
        "HTTP reply changed; received_body_len={} expected_body_len={}",
        received.body.len(),
        expected_http.body.len()
    );
}

#[test]
fn fragmented_header_and_large_concurrent_reader_preserve_payload() {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    let mut receiver = FdChannel::from_stream(reader);
    let body = br#"{"fragmented":true}"#;
    let mut frame = Vec::new();
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(body);
    let handle = std::thread::spawn(move || receiver.recv::<Value>().unwrap().value);
    for byte in frame {
        writer.write_all(&[byte]).unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(handle.join().unwrap()["fragmented"], true);

    let (sender, receiver) = UnixStream::pair().unwrap();
    let actual_send_buffer = small_send_buffer(&sender);
    let mut sender = FdChannel::from_stream(sender);
    let mut receiver = FdChannel::from_stream(receiver);
    let large = "x".repeat(200 * 1024);
    let expected = large.clone();
    let frame_bytes = serde_json::to_vec(&large).unwrap().len() + 4;
    assert!(
        frame_bytes > actual_send_buffer as usize,
        "frame {frame_bytes} must exceed measured SO_SNDBUF {actual_send_buffer}"
    );
    eprintln!("measured_so_sndbuf={actual_send_buffer} transferred_frame={frame_bytes}");
    let handle = std::thread::spawn(move || receiver.recv::<String>().unwrap().value);
    sender.send(&large).unwrap();
    assert_eq!(handle.join().unwrap(), expected);
}

#[test]
fn descriptor_is_transferred_once_with_cloexec_under_partial_send() {
    let (sender, receiver) = UnixStream::pair().unwrap();
    let actual_send_buffer = small_send_buffer(&sender);
    let mut sender = FdChannel::from_stream(sender);
    let mut receiver = FdChannel::from_stream(receiver);
    let file = tempfile::tempfile().unwrap();
    let body = "d".repeat(200 * 1024);
    let expected = body.clone();
    let frame_bytes = serde_json::to_vec(&body).unwrap().len() + 4;
    assert!(frame_bytes > actual_send_buffer as usize);
    eprintln!("measured_so_sndbuf_fd={actual_send_buffer} transferred_frame={frame_bytes}");
    let handle = std::thread::spawn(move || receiver.recv::<String>().unwrap());
    sender
        .send_with_descriptor(&body, Some(file.as_raw_fd()))
        .unwrap();
    let received = handle.join().unwrap();
    assert_eq!(received.value, expected);
    let descriptor = received.descriptor.expect("descriptor must transfer once");
    let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) };
    assert!(flags >= 0);
    assert_ne!(flags & libc::FD_CLOEXEC, 0);
}

#[test]
fn backpressure_child_worker() {
    let child_mode = std::env::args().any(|argument| argument == "backpressure_child_worker")
        && std::env::var_os("WATCHDOG_PLATFORM_WORKER").is_some();
    if !child_mode {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("child runtime");
    runtime.block_on(async {
        let channel = inherited_channel().expect("inherited FD3");
        let mut effects = BrokerRuntime::new(channel);
        bootstrap_worker(
            &mut effects,
            PlatformRole::Helper,
            &["gateway-pool-repair".to_owned()],
        )
        .await
        .expect("child bootstrap");
        effects
            .send_gateway_auth_status_without_receive()
            .await
            .expect("child request send");
        let home = PathBuf::from(std::env::var("HOME").expect("child HOME"));
        let marker_path = home.join(".codex/.watchdog-backpressure-request-sent");
        std::fs::write(marker_path, "request-sent\n").expect("child request-sent marker");
        std::thread::sleep(Duration::from_secs(30));
    });
}

#[tokio::test(flavor = "current_thread")]
async fn current_thread_backpressure_releases_and_cleans_stalled_child() {
    let body = vec![b'A'; 256 * 1024];
    let (address, server) = large_http_fixture(body).await;
    let fixture = Builder::new()
        .prefix("wd-ipc-backpressure-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    let target = if cfg!(target_os = "macos") {
        watchdog_native::ExecutionTarget::Remote(HostId::Mac)
    } else {
        watchdog_native::ExecutionTarget::Remote(HostId::Vps)
    };
    let grant = grant_for_fixture(
        home.clone(),
        target,
        PlatformRole::Helper,
        HelperInvocation::GatewayPoolRepair,
        vec![home.join(".codex")],
        vec![home.join(".codex")],
    );
    let supervisor = Supervisor::fixture(
        grant.clone(),
        platform_release(),
        Transport::new(Endpoints::fixture(format!("http://{address}"))).unwrap(),
    );
    let release_root = fixture.path().join("release");
    std::fs::create_dir_all(&release_root).unwrap();
    let policy_root = if cfg!(target_os = "macos") {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/macos")
    } else {
        release_root.clone()
    };
    let worker = std::env::current_exe().unwrap();
    let mut launch = prepare(
        &grant,
        &worker,
        &release_root,
        &policy_root,
        &[
            "--exact".to_owned(),
            "backpressure_child_worker".to_owned(),
            "--nocapture".to_owned(),
        ],
        None,
    )
    .unwrap();
    launch.set_fixture_deadline(Duration::from_millis(500));
    let marker_path = home.join(".codex/.watchdog-backpressure-request-sent");
    let heartbeat = Arc::new(AtomicUsize::new(0));
    let beat = {
        let heartbeat = heartbeat.clone();
        tokio::spawn(async move {
            loop {
                heartbeat.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
    };
    let started = std::time::Instant::now();
    let run = tokio::spawn(run_confined(supervisor, launch));
    let marker_seen = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if marker_path.is_file() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok();
    let result = tokio::time::timeout(Duration::from_secs(3), run)
        .await
        .expect("run_confined must settle under the test deadline")
        .unwrap();
    beat.abort();
    let elapsed = started.elapsed();
    let heartbeat_count = heartbeat.load(Ordering::SeqCst);
    eprintln!(
        "fixture_result=v18d_stalled_receiver_cleanup_ok marker=request-sent heartbeat={heartbeat_count} elapsed_ms={} broker_first_error={}",
        elapsed.as_millis(),
        result.is_err()
    );
    assert!(marker_seen, "child never wrote its request-sent marker");
    assert_eq!(
        std::fs::read_to_string(&marker_path).unwrap(),
        "request-sent\n"
    );
    assert!(heartbeat_count > 1, "current-thread heartbeat was starved");
    assert!(
        elapsed < Duration::from_secs(3),
        "fixture exceeded its external bound"
    );
    assert!(result.is_err(), "broker-first error must remain");
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

fn ordinary_network_requests() -> Vec<NetworkRequest> {
    use watchdog_native::notifications::{NotifyPriority, NotifyRequest};
    use watchdog_native::router::RepairStateFacts;
    use watchdog_native::runtime::SystemOneRequest;
    let mut requests = vec![
        NetworkRequest::Usage {
            profile: watchdog_native::ProfileId::Primary,
            access_token: "fixture-access".to_owned(),
            expected_sha256: "a".repeat(64),
        },
        NetworkRequest::LatestStableRelease,
        NetworkRequest::SystemOne {
            typed_request: SystemOneRequest {
                facts: RepairStateFacts {
                    host: "mac".to_owned(),
                    reason: "fixture".to_owned(),
                    relay_status: None,
                    daemon_credential_stale: None,
                    app_server_version: None,
                    codex_version: None,
                    daemon_log_tail: None,
                    pool_state: None,
                    recovery_attempts: 0,
                },
            },
        },
        NetworkRequest::Notify {
            request: NotifyRequest {
                issue_key: "fixture".to_owned(),
                title: "fixture".to_owned(),
                message: "fixture".to_owned(),
                priority: NotifyPriority::Default,
                tags: Vec::new(),
            },
        },
    ];
    requests.extend(
        [
            GatewayReadKind::Models,
            GatewayReadKind::AuthStatus,
            GatewayReadKind::AdminIdentity,
            GatewayReadKind::UpstreamHealth,
        ]
        .map(|kind| NetworkRequest::GatewayRead { kind }),
    );
    requests
}

async fn injected_http_response(
    request: NetworkRequest,
    body_len: usize,
    truncated: bool,
) -> Result<HttpReply, watchdog_native::runtime::RuntimeError> {
    let (mut supervisor, worker) = FdChannel::broker_pair().unwrap();
    supervisor.set_deadline(Duration::from_secs(10)).unwrap();
    let server = std::thread::spawn(move || {
        let request = supervisor.recv::<Value>().unwrap().value;
        let id = request["id"].as_u64().unwrap();
        let reply = HttpReply {
            status: 200,
            body: vec![b'0'; body_len],
            headers: BTreeMap::from([(
                SafeHeader::ContentType,
                "application/json; kind=admin-capacity; max-body-bytes=2097152".to_owned(),
            )]),
            truncated,
        };
        send_test_http_reply(supervisor, id, reply).unwrap();
    });
    let mut runtime = BrokerRuntime::new(worker);
    let result = tokio::time::timeout(Duration::from_secs(15), runtime.network(request)).await;
    drop(runtime);
    server.join().unwrap();
    result.expect("injected HTTP response bounded")
}

#[tokio::test]
async fn original_request_controls_http_body_allowance_and_flags_cannot_upgrade_it() {
    use watchdog_native::runtime::{
        RuntimeError, MAX_ADMIN_CAPACITY_BODY_BYTES, MAX_NETWORK_BODY_BYTES,
    };
    for request in ordinary_network_requests() {
        assert_eq!(request.max_reply_body_bytes(), MAX_NETWORK_BODY_BYTES);
        for truncated in [false, true] {
            assert_eq!(
                injected_http_response(request.clone(), MAX_NETWORK_BODY_BYTES + 1, truncated)
                    .await,
                Err(RuntimeError::Truncated)
            );
        }
    }
    let capacity = NetworkRequest::GatewayRead {
        kind: GatewayReadKind::AdminCapacity,
    };
    assert_eq!(
        capacity.max_reply_body_bytes(),
        MAX_ADMIN_CAPACITY_BODY_BYTES
    );
    let exact = injected_http_response(capacity.clone(), MAX_ADMIN_CAPACITY_BODY_BYTES, false)
        .await
        .unwrap();
    assert_eq!(exact.body.len(), MAX_ADMIN_CAPACITY_BODY_BYTES);
    assert!(!exact.truncated);
    for truncated in [false, true] {
        assert_eq!(
            injected_http_response(
                capacity.clone(),
                MAX_ADMIN_CAPACITY_BODY_BYTES + 1,
                truncated
            )
            .await,
            Err(RuntimeError::Truncated)
        );
    }
    eprintln!("capacity_decoder ordinary_kinds=8 oversized_denied=true capacity_exact=2097152 capacity_plus_one_denied=true reply_metadata_cannot_upgrade=true");
}

#[tokio::test]
async fn capacity_above_ordinary_limit_roundtrips_through_transport_supervisor_and_runtime() {
    use watchdog_native::runtime::{MAX_ADMIN_CAPACITY_BODY_BYTES, MAX_NETWORK_BODY_BYTES};
    let body = serde_json::to_vec(&serde_json::json!({"cache_state":"live","sources":[],"padding":"p".repeat(MAX_NETWORK_BODY_BYTES)})).unwrap();
    assert!(body.len() > MAX_NETWORK_BODY_BYTES && body.len() < MAX_ADMIN_CAPACITY_BODY_BYTES);
    let expected_body = body.clone();
    let (address, mut server) = large_http_fixture(body).await;
    let fixture = Builder::new()
        .prefix("wd-ipc-capacity-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let target = watchdog_native::ExecutionTarget::Remote(if cfg!(target_os = "macos") {
        HostId::Mac
    } else {
        HostId::Vps
    });
    let grant = grant_for_fixture(
        home.clone(),
        target,
        PlatformRole::Helper,
        HelperInvocation::GatewayPool,
        vec![home],
        Vec::new(),
    );
    let supervisor = Supervisor::fixture(
        grant,
        platform_release(),
        Transport::new(Endpoints::fixture(format!("http://{address}"))).unwrap(),
    );
    let (broker_channel, worker_channel) = FdChannel::broker_pair().unwrap();
    let mut serving = tokio::spawn(supervisor.serve(broker_channel));
    let mut runtime = BrokerRuntime::new(worker_channel);
    runtime.bootstrap("fixture".to_owned()).await.unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        runtime.network(NetworkRequest::GatewayRead {
            kind: GatewayReadKind::AdminCapacity,
        }),
    )
    .await;
    drop(runtime);
    let served = tokio::time::timeout(Duration::from_secs(10), &mut serving).await;
    let served = match served {
        Ok(result) => result.unwrap(),
        Err(_) => {
            serving.abort();
            let _ = serving.await;
            panic!("capacity supervisor did not settle")
        }
    };
    match tokio::time::timeout(Duration::from_secs(10), &mut server).await {
        Ok(result) => result.unwrap(),
        Err(_) => {
            server.abort();
            let _ = server.await;
            panic!("capacity HTTP server did not settle")
        }
    }
    let reply = result.expect("capacity network call bounded").unwrap();
    assert_eq!(reply.status, 200);
    assert!(
        reply.body == expected_body,
        "HTTP body bytes changed; received_len={} expected_len={}",
        reply.body.len(),
        expected_body.len()
    );
    assert!(!reply.truncated);
    assert_eq!(served, Ok(()));
    let rebound = TcpListener::bind(address)
        .await
        .expect("capacity listener released");
    drop(rebound);
    eprintln!("capacity_broker raw_body_bytes={} larger_than_old_limit=true roundtrip=true listener_released=true", reply.body.len());
}
