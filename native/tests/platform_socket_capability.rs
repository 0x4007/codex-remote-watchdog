use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::{Builder, TempDir};
use tokio::net::UnixListener;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::Message;
#[cfg(target_os = "linux")]
use watchdog_native::helper::{run_scope, HelperRequest, HelperScope};
use watchdog_native::host::{
    profile_config_home, profile_socket, NativeRelease, NativeTarget, ReleasePin,
};
use watchdog_native::platform::broker::{BrokerRuntime, Supervisor};
use watchdog_native::platform::grant_for_fixture;
use watchdog_native::platform::ipc::FdChannel;
use watchdog_native::platform::launch::{
    bootstrap_worker, inherited_channel, prepare, run_confined,
};
#[cfg(target_os = "linux")]
use watchdog_native::platform::linux;
use watchdog_native::platform::transport::{Endpoints, Transport};
use watchdog_native::platform::PlatformRole;
#[cfg(target_os = "macos")]
use watchdog_native::rpc::RpcError;
use watchdog_native::rpc::{ClientInfo, InitializeResult};
#[cfg(target_os = "linux")]
use watchdog_native::runtime::Clock;
use watchdog_native::runtime::{RuntimeError, RuntimePort};
use watchdog_native::verb::HelperInvocation;
use watchdog_native::{ExecutionTarget, HostId, ProfileId};

fn fixture_lock() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn fixture_target() -> ExecutionTarget {
    #[cfg(target_os = "macos")]
    {
        ExecutionTarget::Remote(HostId::Mac)
    }
    #[cfg(target_os = "linux")]
    {
        ExecutionTarget::Remote(HostId::Vps)
    }
}

fn release(target: NativeTarget) -> NativeRelease {
    let root = PathBuf::from("/tmp/platform-socket-capability-release");
    NativeRelease {
        pin: ReleasePin::new("a".repeat(40), "b".repeat(64), target).unwrap(),
        controller: root.join("run-controller"),
        helper: root.join("run-helper"),
        root,
    }
}

struct HomeFixture {
    _temp: TempDir,
    path: PathBuf,
}

impl HomeFixture {
    fn new() -> Self {
        let temp = Builder::new()
            .prefix("wd-socket-home-")
            .tempdir_in("/tmp")
            .unwrap();
        Self {
            path: temp.path().join("home"),
            _temp: temp,
        }
    }
}

fn profile_socket_path(home: &Path, profile: ProfileId) -> PathBuf {
    profile_socket(home, profile)
}

fn ensure_socket_parent(home: &Path, profile: ProfileId) {
    fs::create_dir_all(profile_socket_path(home, profile).parent().unwrap()).unwrap();
}

fn write_pid_record(home: &Path, profile: ProfileId, pid: u32) -> PathBuf {
    let path = profile_config_home(home, profile)
        .join("app-server-daemon")
        .join("app-server.pid");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, serde_json::to_vec(&json!({"pid": pid})).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn socket_name() -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let counter = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    format!("{:016x}", nanos ^ counter)
}

fn distinct_directory_marker(pid: u32) -> u32 {
    let max = watchdog_native::platform::MAX_PLATFORM_PID;
    let mut candidate = if pid < max {
        pid + 1
    } else {
        pid.saturating_sub(1).max(1)
    };
    for _ in 0..64 {
        let path = PathBuf::from(format!("/tmp/codex-daemon-{candidate}"));
        if candidate != pid && fs::symlink_metadata(&path).is_err() {
            return candidate;
        }
        candidate = if candidate < max { candidate + 1 } else { 1 };
    }
    panic!("no distinct codex-daemon directory marker");
}

struct ExternalTarget {
    directory: PathBuf,
    path: PathBuf,
}

impl ExternalTarget {
    fn new(pid: u32) -> Self {
        let directory = PathBuf::from("/tmp").join(format!("codex-daemon-{pid}"));
        assert!(
            !directory.exists(),
            "refusing fixture path collision with existing {directory:?}"
        );
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join(socket_name());
        Self { directory, path }
    }

    fn bind(&self) -> UnixListener {
        UnixListener::bind(&self.path).unwrap()
    }

    fn link(&self, home: &Path, profile: ProfileId) {
        ensure_socket_parent(home, profile);
        symlink(&self.path, profile_socket_path(home, profile)).unwrap();
    }
}

impl Drop for ExternalTarget {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_dir(&self.directory);
    }
}

async fn initialize_ws(listener: UnixListener) {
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
        json!({"id":1,"result":{"codexHome":"/fixture/socket-capability"}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let initialized = ws.next().await.unwrap().unwrap();
    assert!(initialized.to_text().unwrap().contains("initialized"));
    let _ = ws.next().await;
}

async fn rpc_initialize(home: &Path, profile: ProfileId) -> Result<InitializeResult, RuntimeError> {
    let invocation = HelperInvocation::RefreshProfile { profile };
    let target = fixture_target();
    let grant = grant_for_fixture(
        home.to_path_buf(),
        target,
        PlatformRole::Helper,
        invocation,
        vec![home.to_path_buf()],
        Vec::new(),
    );
    assert!(grant.allows_rpc(profile));
    let supervisor = Supervisor::fixture(
        grant,
        release(target.native_target()),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let (broker_channel, worker_channel) = FdChannel::pair().unwrap();
    let serving = tokio::spawn(supervisor.serve(broker_channel));
    let mut runtime = BrokerRuntime::new(worker_channel);
    runtime.bootstrap("fixture".to_owned()).await.unwrap();
    let result = match runtime.rpc(profile).await {
        Ok(mut session) => {
            let initialized = session
                .initialize(ClientInfo {
                    name: "socket-capability-fixture".to_owned(),
                    version: "1".to_owned(),
                    title: None,
                })
                .await
                .map_err(|_| RuntimeError::Protocol);
            session.close().await;
            initialized
        }
        Err(error) => Err(error),
    };
    drop(runtime);
    serving.await.unwrap().unwrap();
    result
}

async fn broker_runtime(
    home: &Path,
    invocation: HelperInvocation,
) -> (
    BrokerRuntime,
    tokio::task::JoinHandle<Result<(), RuntimeError>>,
) {
    let target = fixture_target();
    let grant = grant_for_fixture(
        home.to_path_buf(),
        target,
        PlatformRole::Helper,
        invocation,
        vec![home.to_path_buf()],
        Vec::new(),
    );
    let supervisor = Supervisor::fixture(
        grant,
        release(target.native_target()),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let (broker_channel, worker_channel) = FdChannel::pair().unwrap();
    let serving = tokio::spawn(supervisor.serve(broker_channel));
    let mut runtime = BrokerRuntime::new(worker_channel);
    runtime.bootstrap("fixture".to_owned()).await.unwrap();
    (runtime, serving)
}

#[tokio::test]
async fn broker_socket_metadata_is_profile_only_and_fail_closed() {
    let _lock = fixture_lock();
    let home = HomeFixture::new();
    let (mut runtime, serving) = broker_runtime(&home.path, HelperInvocation::Inspect).await;

    assert_eq!(runtime.socket_state(ProfileId::Primary).await, Ok(false));
    assert_eq!(
        runtime.socket_state(ProfileId::Pavlovcik).await,
        Err(RuntimeError::Denied)
    );

    ensure_socket_parent(&home.path, ProfileId::Primary);
    let linked = profile_socket_path(&home.path, ProfileId::Primary);
    symlink("/tmp/codex-daemon-1/0000000000000000", &linked).unwrap();
    assert_eq!(runtime.socket_state(ProfileId::Primary).await, Ok(false));
    fs::remove_file(&linked).unwrap();
    fs::write(&linked, b"not a socket").unwrap();
    assert_eq!(runtime.socket_state(ProfileId::Primary).await, Ok(false));

    drop(runtime);
    serving.await.unwrap().unwrap();
}

#[tokio::test]
async fn inspect_metadata_succeeds_but_never_grants_rpc() {
    let _lock = fixture_lock();
    let home = HomeFixture::new();
    let pid = std::process::id();
    let external = ExternalTarget::new(pid);
    external.link(&home.path, ProfileId::Primary);
    write_pid_record(&home.path, ProfileId::Primary, pid);
    let _listener = external.bind();
    let (mut runtime, serving) = broker_runtime(&home.path, HelperInvocation::Inspect).await;

    assert_eq!(runtime.socket_state(ProfileId::Primary).await, Ok(true));
    let rpc_error = match runtime.rpc(ProfileId::Primary).await {
        Ok(_) => panic!("Inspect must not receive Rpc permission"),
        Err(error) => error,
    };
    assert_eq!(rpc_error, RuntimeError::Denied);

    drop(runtime);
    serving.await.unwrap().unwrap();
}

#[tokio::test]
async fn external_metadata_is_presence_only_for_a_valid_wrong_peer_record() {
    let _lock = fixture_lock();
    let home = HomeFixture::new();
    let pid = std::process::id();
    let directory_pid = distinct_directory_marker(pid);
    let external = ExternalTarget::new(directory_pid);
    external.link(&home.path, ProfileId::Primary);
    write_pid_record(&home.path, ProfileId::Primary, pid.saturating_add(1));
    let _listener = external.bind();
    let (mut runtime, serving) = broker_runtime(
        &home.path,
        HelperInvocation::RefreshProfile {
            profile: ProfileId::Primary,
        },
    )
    .await;

    assert_eq!(runtime.socket_state(ProfileId::Primary).await, Ok(true));
    let rpc_error = match runtime.rpc(ProfileId::Primary).await {
        Ok(_) => panic!("wrong peer record must not receive a descriptor"),
        Err(error) => error,
    };
    assert_eq!(rpc_error, RuntimeError::Denied);

    drop(runtime);
    serving.await.unwrap().unwrap();
}

#[tokio::test]
async fn external_metadata_refuses_unsafe_directory() {
    let _lock = fixture_lock();
    let home = HomeFixture::new();
    let pid = std::process::id();
    let external = ExternalTarget::new(distinct_directory_marker(pid));
    external.link(&home.path, ProfileId::Primary);
    write_pid_record(&home.path, ProfileId::Primary, pid);
    fs::set_permissions(&external.directory, fs::Permissions::from_mode(0o777)).unwrap();
    let _listener = external.bind();
    let (mut runtime, serving) = broker_runtime(&home.path, HelperInvocation::Inspect).await;
    assert_eq!(
        runtime.socket_state(ProfileId::Primary).await,
        Err(RuntimeError::Denied)
    );
    drop(runtime);
    serving.await.unwrap().unwrap();
}

fn assert_predecessor_would_refuse(home: &Path, profile: ProfileId) {
    let fixed = profile_socket_path(home, profile);
    let canonical = fs::canonicalize(&fixed).unwrap();
    let canonical_home = fs::canonicalize(home).unwrap();
    assert!(
        !canonical.starts_with(&canonical_home),
        "fixture must exercise the outside-home target refused by the predecessor"
    );
}

fn runtime_error_marker(error: RuntimeError) -> &'static str {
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

#[cfg(target_os = "linux")]
struct FixtureClock;

#[cfg(target_os = "linux")]
impl Clock for FixtureClock {
    fn wall_ms(&self) -> i64 {
        1_800_000_000_000
    }

    fn monotonic_ms(&self) -> u64 {
        0
    }
}

#[cfg(target_os = "linux")]
async fn probe_ws_fixture(listener: UnixListener, codex_home: String) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
    let initialize = ws.next().await.unwrap().unwrap();
    assert!(initialize.to_text().unwrap().contains("initialize"));
    ws.send(Message::Text(
        json!({"id":1,"result":{"codexHome":codex_home,"userAgent":"codex/1.2.3"}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let initialized = ws.next().await.unwrap().unwrap();
    assert!(initialized.to_text().unwrap().contains("initialized"));
    for (method, result) in [
        ("model/list", json!({"data":[],"nextCursor":null})),
        (
            "remoteControl/status/read",
            json!({"status":"connected","environmentId":"fixture"}),
        ),
        ("account/read", json!({"chatgpt":{"planType":"plus"}})),
        (
            "account/rateLimits/read",
            json!({"limitId":"codex","primary":{"usedPercent":0}}),
        ),
        ("thread/list", json!({"data":[]})),
    ] {
        let request: serde_json::Value =
            serde_json::from_str(&ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
        assert_eq!(request["method"], method);
        ws.send(Message::Text(
            json!({"id":request["id"],"result":result})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    }
    let _ = ws.next().await;
}

#[cfg(target_os = "linux")]
#[test]
fn confined_linux_socket_metadata_child() {
    let child_mode = std::env::args()
        .any(|argument| argument == "confined_linux_socket_metadata_child")
        && std::env::var_os("WATCHDOG_PLATFORM_WORKER").is_some();
    if !child_mode {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("child runtime");
    if linux::install_worker_seccomp().is_err() {
        println!("seccompInstalled=false");
        std::process::exit(70);
    }
    println!("seccompInstalled=true");
    runtime.block_on(async {
        println!("stage=started");
        let home = PathBuf::from(std::env::var("HOME").expect("child HOME"));
        let socket = profile_socket(&home, ProfileId::Primary);
        println!("directSocketVisible={}", fs::metadata(&socket).is_ok());

        let channel = match inherited_channel() {
            Ok(channel) => channel,
            Err(error) => {
                println!(
                    "mappedRuntimeError=inherited_{}",
                    runtime_error_marker(error)
                );
                return;
            }
        };
        let mut effects = BrokerRuntime::new(channel);
        let (_, target) =
            match bootstrap_worker(&mut effects, PlatformRole::Helper, &["probe".to_owned()]).await
            {
                Ok(identity) => identity,
                Err(error) => {
                    println!(
                        "mappedRuntimeError=bootstrap_{}",
                        runtime_error_marker(error)
                    );
                    return;
                }
            };
        let invocation = HelperInvocation::Probe;
        let scope = HelperScope::fixture(
            target,
            home,
            invocation.clone(),
            watchdog_native::verb::verb_needs(invocation.verb())
                .iter()
                .copied(),
        );
        let request = HelperRequest::new(invocation, None).unwrap();
        match run_scope(&scope, request, &mut effects, &FixtureClock).await {
            Ok(envelope) => println!(
                "helperEnvelope={}",
                serde_json::to_string(&envelope).unwrap()
            ),
            Err(_) => println!("helperEnvelope=error"),
        }
    });
    std::process::exit(0);
}

#[cfg(target_os = "linux")]
async fn run_confined_linux_probe_fixture(write_record: bool) {
    assert!(
        Path::new("/usr/bin/bwrap").is_file(),
        "actual Linux fixture requires rootless bwrap; an unavailable fixture is not a pass"
    );
    let _lock = fixture_lock();
    let home = HomeFixture::new();
    let pid = std::process::id();
    let external = ExternalTarget::new(distinct_directory_marker(pid));
    external.link(&home.path, ProfileId::Primary);
    if write_record {
        write_pid_record(&home.path, ProfileId::Primary, pid);
    }
    let listener = external.bind();
    let codex_home = home.path.join(".codex").to_string_lossy().into_owned();
    let server = tokio::spawn(async move {
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            probe_ws_fixture(listener, codex_home),
        )
        .await;
    });

    let target = fixture_target();
    let grant = grant_for_fixture(
        home.path.clone(),
        target,
        PlatformRole::Helper,
        HelperInvocation::Probe,
        vec![home.path.clone()],
        Vec::new(),
    );
    let supervisor = Supervisor::fixture(
        grant.clone(),
        release(target.native_target()),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let release_root = home._temp.path().join("release");
    fs::create_dir_all(&release_root).unwrap();
    let worker = std::env::current_exe().unwrap();
    let mut launch = prepare(
        &grant,
        &worker,
        &release_root,
        &release_root,
        &[
            "--exact".to_owned(),
            "confined_linux_socket_metadata_child".to_owned(),
            "--nocapture".to_owned(),
        ],
        None,
    )
    .unwrap();
    launch.set_fixture_deadline(Duration::from_secs(15));
    let output =
        match tokio::time::timeout(Duration::from_secs(20), run_confined(supervisor, launch)).await
        {
            Ok(Ok(output)) => output,
            Ok(Err(error)) => panic!("run_confined Err({error:?})"),
            Err(_) => panic!("run_confined timed out"),
        };
    let _ = server.await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    eprintln!("linux_confined_metadata_stdout={stdout}");
    eprintln!("linux_confined_metadata_stderr={stderr}");
    assert_eq!(output.code, Some(0), "child stderr={stderr}");
    assert!(stdout.contains("seccompInstalled=true"), "{stdout}");
    assert!(stdout.contains("directSocketVisible=false"), "{stdout}");
    let encoded = stdout
        .lines()
        .find_map(|line| line.strip_prefix("helperEnvelope="))
        .expect("helper envelope marker");
    let envelope: serde_json::Value = serde_json::from_str(encoded).unwrap();
    assert_eq!(envelope["op"], "probe");
    assert_eq!(envelope["ok"], true);
    assert_eq!(envelope["report"]["socketPresent"], true);
    assert_eq!(envelope["report"]["status"], "ok");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn confined_linux_metadata_hides_external_target_but_worker_probe_succeeds() {
    run_confined_linux_probe_fixture(true).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn confined_linux_missing_record_stays_present_and_probe_succeeds() {
    run_confined_linux_probe_fixture(false).await;
}

#[cfg(target_os = "macos")]
fn rpc_error_marker(error: RpcError) -> &'static str {
    match error {
        RpcError::ConnectTimeout => "connect_timeout",
        RpcError::HandshakeTimeout => "handshake_timeout",
        RpcError::ReadTimeout => "read_timeout",
        RpcError::WriteTimeout => "write_timeout",
        RpcError::Io(_) => "io",
        RpcError::WebSocket(_) => "websocket",
        RpcError::UpgradeStatus(_) => "upgrade_status",
        RpcError::Eof => "eof",
        RpcError::Framing => "framing",
        RpcError::Json(_) => "json",
        RpcError::Response { .. } => "response",
        RpcError::Closed => "closed",
        RpcError::MessageTooLarge => "message_too_large",
    }
}

#[cfg(target_os = "macos")]
#[test]
fn confined_mac_fd_ws_child() {
    let child_mode = std::env::args().any(|argument| argument == "confined_mac_fd_ws_child")
        && std::env::var_os("WATCHDOG_PLATFORM_WORKER").is_some();
    if !child_mode {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("child runtime");
    runtime.block_on(async {
        println!("stage=started");
        let home = PathBuf::from(std::env::var("HOME").expect("child HOME"));
        let socket = profile_socket(&home, ProfileId::Primary);
        let metadata_socket_present = fs::metadata(&socket).is_ok();
        println!("metadataSocketPresent={metadata_socket_present}");

        let channel = match inherited_channel() {
            Ok(channel) => channel,
            Err(error) => {
                println!(
                    "mappedRuntimeError=inherited_{}",
                    runtime_error_marker(error)
                );
                return;
            }
        };
        let mut effects = BrokerRuntime::new(channel);
        if let Err(error) =
            bootstrap_worker(&mut effects, PlatformRole::Helper, &["probe".to_owned()]).await
        {
            println!(
                "mappedRuntimeError=bootstrap_{}",
                runtime_error_marker(error)
            );
            return;
        }
        println!("requestSent=true");
        match effects.rpc(ProfileId::Primary).await {
            Ok(mut session) => {
                println!("serverConnected=true");
                println!("upgradeObserved=true");
                match session
                    .initialize(ClientInfo {
                        name: "socket-v19-fixture".to_owned(),
                        version: "1".to_owned(),
                        title: None,
                    })
                    .await
                {
                    Ok(result) => {
                        println!("initializeObserved=true");
                        println!("initializedObserved=true");
                        println!("mappedRuntimeError=none");
                        println!(
                            "codexHome={}",
                            result.codex_home.as_deref().unwrap_or("unknown")
                        );
                    }
                    Err(error) => {
                        println!("mappedRuntimeError={}", rpc_error_marker(error));
                    }
                }
                session.close().await;
            }
            Err(error) => {
                println!("mappedRuntimeError={}", runtime_error_marker(error));
            }
        }
    });
    std::process::exit(0);
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn confined_mac_fd_to_ws_initializes_under_real_seatbelt() {
    let _lock = fixture_lock();
    let home = HomeFixture::new();
    let pid = std::process::id();
    let external = ExternalTarget::new(distinct_directory_marker(pid));
    external.link(&home.path, ProfileId::Primary);
    write_pid_record(&home.path, ProfileId::Primary, pid);
    let listener = external.bind();
    assert_predecessor_would_refuse(&home.path, ProfileId::Primary);
    let server = tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(3), initialize_ws(listener)).await;
    });

    let target = fixture_target();
    let grant = grant_for_fixture(
        home.path.clone(),
        target,
        PlatformRole::Helper,
        HelperInvocation::Probe,
        vec![home.path.clone()],
        Vec::new(),
    );
    assert!(grant.allows_rpc(ProfileId::Primary));
    let supervisor = Supervisor::fixture(
        grant.clone(),
        release(target.native_target()),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let release_root = home._temp.path().join("release");
    fs::create_dir_all(&release_root).unwrap();
    let policy_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/macos");
    let worker = std::env::current_exe().unwrap();
    let mut launch = prepare(
        &grant,
        &worker,
        &release_root,
        &policy_root,
        &[
            "--exact".to_owned(),
            "confined_mac_fd_ws_child".to_owned(),
            "--nocapture".to_owned(),
        ],
        None,
    )
    .unwrap();
    launch.set_fixture_deadline(Duration::from_secs(5));
    let output =
        match tokio::time::timeout(Duration::from_secs(10), run_confined(supervisor, launch)).await
        {
            Ok(Ok(output)) => output,
            Ok(Err(error)) => panic!("run_confined Err({error:?})"),
            Err(_) => panic!("run_confined timed out"),
        };
    let _ = server.await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    eprintln!("confined_fd_ws_stdout={stdout}");
    eprintln!("confined_fd_ws_stderr={stderr}");
    assert_eq!(output.code, Some(0), "child stderr={stderr}");
    for marker in [
        "stage=started",
        "metadataSocketPresent=true",
        "requestSent=true",
        "serverConnected=true",
        "upgradeObserved=true",
        "initializeObserved=true",
        "initializedObserved=true",
        "mappedRuntimeError=none",
        "codexHome=/fixture/socket-capability",
    ] {
        assert!(
            stdout.contains(marker),
            "missing marker {marker}; stdout={stdout}"
        );
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn missing_pid_record_is_denied_on_macos() {
    let _lock = fixture_lock();
    let home = HomeFixture::new();
    let pid = std::process::id();
    let external = ExternalTarget::new(distinct_directory_marker(pid));
    external.link(&home.path, ProfileId::Primary);
    let _listener = external.bind();
    let (mut runtime, serving) = broker_runtime(&home.path, HelperInvocation::Inspect).await;
    assert_eq!(
        runtime.socket_state(ProfileId::Primary).await,
        Err(RuntimeError::Denied)
    );
    drop(runtime);
    serving.await.unwrap().unwrap();
}

#[tokio::test]
async fn direct_in_home_socket_still_initializes() {
    let _lock = fixture_lock();
    let home = HomeFixture::new();
    ensure_socket_parent(&home.path, ProfileId::Primary);
    let listener = UnixListener::bind(profile_socket_path(&home.path, ProfileId::Primary)).unwrap();
    let server = tokio::spawn(initialize_ws(listener));
    let initialized = rpc_initialize(&home.path, ProfileId::Primary)
        .await
        .unwrap();
    assert_eq!(
        initialized.codex_home.as_deref(),
        Some("/fixture/socket-capability")
    );
    server.await.unwrap();
}

#[tokio::test]
async fn in_home_symlink_still_initializes() {
    let _lock = fixture_lock();
    let home = HomeFixture::new();
    ensure_socket_parent(&home.path, ProfileId::Primary);
    let real = home
        .path
        .join(".codex/app-server-control/in-home-real.sock");
    let listener = UnixListener::bind(&real).unwrap();
    symlink(&real, profile_socket_path(&home.path, ProfileId::Primary)).unwrap();
    let server = tokio::spawn(initialize_ws(listener));
    let initialized = rpc_initialize(&home.path, ProfileId::Primary)
        .await
        .unwrap();
    assert_eq!(
        initialized.codex_home.as_deref(),
        Some("/fixture/socket-capability")
    );
    server.await.unwrap();
}

#[tokio::test]
async fn selected_outside_home_symlink_initializes_after_peer_and_record_checks() {
    let _lock = fixture_lock();
    let home = HomeFixture::new();
    let pid = std::process::id();
    let target = ExternalTarget::new(distinct_directory_marker(pid));
    target.link(&home.path, ProfileId::Primary);
    write_pid_record(&home.path, ProfileId::Primary, pid);
    let listener = target.bind();
    assert_predecessor_would_refuse(&home.path, ProfileId::Primary);
    let canonical_target = fs::canonicalize(&target.path).unwrap();
    assert_eq!(
        canonical_target,
        fs::canonicalize("/tmp")
            .unwrap()
            .join(target.directory.file_name().unwrap())
            .join(target.path.file_name().unwrap())
    );
    let server = tokio::spawn(initialize_ws(listener));
    let initialized = rpc_initialize(&home.path, ProfileId::Primary)
        .await
        .unwrap();
    assert_eq!(
        initialized.codex_home.as_deref(),
        Some("/fixture/socket-capability")
    );
    server.await.unwrap();
}

#[tokio::test]
async fn wrong_peer_pid_is_refused() {
    let _lock = fixture_lock();
    let home = HomeFixture::new();
    let peer_pid = std::process::id();
    let claimed_pid = peer_pid.checked_add(1).unwrap();
    let target = ExternalTarget::new(claimed_pid);
    target.link(&home.path, ProfileId::Primary);
    write_pid_record(&home.path, ProfileId::Primary, claimed_pid);
    let _listener = target.bind();
    let error = rpc_initialize(&home.path, ProfileId::Primary)
        .await
        .unwrap_err();
    assert_eq!(error, RuntimeError::Denied);
}

#[tokio::test]
async fn wrong_path_pid_against_the_pid_record_is_refused() {
    let _lock = fixture_lock();
    // The live peer is this test process; the selected record names another PID.
    // The numeric directory label is path syntax and does not supply identity.
    let home = HomeFixture::new();
    let path_pid = std::process::id();
    let record_pid = path_pid.checked_add(1).unwrap();
    let target = ExternalTarget::new(path_pid);
    target.link(&home.path, ProfileId::Primary);
    write_pid_record(&home.path, ProfileId::Primary, record_pid);
    let _listener = target.bind();
    let error = rpc_initialize(&home.path, ProfileId::Primary)
        .await
        .unwrap_err();
    assert_eq!(error, RuntimeError::Denied);
}

#[tokio::test]
async fn unexpected_external_symlink_target_is_refused() {
    let _lock = fixture_lock();
    let home = HomeFixture::new();
    let folder = Builder::new()
        .prefix("wd-socket-wrong-")
        .tempdir_in("/tmp")
        .unwrap();
    let wrong = folder.path().join(socket_name());
    let listener = UnixListener::bind(&wrong).unwrap();
    ensure_socket_parent(&home.path, ProfileId::Primary);
    symlink(&wrong, profile_socket_path(&home.path, ProfileId::Primary)).unwrap();
    write_pid_record(&home.path, ProfileId::Primary, std::process::id());
    let error = rpc_initialize(&home.path, ProfileId::Primary)
        .await
        .unwrap_err();
    assert_eq!(error, RuntimeError::Denied);
    drop(listener);
}

#[tokio::test]
async fn regular_file_at_the_fixed_socket_path_is_refused() {
    let _lock = fixture_lock();
    let home = HomeFixture::new();
    ensure_socket_parent(&home.path, ProfileId::Primary);
    fs::write(
        profile_socket_path(&home.path, ProfileId::Primary),
        b"not a socket",
    )
    .unwrap();
    let error = rpc_initialize(&home.path, ProfileId::Primary)
        .await
        .unwrap_err();
    assert_eq!(error, RuntimeError::InvalidRequest);
}

#[tokio::test]
async fn another_profiles_pid_record_does_not_authorize_the_selected_profile() {
    let _lock = fixture_lock();
    let home = HomeFixture::new();
    let pid = std::process::id();
    let target = ExternalTarget::new(pid);
    target.link(&home.path, ProfileId::Pavlovcik);
    write_pid_record(&home.path, ProfileId::Primary, pid);
    write_pid_record(&home.path, ProfileId::Pavlovcik, pid.saturating_add(1));
    let _listener = target.bind();
    let error = rpc_initialize(&home.path, ProfileId::Pavlovcik)
        .await
        .unwrap_err();
    assert_eq!(error, RuntimeError::Denied);
}

#[tokio::test]
async fn attacker_writable_target_directory_is_refused() {
    let _lock = fixture_lock();
    let home = HomeFixture::new();
    let pid = std::process::id();
    let target = ExternalTarget::new(pid);
    fs::set_permissions(&target.directory, fs::Permissions::from_mode(0o777)).unwrap();
    target.link(&home.path, ProfileId::Primary);
    write_pid_record(&home.path, ProfileId::Primary, pid);
    let _listener = target.bind();
    let error = rpc_initialize(&home.path, ProfileId::Primary)
        .await
        .unwrap_err();
    assert_eq!(error, RuntimeError::Denied);
}
