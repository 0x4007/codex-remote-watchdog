use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::{Builder, TempDir};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use watchdog_native::helper::{run_scope, HelperRequest, HelperScope};
use watchdog_native::host::{ExecutionTarget, HostId, NativeRelease, NativeTarget, ReleasePin};
use watchdog_native::platform::broker::{BrokerRuntime, Supervisor};
use watchdog_native::platform::grant_for_fixture;
use watchdog_native::platform::launch::{
    bootstrap_worker, inherited_channel, prepare, run_confined,
};
#[cfg(target_os = "linux")]
use watchdog_native::platform::linux;
use watchdog_native::platform::transport::{Endpoints, Transport};
use watchdog_native::platform::PlatformRole;
use watchdog_native::process::ProcessOutput;
use watchdog_native::runtime::{Clock, MAX_ADMIN_CAPACITY_BODY_BYTES};
use watchdog_native::verb::HelperInvocation;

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
    let root = PathBuf::from("/tmp/platform-gateway-health-release");
    NativeRelease {
        pin: ReleasePin::new("a".repeat(40), "b".repeat(64), target).unwrap(),
        controller: root.join("run-controller"),
        helper: root.join("run-helper"),
        root,
    }
}

fn upstream() -> &'static str {
    r#"{"auth":{"account_count":1,"accounts":[{"slot":1,"access_token_expired":false,"native_owner_codex_home":null}]}}"#
}

fn capacity() -> &'static str {
    r#"{"cache_state":"live","sources":[{"source":"codex","slot":1,"state":"available","account_cohort_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}"#
}

fn identities() -> &'static str {
    r#"{"data":[{"slot":1,"account_id_hash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","account_cohort_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}"#
}

fn padded_capacity(size: usize) -> String {
    let mut value: serde_json::Value = serde_json::from_str(capacity()).unwrap();
    value["padding"] = serde_json::Value::String(String::new());
    let empty = serde_json::to_string(&value).unwrap();
    assert!(empty.len() <= size);
    value["padding"] = serde_json::Value::String("p".repeat(size - empty.len()));
    let encoded = serde_json::to_string(&value).unwrap();
    assert_eq!(encoded.len(), size);
    encoded
}

async fn synthetic_gateway(
    listener: TcpListener,
    requests: Arc<Mutex<Vec<String>>>,
    capacity_body: String,
) {
    let routes = [
        ("/health/upstream", upstream()),
        ("/admin/providers/capacity", capacity_body.as_str()),
        ("/admin/providers/codex/overage-usage", identities()),
    ];
    for (path, body) in routes {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0_u8; 16 * 1024];
        let read = stream.read(&mut request).await.unwrap();
        let request = String::from_utf8_lossy(&request[..read]).into_owned();
        assert!(request.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
        if path != "/health/upstream" {
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("authorization: bearer fixture-admin"),
                "missing fabricated admin token in request: {request}"
            );
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        requests.lock().unwrap().push(path.to_owned());
    }
}

struct GatewayServer {
    task: JoinHandle<()>,
    requests: Arc<Mutex<Vec<String>>>,
}

impl GatewayServer {
    fn start(listener: TcpListener, capacity_body: String) -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        Self {
            task: tokio::spawn(synthetic_gateway(listener, requests.clone(), capacity_body)),
            requests,
        }
    }

    async fn finish(&mut self) -> Result<(), &'static str> {
        match tokio::time::timeout(Duration::from_secs(1), &mut self.task).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err("synthetic gateway task failed"),
            Err(_) => {
                self.task.abort();
                match tokio::time::timeout(Duration::from_secs(1), &mut self.task).await {
                    Ok(Err(error)) if error.is_cancelled() => Err("synthetic gateway timed out"),
                    _ => panic!("synthetic gateway cancellation did not settle"),
                }
            }
        }
    }
}

impl Drop for GatewayServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[test]
fn gateway_health_child() {
    let child_mode = std::env::args().any(|argument| argument == "gateway_health_child")
        && std::env::var_os("WATCHDOG_PLATFORM_WORKER").is_some();
    if !child_mode {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("child runtime");
    #[cfg(target_os = "linux")]
    {
        if linux::install_worker_seccomp().is_err() {
            println!("seccompInstalled=false");
            std::process::exit(70);
        }
        println!("seccompInstalled=true");
    }
    runtime.block_on(async {
        let home = PathBuf::from(std::env::var("HOME").expect("child HOME"));
        let direct_address = match fs::read_to_string(home.join(".codex/.direct-target"))
            .ok()
            .and_then(|value| value.trim().parse::<SocketAddr>().ok())
        {
            Some(address) if address.ip().is_loopback() && address.port() != 0 => address,
            _ => {
                println!("directGatewayAttempt=setup_failure");
                println!("directGatewayDenied=false");
                println!("directGatewayError=setup_failure");
                return;
            }
        };
        println!("directGatewayAttempt=attempted");
        match TcpStream::connect_timeout(&direct_address, Duration::from_millis(250)) {
            Ok(_) => {
                println!("directGatewayDenied=false");
                println!("directGatewayError=connected");
            }
            Err(error) => {
                let (denied, category) = match error.raw_os_error() {
                    Some(libc::EPERM | libc::EACCES) => (true, "permission_denied"),
                    Some(libc::ECONNREFUSED) => (false, "refused"),
                    Some(libc::ETIMEDOUT) => (false, "timeout"),
                    Some(libc::ENETUNREACH) => (false, "network_unreachable"),
                    _ => (false, "other"),
                };
                println!("directGatewayDenied={denied}");
                println!("directGatewayError={category}");
            }
        }

        let channel = match inherited_channel() {
            Ok(channel) => channel,
            Err(_) => {
                println!("childError=inherited");
                return;
            }
        };
        let mut broker = BrokerRuntime::new(channel);
        let (_, target) = match bootstrap_worker(
            &mut broker,
            PlatformRole::Helper,
            &["gateway-pool".to_owned()],
        )
        .await
        {
            Ok(identity) => identity,
            Err(_) => {
                println!("childError=bootstrap");
                return;
            }
        };
        let invocation = HelperInvocation::GatewayPool;
        let scope = HelperScope::fixture(
            target,
            home,
            invocation.clone(),
            watchdog_native::verb::verb_needs(invocation.verb())
                .iter()
                .copied(),
        );
        let request = HelperRequest::new(invocation, None).unwrap();
        match run_scope(&scope, request, &mut broker, &FixtureClock).await {
            Ok(envelope) => println!(
                "helperEnvelope={}",
                serde_json::to_string(&envelope).unwrap()
            ),
            Err(_) => println!("childError=helper"),
        }
    });
    std::process::exit(0);
}

struct FixtureClock;

impl Clock for FixtureClock {
    fn wall_ms(&self) -> i64 {
        1_900_000_000_000
    }

    fn monotonic_ms(&self) -> u64 {
        0
    }
}

#[test]
fn gateway_health_stalled_child() {
    if std::env::var_os("WATCHDOG_PLATFORM_WORKER").is_some() {
        println!("fixtureWorker=stalled");
        std::thread::sleep(Duration::from_secs(60));
    }
}

enum FixtureCase {
    Healthy,
    OversizedCapacity,
    MissingDirectTarget,
    StalledWorker,
}

struct FixtureRun {
    output: Result<ProcessOutput, String>,
    server_result: Result<(), &'static str>,
    requests: Vec<String>,
    address: SocketAddr,
}

async fn gateway_fixture(case: FixtureCase) -> FixtureRun {
    #[cfg(target_os = "linux")]
    assert!(
        Path::new("/usr/bin/bwrap").is_file(),
        "actual Linux fixture requires rootless bwrap"
    );
    let home_temp: TempDir = Builder::new()
        .prefix("wd-gateway-health-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = home_temp.path().join("home");
    let primary = home.join(".codex");
    fs::create_dir_all(&primary).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    if !matches!(case, FixtureCase::MissingDirectTarget) {
        fs::write(primary.join(".direct-target"), address.to_string()).unwrap();
    }
    let target = fixture_target();
    let grant = grant_for_fixture(
        home.clone(),
        target,
        PlatformRole::Helper,
        HelperInvocation::GatewayPool,
        vec![primary],
        Vec::new(),
    );
    let supervisor = Supervisor::fixture(
        grant.clone(),
        release(target.native_target()),
        Transport::new(Endpoints::fixture(format!("http://{address}"))).unwrap(),
    );
    let release_root = home_temp.path().join("release");
    fs::create_dir_all(&release_root).unwrap();
    let policy_root = if cfg!(target_os = "macos") {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/macos")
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
            if matches!(case, FixtureCase::StalledWorker) {
                "gateway_health_stalled_child".to_owned()
            } else {
                "gateway_health_child".to_owned()
            },
            "--nocapture".to_owned(),
        ],
        None,
    )
    .unwrap();
    launch.set_fixture_deadline(if matches!(case, FixtureCase::StalledWorker) {
        Duration::from_millis(250)
    } else {
        Duration::from_secs(15)
    });
    // Start only after fallible setup, and retain an abort guard during worker execution.
    let capacity_size =
        MAX_ADMIN_CAPACITY_BODY_BYTES + usize::from(matches!(case, FixtureCase::OversizedCapacity));
    let mut server = GatewayServer::start(listener, padded_capacity(capacity_size));
    let output =
        match tokio::time::timeout(Duration::from_secs(20), run_confined(supervisor, launch)).await
        {
            Ok(result) => result.map_err(|error| format!("run_confined Err({error:?})")),
            Err(_) => Err("run_confined timed out".to_owned()),
        };
    if let Ok(output) = &output {
        eprintln!(
            "gateway_health_stdout={}",
            String::from_utf8_lossy(&output.stdout)
        );
        eprintln!(
            "gateway_health_stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
    } else {
        eprintln!("gateway_health_worker={output:?}");
    }
    // Settle the listener before any assertions, including worker failures/timeouts.
    let server_result = server.finish().await;
    let requests = server.requests.lock().unwrap().clone();
    eprintln!("gateway_health_requests={requests:?}; server={server_result:?}");
    drop(server);
    // Independently check listener closure after the server task and its streams settle.
    let rebound = TcpListener::bind(address)
        .await
        .expect("fixture listener released");
    drop(rebound);
    FixtureRun {
        output,
        server_result,
        requests,
        address,
    }
}

#[tokio::test]
async fn confined_gateway_health_reads_through_broker_and_synthetic_loopback() {
    let fixture = gateway_fixture(FixtureCase::Healthy).await;
    let output = fixture.output.expect("confined worker result");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.timed_out && !output.stdout_truncated && !output.stderr_truncated);
    assert_eq!(output.code, Some(0), "child stderr={stderr}");
    #[cfg(target_os = "linux")]
    assert!(stdout.contains("seccompInstalled=true"), "{stdout}");
    for marker in [
        "directGatewayAttempt=attempted",
        "directGatewayDenied=true",
        "directGatewayError=permission_denied",
    ] {
        assert!(
            stdout.contains(marker),
            "missing marker {marker}; stdout={stdout}"
        );
    }
    let encoded = stdout
        .lines()
        .find_map(|line| line.strip_prefix("helperEnvelope="))
        .expect("helper envelope marker");
    let envelope: serde_json::Value = serde_json::from_str(encoded).unwrap();
    assert_eq!(envelope["op"], "gateway-pool");
    assert_eq!(envelope["ok"], true);
    assert_eq!(envelope["pool"]["state"], "ok");
    assert_eq!(envelope["pool"]["authHealth"]["state"], "ok");
    assert_eq!(fixture.server_result, Ok(()));
    assert_eq!(
        fixture.requests,
        [
            "/health/upstream",
            "/admin/providers/capacity",
            "/admin/providers/codex/overage-usage",
        ]
    );
    eprintln!(
        "gateway_health_endpoint={}; broker_requests=3; capacity_body_bytes=2097152; listener_released=true",
        fixture.address
    );
}

#[tokio::test]
async fn confined_gateway_setup_failure_is_not_confinement_and_releases_listener() {
    let fixture = gateway_fixture(FixtureCase::MissingDirectTarget).await;
    let output = fixture.output.expect("setup-failure child exits normally");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.code, Some(0));
    assert!(!output.timed_out);
    assert!(
        stdout.contains("directGatewayAttempt=setup_failure"),
        "{stdout}"
    );
    assert!(stdout.contains("directGatewayDenied=false"), "{stdout}");
    assert!(
        !stdout.contains("directGatewayAttempt=attempted"),
        "{stdout}"
    );
    assert!(!stdout.contains("directGatewayDenied=true"), "{stdout}");
    assert!(!stdout.contains("helperEnvelope="), "{stdout}");
    assert!(fixture.requests.is_empty());
    assert_eq!(fixture.server_result, Err("synthetic gateway timed out"));
    eprintln!("fixtureSetupFailure=rejected; broker_requests=0; listener_released=true");
}

#[tokio::test]
async fn confined_gateway_worker_deadline_reaps_worker_and_releases_listener() {
    let fixture = gateway_fixture(FixtureCase::StalledWorker).await;
    let output = fixture
        .output
        .expect("worker deadline returns bounded output");
    assert!(output.timed_out, "{output:?}");
    assert_ne!(output.code, Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("fixtureWorker=stalled"));
    assert!(fixture.requests.is_empty());
    assert_eq!(fixture.server_result, Err("synthetic gateway timed out"));
    eprintln!("fixtureWorkerTimeout=reaped; broker_requests=0; listener_released=true");
}

#[tokio::test]
async fn confined_gateway_capacity_above_budget_remains_unknown_with_same_three_reads() {
    let fixture = gateway_fixture(FixtureCase::OversizedCapacity).await;
    let output = fixture.output.expect("confined worker result");
    assert_eq!(output.code, Some(0));
    assert!(!output.timed_out && !output.stdout_truncated && !output.stderr_truncated);
    let stdout = String::from_utf8_lossy(&output.stdout);
    for marker in [
        "directGatewayAttempt=attempted",
        "directGatewayDenied=true",
        "directGatewayError=permission_denied",
    ] {
        assert!(
            stdout.contains(marker),
            "missing marker {marker}; stdout={stdout}"
        );
    }
    let encoded = stdout
        .lines()
        .find_map(|line| line.strip_prefix("helperEnvelope="))
        .expect("helper envelope marker");
    let envelope: serde_json::Value = serde_json::from_str(encoded).unwrap();
    assert_eq!(envelope["op"], "gateway-pool");
    assert_eq!(envelope["ok"], false);
    assert_eq!(envelope["pool"]["state"], "ok");
    assert_eq!(envelope["pool"]["authHealth"]["state"], "unknown");
    assert_eq!(fixture.server_result, Ok(()));
    assert_eq!(
        fixture.requests,
        [
            "/health/upstream",
            "/admin/providers/capacity",
            "/admin/providers/codex/overage-usage"
        ]
    );
    eprintln!("capacity_confined extra=1 health=unknown strict_ok=false broker_requests=3 listener_released=true");
}
