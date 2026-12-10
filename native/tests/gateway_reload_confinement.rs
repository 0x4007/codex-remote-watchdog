#![cfg(target_os = "macos")]
//! Complete GatewayReload under its production-derived Seatbelt/broker grant.

use serde_json::{json, Value};
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use watchdog_native::gateway::{GATEWAY_JOB_UID, GATEWAY_PLIST_PATH};
use watchdog_native::helper::{run_scope, HelperRequest, HelperScope};
use watchdog_native::host::{
    host_config, state_root, ExecutionTarget, HostId, NativeRelease, ReleasePin,
};
use watchdog_native::platform::broker::{
    BrokerRuntime, FixedFixturePhase, FixedFixtureStep, Supervisor,
};
use watchdog_native::platform::launch::{
    bootstrap_worker, inherited_channel, prepare, run_confined,
};
use watchdog_native::platform::transport::{Endpoints, Transport};
use watchdog_native::platform::{grant_for_fixture, worker_grant, EndpointKind, PlatformRole};
use watchdog_native::process::ProcessOutput;
use watchdog_native::runtime::{
    Clock, FixedOperation, GatewayReadKind, NetworkRequest, RuntimeError, RuntimePort,
};
use watchdog_native::verb::{HelperInvocation, VerbNeed};

const NOW: i64 = 1_800_000_000_000;
const PLIST_RELATIVE: &str = "Library/LaunchAgents/com.ubiquity.ai.local.plist";
const ARGS: &[&str] = &["fixture-gateway", "--host", "0.0.0.0"];
struct FixtureClock;
impl Clock for FixtureClock {
    fn wall_ms(&self) -> i64 {
        NOW
    }
    fn monotonic_ms(&self) -> u64 {
        0
    }
}

#[test]
fn gateway_reload_child() {
    if std::env::var_os("WATCHDOG_PLATFORM_WORKER").is_none() {
        return;
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        println!("stage=started");
        let home = PathBuf::from(std::env::var("HOME").unwrap());
        let info: Value =
            serde_json::from_slice(&fs::read(state_root(&home).join("fixture.json")).unwrap())
                .unwrap();
        let address: SocketAddr = info["address"].as_str().unwrap().parse().unwrap();
        let error = TcpStream::connect_timeout(&address, Duration::from_millis(250)).unwrap_err();
        assert!(matches!(
            error.raw_os_error(),
            Some(libc::EPERM | libc::EACCES)
        ));
        println!("directNetwork=denied");
        assert!(fs::read(home.join("Library/LaunchAgents/untrusted.plist")).is_err());
        assert!(fs::write(home.join(".codex/auth.json"), b"forbidden").is_err());
        println!("adjacentLibrary=denied credentialWrite=denied");
        println!(
            "plistReadable={}",
            fs::read(home.join(PLIST_RELATIVE)).is_ok()
        );
        let mut broker = BrokerRuntime::new(inherited_channel().unwrap());
        bootstrap_worker(
            &mut broker,
            PlatformRole::Helper,
            &[info["verb"].as_str().unwrap().to_owned()],
        )
        .await
        .unwrap();
        println!("bootstrap=verified");
        if info["cycle"] == true {
            println!(
                "cyclePlistReadable={}",
                fs::read(home.join(PLIST_RELATIVE)).is_ok()
            );
            return;
        }
        for kind in [
            GatewayReadKind::Models,
            GatewayReadKind::AdminIdentity,
            GatewayReadKind::AdminCapacity,
            GatewayReadKind::UpstreamHealth,
        ] {
            assert_eq!(
                broker
                    .network(NetworkRequest::GatewayRead { kind })
                    .await
                    .unwrap_err(),
                RuntimeError::Denied
            );
        }
        println!("otherGatewayReads=denied");
        let allowed: Vec<VerbNeed> = serde_json::from_value(info["needs"].clone()).unwrap();
        assert!(HelperScope::fixture_gateway_reload(
            host_config(HostId::Mac).home,
            allowed.iter().copied()
        )
        .is_err());
        let ordinary = HelperScope::fixture(
            ExecutionTarget::Remote(HostId::Mac),
            &home,
            HelperInvocation::GatewayReload,
            allowed.iter().copied(),
        );
        let evaluation =
            watchdog_native::helper::host_gateway_evaluation(&ordinary, &mut broker).await;
        assert_eq!(
            evaluation.status,
            watchdog_native::gateway::GatewayStatus::NotApplicable
        );
        println!("ordinaryFixtureMapping=off");
        let scope = HelperScope::fixture_gateway_reload(&home, allowed).unwrap();
        let request = HelperRequest::new(HelperInvocation::GatewayReload, None).unwrap();
        let result = run_scope(&scope, request.clone(), &mut broker, &FixtureClock)
            .await
            .unwrap();
        println!("helperEnvelope={}", serde_json::to_string(&result).unwrap());
        if info["repeat"] == true {
            let result = run_scope(&scope, request, &mut broker, &FixtureClock)
                .await
                .unwrap();
            println!("repeatEnvelope={}", serde_json::to_string(&result).unwrap());
        }
    });
    std::process::exit(0);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Success,
    ReloadFailure,
    Changed,
    EndpointRemoved,
    PlistRootRemoved,
    PlistRuleRemoved,
    StateRootRemoved,
    StateRuleRemoved,
    WritablePlist,
    SymlinkPlist,
    CycleRead,
    CycleRuleRemoved,
}

fn process(code: i32, stdout: String) -> ProcessOutput {
    ProcessOutput {
        code: Some(code),
        timed_out: false,
        stdout: stdout.into_bytes(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: 1,
    }
}
fn step(
    operation: FixedOperation,
    phase: FixedFixturePhase,
    code: i32,
    text: String,
) -> FixedFixtureStep {
    FixedFixtureStep {
        operation,
        phase,
        output: process(code, text),
    }
}
fn job(current: bool, changed: bool) -> String {
    let host = if current {
        "0.0.0.0"
    } else if changed {
        "127.0.0.2"
    } else {
        "127.0.0.1"
    };
    format!("gui/501/com.ubiquity.ai.local = {{\npath = {GATEWAY_PLIST_PATH}\nstate = exited\nlast exit code = 1\narguments = {{\nfixture-gateway\n--host\n{host}\n}}\n}}\n")
}
fn script(case: Case) -> Vec<FixedFixtureStep> {
    use FixedFixturePhase::*;
    use FixedOperation::*;
    let mut steps = vec![
        step(GatewayListenerRead, Main, 1, String::new()),
        step(GatewayJobRead, Main, 0, job(false, false)),
        step(GatewayListenerRead, Main, 1, String::new()),
        step(GatewayJobRead, Main, 0, job(false, case == Case::Changed)),
        step(MacGatewayDefinitionReload, GatewayBootout, 0, String::new()),
        step(
            MacGatewayDefinitionReload,
            GatewayBootstrap,
            if case == Case::ReloadFailure { 1 } else { 0 },
            String::new(),
        ),
    ];
    if case == Case::ReloadFailure {
        steps.push(step(GatewayListenerRead, Main, 1, String::new()));
        steps.push(step(GatewayJobRead, Main, 0, job(false, false)));
    } else {
        steps.extend([
            step(
                MacGatewayDefinitionReload,
                GatewayVerify,
                0,
                job(true, false),
            ),
            step(GatewayJobRead, Main, 0, job(true, false)),
            step(
                GatewayListenerRead,
                Main,
                0,
                "bun 123 nv 10u IPv4 0x1 0t0 TCP *:7999 (LISTEN)\n".to_owned(),
            ),
        ]);
    }
    steps
}

async fn http_server(
    listener: TcpListener,
    complete_third: bool,
    requests: Arc<Mutex<Vec<String>>>,
    mut stop: tokio::sync::oneshot::Receiver<()>,
) {
    loop {
        let (mut stream, _) = tokio::select! {
            accept = listener.accept() => accept.unwrap(),
            _ = &mut stop => return,
        };
        let mut bytes = Vec::new();
        loop {
            let mut chunk = [0; 1024];
            let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            if read == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..read]);
            assert!(bytes.len() <= 8192);
            if bytes.windows(4).any(|part| part == b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("GET /v1/models HTTP/1.1\r\n"), "{text}");
        assert!(!text.to_ascii_lowercase().contains("authorization:"));
        let count = {
            let mut seen = requests.lock().unwrap();
            seen.push(text);
            seen.len()
        };
        let reply = if count == 3 && complete_third {
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
        } else {
            // Headers succeed; the deliberately incomplete body yields a real
            // transport error without allowing a completed HTTP health reply.
            "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n{"
        };
        stream.write_all(reply.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
    }
}

async fn confined(case: Case) {
    assert_eq!(
        unsafe { libc::geteuid() },
        GATEWAY_JOB_UID,
        "requires actual Mac uid501"
    );
    let fixture = tempfile::Builder::new().prefix("g5").tempdir().unwrap();
    let home = fixture.path().join("h");
    let state = state_root(&home);
    let plist = home.join(PLIST_RELATIVE);
    fs::create_dir_all(plist.parent().unwrap()).unwrap();
    fs::create_dir_all(home.join(".codex")).unwrap();
    fs::create_dir_all(&state).unwrap();
    fs::write(home.join(".codex/config.toml"),
        "model_provider = \"uos\"\n[model_providers.uos]\nbase_url = \"http://127.0.0.1:7999/v1\"\n").unwrap();
    fs::write(
        home.join(".codex/auth.json"),
        b"synthetic credential canary",
    )
    .unwrap();
    fs::write(
        plist.parent().unwrap().join("untrusted.plist"),
        b"adjacent canary",
    )
    .unwrap();
    let xml = format!(
        "<plist><dict><key>ProgramArguments</key><array>{}</array></dict></plist>",
        ARGS.iter()
            .map(|arg| format!("<string>{arg}</string>"))
            .collect::<String>()
    );
    fs::write(&plist, xml).unwrap();
    fs::set_permissions(
        &plist,
        fs::Permissions::from_mode(if case == Case::WritablePlist {
            0o666
        } else {
            0o600
        }),
    )
    .unwrap();
    if case == Case::SymlinkPlist {
        let actual = plist.with_extension("real");
        fs::rename(&plist, &actual).unwrap();
        std::os::unix::fs::symlink(actual, &plist).unwrap();
    }
    let target = ExecutionTarget::Remote(HostId::Mac);
    let cycle = matches!(case, Case::CycleRead | Case::CycleRuleRemoved);
    let invocation = if cycle {
        HelperInvocation::Cycle
    } else {
        HelperInvocation::GatewayReload
    };
    let production = worker_grant(target, PlatformRole::Helper, Some(invocation.clone())).unwrap();
    let remap = |path: &Path| home.join(path.strip_prefix(production.home()).unwrap());
    let mut reads: Vec<_> = production
        .read_roots()
        .iter()
        .map(|path| remap(path))
        .collect();
    let mut writes: Vec<_> = production
        .write_roots()
        .iter()
        .map(|path| remap(path))
        .collect();
    if case == Case::PlistRootRemoved {
        let before = reads.len();
        reads.retain(|path| path != &plist);
        assert_eq!(before - reads.len(), 1);
    }
    if case == Case::StateRootRemoved {
        assert_eq!(writes.len(), 1);
        assert_eq!(writes.pop(), Some(state.clone()));
    }
    let mut grant = grant_for_fixture(
        home.clone(),
        target,
        PlatformRole::Helper,
        invocation.clone(),
        reads,
        writes,
    );
    assert_eq!(grant.needs(), production.needs());
    assert_eq!(grant.fixed_operations(), production.fixed_operations());
    assert_eq!(grant.rpc_profiles(), production.rpc_profiles());
    assert_eq!(grant.metadata_profiles(), production.metadata_profiles());
    assert_eq!(grant.endpoints(), production.endpoints());
    if case == Case::EndpointRemoved {
        assert!(grant.remove_endpoint_for_fixture(EndpointKind::GatewayRead));
        assert!(!grant.remove_endpoint_for_fixture(EndpointKind::GatewayRead));
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    fs::write(
        state.join("fixture.json"),
        serde_json::to_vec(&json!({
            "address":address.to_string(), "repeat":case==Case::ReloadFailure,
            "needs":production.needs(), "verb":invocation.verb().as_str(), "cycle":cycle
        }))
        .unwrap(),
    )
    .unwrap();
    let release_root = fixture.path().join("release");
    fs::create_dir_all(&release_root).unwrap();
    let release = NativeRelease {
        pin: ReleasePin::new("a".repeat(40), "b".repeat(64), target.native_target()).unwrap(),
        root: release_root.clone(),
        controller: release_root.join("run-controller"),
        helper: release_root.join("run-helper"),
    };
    let (supervisor, effects) = Supervisor::fixture_with_fixed_effects(
        grant.clone(),
        release,
        Transport::new(Endpoints::fixture(format!("http://{address}"))).unwrap(),
        if cycle { Vec::new() } else { script(case) },
    )
    .unwrap();
    let policy_root = fixture.path().join("policies");
    fs::create_dir_all(&policy_root).unwrap();
    for entry in fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/macos")).unwrap()
    {
        let entry = entry.unwrap();
        if entry.path().is_file() {
            fs::copy(entry.path(), policy_root.join(entry.file_name())).unwrap();
        }
    }
    if matches!(
        case,
        Case::PlistRuleRemoved | Case::StateRuleRemoved | Case::CycleRuleRemoved
    ) {
        let policy = policy_root.join(if cycle { "read.sb" } else { "state-write.sb" });
        let old = fs::read_to_string(&policy).unwrap();
        let anchor = if matches!(case, Case::PlistRuleRemoved | Case::CycleRuleRemoved) {
            "  (literal (param \"READ_GATEWAY_PLIST\"))\n"
        } else {
            "(allow file-write* (subpath (param \"WRITE_STATE\")))\n"
        };
        assert_eq!(old.matches(anchor).count(), 1);
        fs::write(&policy, old.replace(anchor, "")).unwrap();
    }
    let mut launch = prepare(
        &grant,
        &std::env::current_exe().unwrap(),
        &release_root,
        &policy_root,
        &[
            "--exact".to_owned(),
            "gateway_reload_child".to_owned(),
            "--nocapture".to_owned(),
        ],
        None,
    )
    .unwrap();
    launch.set_fixture_deadline(Duration::from_secs(12));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(http_server(
        listener,
        case == Case::Success,
        requests.clone(),
        stop_rx,
    ));
    let result =
        tokio::time::timeout(Duration::from_secs(15), run_confined(supervisor, launch)).await;
    let _ = stop_tx.send(());
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
    let output = result.unwrap().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.code,
        Some(0),
        "{case:?}: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for marker in [
        "stage=started",
        "bootstrap=verified",
        "directNetwork=denied",
        "adjacentLibrary=denied",
        "credentialWrite=denied",
    ] {
        assert!(stdout.contains(marker), "{case:?}: {stdout}");
    }
    if cycle {
        assert!(stdout.contains(if case == Case::CycleRead {
            "cyclePlistReadable=true"
        } else {
            "cyclePlistReadable=false"
        }));
        effects.assert_consumed().unwrap();
        assert!(requests.lock().unwrap().is_empty());
        let rebound = TcpListener::bind(address).await.unwrap();
        drop(rebound);
        eprintln!("case={case:?} actual_confinement=passed exact_cycle_plist=true");
        return;
    }
    assert!(stdout.contains("otherGatewayReads=denied"));
    let envelope: Value = serde_json::from_str(
        stdout
            .lines()
            .find_map(|line| line.strip_prefix("helperEnvelope="))
            .unwrap(),
    )
    .unwrap();
    let calls = effects.calls();
    let mutations: Vec<_> = calls
        .iter()
        .filter(|call| matches!(call.operation, FixedOperation::MacGatewayDefinitionReload))
        .collect();
    let record = state.join("gateway-recovery.json");
    eprintln!(
        "case={case:?} envelope={envelope} stdout={stdout} fixed_calls={:?}",
        calls
            .iter()
            .map(|call| (&call.operation, call.phase))
            .collect::<Vec<_>>()
    );
    match case {
        Case::Success | Case::ReloadFailure => {
            effects.assert_consumed().unwrap();
            assert_eq!(
                envelope["result"],
                if case == Case::Success {
                    "reloaded"
                } else {
                    "reload-failed"
                }
            );
            let before = &mutations[0].state_snapshots["gateway-recovery.json"];
            assert_eq!(before["outcome"], "attempting");
            assert_eq!(before["attemptedAtMs"], NOW);
            let after: Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
            assert_eq!(after["fingerprint"], before["fingerprint"]);
            assert_eq!(
                after["outcome"],
                if case == Case::Success {
                    "reloaded"
                } else {
                    "reload-failed"
                }
            );
            assert_eq!(fs::metadata(&record).unwrap().mode() & 0o777, 0o600);
            assert_eq!(mutations[0].program, Path::new("/bin/launchctl"));
            assert_eq!(
                mutations[0].args,
                ["bootout", "gui/501/com.ubiquity.ai.local"]
            );
            assert_eq!(
                mutations[1].args,
                ["bootstrap", "gui/501", GATEWAY_PLIST_PATH]
            );
            assert_eq!(requests.lock().unwrap().len(), 3);
            if case == Case::ReloadFailure {
                let repeat: Value = serde_json::from_str(
                    stdout
                        .lines()
                        .find_map(|line| line.strip_prefix("repeatEnvelope="))
                        .unwrap(),
                )
                .unwrap();
                assert_eq!(repeat["result"], "already-attempted");
            }
        }
        Case::Changed => {
            assert_eq!(envelope["result"], "precondition-changed");
            assert!(mutations.is_empty());
            let record: Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
            assert_eq!(record["outcome"], "precondition-changed");
        }
        Case::StateRootRemoved | Case::StateRuleRemoved => {
            assert_eq!(envelope["result"], "record-failed");
            assert!(!record.exists());
            assert!(mutations.is_empty());
        }
        _ => {
            assert_eq!(envelope["result"], "not-eligible");
            assert!(!record.exists());
            assert!(mutations.is_empty());
            if case == Case::EndpointRemoved {
                assert!(requests.lock().unwrap().is_empty());
            }
        }
    }
    assert_eq!(
        fs::read(home.join(".codex/auth.json")).unwrap(),
        b"synthetic credential canary"
    );
    let rebound = TcpListener::bind(address).await.unwrap();
    drop(rebound);
    eprintln!(
        "case={case:?} actual_confinement=passed fixed_calls={} http_reads={} state_record={}",
        calls.len(),
        requests.lock().unwrap().len(),
        record.exists()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn confined_gateway_reload_composes_reads_state_and_narrow_removals() {
    for case in [
        Case::Success,
        Case::ReloadFailure,
        Case::Changed,
        Case::EndpointRemoved,
        Case::PlistRootRemoved,
        Case::PlistRuleRemoved,
        Case::StateRootRemoved,
        Case::StateRuleRemoved,
        Case::WritablePlist,
        Case::SymlinkPlist,
        Case::CycleRead,
        Case::CycleRuleRemoved,
    ] {
        confined(case).await;
    }
}
