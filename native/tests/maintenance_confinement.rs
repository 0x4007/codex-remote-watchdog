//! Actual production-derived worker confinement with finite broker subprocesses.

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UnixListener;
use tokio_tungstenite::tungstenite::Message;
use watchdog_native::helper::{run_scope, HelperRequest, HelperScope};
use watchdog_native::host::{
    profile_socket, state_root, ExecutionTarget, HostId, NativeRelease, ReleasePin,
};
use watchdog_native::platform::broker::{
    BrokerRuntime, FixedFixturePhase, FixedFixtureStep, Supervisor,
};
use watchdog_native::platform::launch::{
    bootstrap_worker, inherited_channel, prepare, run_confined,
};
use watchdog_native::platform::transport::{Endpoints, Transport};
use watchdog_native::platform::{grant_for_fixture, worker_grant, PlatformRole};
use watchdog_native::process::ProcessOutput;
use watchdog_native::runtime::{Clock, DaemonLauncherAction, FixedOperation, RuntimePort};
use watchdog_native::verb::{verb_needs, HelperInvocation};
use watchdog_native::ProfileId;

const NOW: i64 = 1_800_000_000_000;
struct FixtureClock;
impl Clock for FixtureClock {
    fn wall_ms(&self) -> i64 {
        NOW
    }
    fn monotonic_ms(&self) -> u64 {
        0
    }
}
fn target() -> ExecutionTarget {
    if cfg!(target_os = "macos") {
        ExecutionTarget::Remote(HostId::Mac)
    } else {
        ExecutionTarget::Remote(HostId::Vps)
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
fn step(operation: FixedOperation, phase: FixedFixturePhase, code: i32) -> FixedFixtureStep {
    FixedFixtureStep {
        operation,
        phase,
        output: output(code),
    }
}
fn release(root: &Path) -> NativeRelease {
    NativeRelease {
        pin: ReleasePin::new("a".repeat(40), "b".repeat(64), target().native_target()).unwrap(),
        root: root.to_owned(),
        controller: root.join("run-controller"),
        helper: root.join("run-helper"),
    }
}

#[test]
fn maintenance_child() {
    if std::env::var_os("WATCHDOG_PLATFORM_WORKER").is_none() {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    #[cfg(target_os = "linux")]
    {
        watchdog_native::platform::linux::install_worker_seccomp().unwrap();
        println!("seccompInstalled=true");
    }
    runtime.block_on(async {
        println!("stage=started");
        let home = PathBuf::from(std::env::var("HOME").unwrap());
        let mode = fs::read_to_string(state_root(&home).join("fixture-invocation")).unwrap();
        let invocation = HelperInvocation::parse(&[mode]).unwrap();
        let mut effects = BrokerRuntime::new(inherited_channel().unwrap());
        let (_, execution_target) = bootstrap_worker(
            &mut effects,
            PlatformRole::Helper,
            &invocation.remote_args(),
        )
        .await
        .unwrap();
        println!("bootstrap=verified");
        // This write must fail even when the maintenance state path is writable.
        assert!(fs::write(home.join(".codex/auth.json"), b"forbidden").is_err());
        println!("credentialWrite=denied");
        if fs::read_to_string(state_root(&home).join("fixture-action"))
            .ok()
            .as_deref()
            == Some("clear")
        {
            println!(
                "directTargetVisible={}",
                fs::metadata(profile_socket(&home, ProfileId::Primary)).is_ok()
            );
            let output = effects
                .fixed_operation(FixedOperation::ClearStalePrimarySocket)
                .await
                .unwrap();
            println!("clearCode={}", output.code.unwrap_or(-1));
            return;
        }

        let scope = HelperScope::fixture(
            execution_target,
            &home,
            invocation.clone(),
            verb_needs(invocation.verb()).iter().copied(),
        );
        let result = run_scope(
            &scope,
            HelperRequest::new(invocation, None).unwrap(),
            &mut effects,
            &FixtureClock,
        )
        .await
        .unwrap();
        println!("helperEnvelope={}", serde_json::to_string(&result).unwrap());
    });
    std::process::exit(0);
}

async fn server(
    listener: UnixListener,
    home: PathBuf,
    status: Arc<AtomicUsize>,
    unlink_on_idle: bool,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
            continue;
        };
        while let Some(Ok(Message::Text(text))) = ws.next().await {
            let request: Value = serde_json::from_str(&text).unwrap();
            let Some(id) = request.get("id") else {
                continue;
            };
            let result = match request["method"].as_str().unwrap() {
                "initialize" => json!({"codexHome":home.join(".codex")}),
                "remoteControl/status/read" => {
                    json!({"status":if status.fetch_add(1,Ordering::SeqCst)==0 {"disabled"} else {"connected"}})
                }
                "thread/list" => {
                    if unlink_on_idle {
                        fs::remove_file(profile_socket(&home, ProfileId::Primary)).unwrap();
                    }
                    json!({"data":[{"status":{"type":"idle"}}],"nextCursor":null})
                }
                method => panic!("unrequested fixture RPC {method}"),
            };
            if ws
                .send(Message::Text(
                    json!({"id":id,"result":result}).to_string().into(),
                ))
                .await
                .is_err()
            {
                break;
            }
        }
    }
}

fn mapped_grant(
    home: &Path,
    invocation: HelperInvocation,
    remove_state: bool,
) -> watchdog_native::platform::WorkerGrant {
    let production =
        worker_grant(target(), PlatformRole::Helper, Some(invocation.clone())).unwrap();
    assert_eq!(production.write_roots(), [state_root(production.home())]);
    let remap = |root: &Path| home.join(root.strip_prefix(production.home()).unwrap());
    let reads = production
        .read_roots()
        .iter()
        .map(|root| remap(root))
        .collect();
    let mut writes: Vec<_> = production
        .write_roots()
        .iter()
        .map(|root| remap(root))
        .collect();
    if remove_state {
        assert_eq!(writes.len(), 1);
        assert_eq!(writes.pop(), Some(state_root(home)));
    }
    let grant = grant_for_fixture(
        home.to_owned(),
        target(),
        PlatformRole::Helper,
        invocation,
        reads,
        writes,
    );
    assert_eq!(grant.target(), production.target());
    assert_eq!(grant.role(), production.role());
    assert_eq!(grant.invocation(), production.invocation());
    assert_eq!(grant.needs(), production.needs());
    assert_eq!(grant.endpoints(), production.endpoints());
    assert_eq!(grant.fixed_operations(), production.fixed_operations());
    assert_eq!(grant.rpc_profiles(), production.rpc_profiles());
    assert_eq!(grant.metadata_profiles(), production.metadata_profiles());
    grant
}

async fn confined(
    invocation: HelperInvocation,
    remove_state: bool,
    remove_policy_rule: bool,
    remove_recover: bool,
) {
    let fixture = tempfile::Builder::new().prefix("m3c").tempdir().unwrap();
    let home = fixture.path().join("h");
    let state = state_root(&home);
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(home.join(".local/bin")).unwrap();
    fs::create_dir_all(home.join(".codex/app-server-daemon")).unwrap();
    fs::write(
        home.join(".local/bin/codex"),
        b"synthetic unexecuted binary",
    )
    .unwrap();
    let auth = home.join(".codex/auth.json");
    let auth_before = b"synthetic credential canary";
    fs::write(&auth, auth_before).unwrap();
    fs::write(
        home.join(".codex/app-server-daemon/app-server.pid"),
        format!(
            r#"{{"pid":{},"processIdentity":{{"startSeconds":1}}}}"#,
            std::process::id()
        ),
    )
    .unwrap();
    fs::write(state.join("fixture-invocation"), invocation.verb().as_str()).unwrap();
    let socket = profile_socket(&home, ProfileId::Primary);
    fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    let restart = invocation == HelperInvocation::RestartDaemon;
    let old_server = tokio::spawn(server(
        listener,
        home.clone(),
        Arc::new(AtomicUsize::new(0)),
        restart,
    ));
    let primary = ProfileId::Primary;
    let mut steps = Vec::new();
    if restart {
        if cfg!(target_os = "macos") {
            steps.push(step(
                FixedOperation::NativeRemoteStop { profile: primary },
                FixedFixturePhase::Main,
                0,
            ));
        }
        steps.push(step(
            FixedOperation::DaemonLauncher {
                action: DaemonLauncherAction::Restart,
            },
            FixedFixturePhase::Main,
            1,
        ));
        if cfg!(target_os = "macos") {
            steps.push(step(
                FixedOperation::DaemonLauncher {
                    action: DaemonLauncherAction::Restart,
                },
                FixedFixturePhase::DaemonBootstrap,
                1,
            ));
        } else {
            steps.push(step(
                FixedOperation::NativeRemoteStop { profile: primary },
                FixedFixturePhase::Main,
                0,
            ));
        }
        steps.push(step(
            FixedOperation::NativeRemoteRecover { profile: primary },
            FixedFixturePhase::Main,
            0,
        ));
    } else {
        steps.push(step(
            FixedOperation::NativeRemoteEnable { profile: primary },
            FixedFixturePhase::Main,
            0,
        ));
    }
    let mut grant = mapped_grant(&home, invocation.clone(), remove_state);
    if remove_recover {
        use watchdog_native::platform::FixedOperationKind;
        let before = grant.clone();
        let mut expected = before.fixed_operations().clone();
        assert!(expected.remove(&FixedOperationKind::NativeRemoteRecover));
        assert!(grant.remove_fixed_for_fixture(FixedOperationKind::NativeRemoteRecover));
        assert_eq!(grant.fixed_operations(), &expected);
        assert_eq!(
            grant.fixed_operations().len() + 1,
            before.fixed_operations().len()
        );
        assert!(grant.allows_fixed(FixedOperationKind::NativeRemoteStop));
        assert_eq!(grant.needs(), before.needs());
        assert_eq!(grant.rpc_profiles(), before.rpc_profiles());
        assert_eq!(grant.metadata_profiles(), before.metadata_profiles());
        assert_eq!(grant.read_roots(), before.read_roots());
        assert_eq!(grant.write_roots(), before.write_roots());
        assert_eq!(grant.endpoints(), before.endpoints());
    }
    let release_root = fixture.path().join("r");
    fs::create_dir_all(&release_root).unwrap();
    let (supervisor, handle) = Supervisor::fixture_with_fixed_effects(
        grant.clone(),
        release(&release_root),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
        steps,
    )
    .unwrap();
    let driver_handle = handle.clone();
    let new_home = home.clone();
    let driver = tokio::spawn(async move {
        if !restart {
            return;
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if driver_handle.calls().iter().any(|call| {
                    matches!(call.operation, FixedOperation::NativeRemoteRecover { .. })
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let listener =
                UnixListener::bind(profile_socket(&new_home, ProfileId::Primary)).unwrap();
            server(listener, new_home, Arc::new(AtomicUsize::new(1)), false).await;
        })
        .await
        .ok();
    });
    let mut policy_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("policies/macos");
    if remove_policy_rule {
        let copy = fixture.path().join("p");
        fs::create_dir_all(&copy).unwrap();
        for file in fs::read_dir(&policy_root).unwrap() {
            let file = file.unwrap();
            fs::copy(file.path(), copy.join(file.file_name())).unwrap();
        }
        let path = copy.join("state-write.sb");
        let policy = fs::read_to_string(&path).unwrap();
        let anchor = "(allow file-write* (subpath (param \"WRITE_STATE\")))";
        assert_eq!(policy.matches(anchor).count(), 1);
        fs::write(path, policy.replace(anchor, "")).unwrap();
        policy_root = copy;
    }
    let worker = std::env::current_exe().unwrap();
    let mut launch = prepare(
        &grant,
        &worker,
        &release_root,
        &policy_root,
        &[
            "--exact".to_owned(),
            "maintenance_child".to_owned(),
            "--nocapture".to_owned(),
        ],
        None,
    )
    .unwrap();
    launch.set_fixture_deadline(Duration::from_secs(25));
    let output = tokio::time::timeout(Duration::from_secs(30), run_confined(supervisor, launch))
        .await
        .unwrap()
        .unwrap();
    old_server.abort();
    driver.abort();
    let _ = old_server.await;
    let _ = driver.await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    eprintln!("maintenance_stdout={stdout}\nmaintenance_stderr={stderr}");
    assert_eq!(output.code, Some(0), "{stderr}");
    assert!(!output.timed_out);
    for marker in [
        "stage=started",
        "bootstrap=verified",
        "credentialWrite=denied",
    ] {
        assert!(stdout.contains(marker), "missing {marker}");
    }
    let result: Value = serde_json::from_str(
        stdout
            .lines()
            .find_map(|line| line.strip_prefix("helperEnvelope="))
            .unwrap(),
    )
    .unwrap();
    let (name, key) = if restart {
        ("daemon-restart.json", "lastRestartMs")
    } else {
        ("recovery.json", "lastRecoveryMs")
    };
    if remove_state || remove_policy_rule {
        assert_eq!(result["ok"], false);
        assert!(result["detail"]
            .as_str()
            .unwrap()
            .contains("attempt record failed"));
        assert!(!state.join(name).exists());
        assert!(handle.calls().is_empty());
        assert!(handle.remaining() > 0);
    } else if remove_recover {
        assert_eq!(result["ok"], false);
        assert_eq!(handle.remaining(), 1);
        assert!(handle
            .calls()
            .iter()
            .any(|call| matches!(call.operation, FixedOperation::NativeRemoteStop { .. })));
        assert!(!handle
            .calls()
            .iter()
            .any(|call| matches!(call.operation, FixedOperation::NativeRemoteRecover { .. })));
        let record: Value = serde_json::from_slice(&fs::read(state.join(name)).unwrap()).unwrap();
        assert_eq!(record[key], NOW);
    } else {
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(result["cooldown"], "ok");
        let record: Value = serde_json::from_slice(&fs::read(state.join(name)).unwrap()).unwrap();
        assert_eq!(record[key], NOW);
        assert_eq!(fs::metadata(&state).unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(state.join(name)).unwrap().mode() & 0o777,
            0o600
        );
        handle.assert_consumed().unwrap();
        let calls = handle.calls();
        assert!(!calls.is_empty());
        for call in &calls {
            assert!(!call.stdin_present);
            assert_eq!(
                call.max_output_bytes,
                watchdog_native::platform::broker::MAX_BROKER_OUTPUT_BYTES
            );
            let seconds = match (&call.operation, call.phase) {
                (FixedOperation::DaemonLauncher { .. }, FixedFixturePhase::DaemonBootstrap) => 30,
                (FixedOperation::DaemonLauncher { .. }, _) => 60,
                (FixedOperation::NativeRemoteRecover { .. }, _) => 30,
                _ => 20,
            };
            assert_eq!(call.timeout, Duration::from_secs(seconds));
            assert_eq!(call.state_snapshots[name][key], NOW);
            match (&call.operation, call.phase) {
                (FixedOperation::NativeRemoteStop { .. }, _)
                | (FixedOperation::NativeRemoteRecover { .. }, _)
                | (FixedOperation::NativeRemoteEnable { .. }, _) => {
                    assert_eq!(call.program, home.join(".local/bin/codex"));
                    assert_eq!(
                        call.args,
                        vec![
                            "remote-control".to_owned(),
                            if matches!(call.operation, FixedOperation::NativeRemoteStop { .. }) {
                                "stop"
                            } else {
                                "start"
                            }
                            .to_owned(),
                            "--json".to_owned()
                        ]
                    );
                    let env = call.env.as_ref().unwrap();
                    assert_eq!(env.len(), 2);
                    assert_eq!(env["HOME"], home.to_string_lossy());
                    assert_eq!(env["CODEX_HOME"], home.join(".codex").to_string_lossy());
                }
                (FixedOperation::DaemonLauncher { .. }, FixedFixturePhase::Main) => {
                    if cfg!(target_os = "macos") {
                        assert_eq!(call.program, PathBuf::from("/bin/launchctl"));
                        assert_eq!(
                            call.args,
                            ["kickstart", "-k", "gui/501/com.openai.codex-remote-daemon"]
                        );
                    } else {
                        assert_eq!(call.program, PathBuf::from("/usr/bin/systemctl"));
                        assert_eq!(
                            call.args,
                            ["--user", "restart", "codex-remote-daemon.service"]
                        );
                    }
                    assert!(call.env.is_none());
                }
                (FixedOperation::DaemonLauncher { .. }, FixedFixturePhase::DaemonBootstrap) => {
                    assert_eq!(call.program, PathBuf::from("/bin/launchctl"));
                    assert_eq!(
                        call.args,
                        [
                            "bootstrap",
                            "gui/501",
                            "/Users/nv/Library/LaunchAgents/com.openai.codex-remote-daemon.plist"
                        ]
                    );
                    assert!(call.env.is_none());
                }
                _ => panic!("unexpected maintenance subprocess phase"),
            }
        }
        if restart {
            assert!(calls
                .iter()
                .any(|call| matches!(call.operation, FixedOperation::NativeRemoteStop { .. })));
            assert!(calls.iter().any(|call| matches!(
                call.operation,
                FixedOperation::NativeRemoteRecover { .. }
            ) && call.args
                == ["remote-control", "start", "--json"]));
        } else {
            assert_eq!(calls[0].args, ["remote-control", "start", "--json"]);
        }
        // Same persisted clock must reject a subsequent attempt without an effect.
        let mut launch = prepare(
            &grant,
            &worker,
            &release_root,
            &policy_root,
            &[
                "--exact".to_owned(),
                "maintenance_child".to_owned(),
                "--nocapture".to_owned(),
            ],
            None,
        )
        .unwrap();
        launch.set_fixture_deadline(Duration::from_secs(5));
        let (supervisor, second_handle) = Supervisor::fixture_with_fixed_effects(
            grant.clone(),
            release(&release_root),
            Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
            Vec::new(),
        )
        .unwrap();
        // Recover checks its socket first, but stale/idle read failures cannot
        // create another effect and the durable record remains unchanged.
        if restart {
            let second = run_confined(supervisor, launch).await.unwrap();
            assert_eq!(second.code, Some(0));
            assert!(String::from_utf8_lossy(&second.stdout).contains("cooldown active"));
            assert!(second_handle.calls().is_empty());
        }
    }
    assert_eq!(fs::read(auth).unwrap(), auth_before);
}

#[tokio::test]
async fn m03_confined_recover_state_write_and_removal() {
    confined(HelperInvocation::Recover, false, false, false).await;
    confined(HelperInvocation::Recover, true, false, false).await;
}
#[tokio::test]
async fn m03_confined_restart_fallback_state_write_and_removal() {
    confined(HelperInvocation::RestartDaemon, false, false, false).await;
    confined(HelperInvocation::RestartDaemon, true, false, false).await;
}
#[cfg(target_os = "macos")]
#[tokio::test]
async fn m03_confined_state_policy_rule_removal() {
    confined(HelperInvocation::Recover, false, true, false).await;
}

#[tokio::test]
async fn m03_confined_restart_recovery_grant_removal() {
    confined(HelperInvocation::RestartDaemon, false, false, true).await;
}

struct ExternalSocket {
    directory: PathBuf,
    socket: PathBuf,
}
impl ExternalSocket {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        static MARKER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(70_000);
        loop {
            let marker = MARKER.fetch_add(1, Ordering::Relaxed);
            assert!(watchdog_native::platform::valid_platform_pid(marker));
            let directory = PathBuf::from(format!("/tmp/codex-daemon-{marker}"));
            match fs::create_dir(&directory) {
                Ok(()) => {
                    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
                    let meta = fs::symlink_metadata(&directory).unwrap();
                    eprintln!(
                        "fixtureCreated={} dev={} ino={} uid={} mode={:o}",
                        directory.display(),
                        meta.dev(),
                        meta.ino(),
                        meta.uid(),
                        meta.mode() & 0o777
                    );
                    return Self {
                        socket: directory.join("0123456789abcdef0123456789abcdef"),
                        directory,
                    };
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("exclusive synthetic directory: {error}"),
            }
        }
    }
}
impl Drop for ExternalSocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket);
        let _ = fs::remove_dir(&self.directory);
        eprintln!(
            "fixtureCleaned={} absent={}",
            self.directory.display(),
            !self.directory.exists()
        );
    }
}

#[tokio::test]
async fn m03_confined_stale_clear_requires_host_view_absence() {
    for live in [true, false] {
        let fixture = tempfile::Builder::new().prefix("m3s").tempdir().unwrap();
        let home = fixture.path().join("h");
        let state = state_root(&home);
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::write(home.join(".codex/auth.json"), b"synthetic").unwrap();
        fs::write(state.join("fixture-invocation"), "recover").unwrap();
        fs::write(state.join("fixture-action"), "clear").unwrap();
        let published = profile_socket(&home, ProfileId::Primary);
        fs::create_dir_all(published.parent().unwrap()).unwrap();
        let external = ExternalSocket::new();
        let listener = std::os::unix::net::UnixListener::bind(&external.socket).unwrap();
        std::os::unix::fs::symlink(&external.socket, &published).unwrap();
        if !live {
            drop(listener);
            fs::remove_file(&external.socket).unwrap();
        }
        let grant = mapped_grant(&home, HelperInvocation::Recover, false);
        let root = fixture.path().join("r");
        fs::create_dir_all(&root).unwrap();
        let (supervisor, handle) = Supervisor::fixture_with_fixed_effects(
            grant.clone(),
            release(&root),
            Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
            Vec::new(),
        )
        .unwrap();
        let mut launch = prepare(
            &grant,
            &std::env::current_exe().unwrap(),
            &root,
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("policies/macos"),
            &[
                "--exact".to_owned(),
                "maintenance_child".to_owned(),
                "--nocapture".to_owned(),
            ],
            None,
        )
        .unwrap();
        launch.set_fixture_deadline(Duration::from_secs(5));
        let result = run_confined(supervisor, launch).await.unwrap();
        let stdout = String::from_utf8_lossy(&result.stdout);
        let stderr = String::from_utf8_lossy(&result.stderr);
        eprintln!("stale_clear_stdout={stdout}\nstale_clear_stderr={stderr}");
        assert_eq!(result.code, Some(0), "{stderr}");
        assert!(stdout.contains("stage=started"));
        assert!(stdout.contains("bootstrap=verified"));
        assert!(stdout.contains(&format!("clearCode={}", if live { 1 } else { 0 })));
        #[cfg(target_os = "linux")]
        assert!(stdout.contains("directTargetVisible=false"));
        assert_eq!(published.is_symlink(), live);
        if live {
            assert_eq!(fs::read_link(&published).unwrap(), external.socket);
        }
        assert!(handle.calls().is_empty());
        handle.assert_consumed().unwrap();
    }
}

#[tokio::test]
async fn m03_confined_pid_bound_socket_publication_accepts_distinct_marker() {
    use std::os::unix::fs::PermissionsExt;
    use watchdog_native::platform::FixedOperationKind;
    for (safe, dangling, discovery) in [
        (true, false, "complete"),
        (false, false, "complete"),
        (true, true, "complete"),
        (true, true, "denied"),
        (true, true, "timeout"),
    ] {
        eprintln!("danglingAlias={dangling} discovery={discovery}");
        let fixture = tempfile::Builder::new().prefix("m3b").tempdir().unwrap();
        let home = fixture.path().join("h");
        let state = state_root(&home);
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        fs::create_dir_all(home.join(".codex/app-server-daemon")).unwrap();
        fs::write(
            home.join(".local/bin/codex"),
            b"unexecuted synthetic binary",
        )
        .unwrap();
        fs::write(home.join(".codex/auth.json"), b"synthetic").unwrap();
        fs::write(state.join("fixture-invocation"), "recover").unwrap();
        let pid = std::process::id();
        fs::write(
            home.join(".codex/app-server-daemon/app-server.pid"),
            format!(r#"{{"pid":{pid}}}"#),
        )
        .unwrap();
        let published = profile_socket(&home, ProfileId::Primary);
        fs::create_dir_all(published.parent().unwrap()).unwrap();
        let stale = if dangling {
            let stale = ExternalSocket::new();
            assert!(!stale.socket.exists());
            std::os::unix::fs::symlink(&stale.socket, &published).unwrap();
            Some(stale)
        } else {
            None
        };
        let external = ExternalSocket::new();
        assert_ne!(
            external.directory.file_name().unwrap().to_string_lossy(),
            format!("codex-daemon-{pid}")
        );
        let listener = UnixListener::bind(&external.socket).unwrap();
        if !safe {
            fs::set_permissions(&external.directory, fs::Permissions::from_mode(0o777)).unwrap();
        }
        let responder = tokio::spawn(server(
            listener,
            home.clone(),
            Arc::new(AtomicUsize::new(1)),
            false,
        ));
        let mut evidence = output(0);
        evidence.timed_out = discovery == "timeout";
        evidence.stdout = format!("p{pid}\nn{}\n", external.socket.display()).into_bytes();
        let socket =
            watchdog_native::runtime::VerifiedSocketPath::new(external.socket.clone()).unwrap();
        let steps = vec![
            FixedFixtureStep {
                operation: FixedOperation::BoundSocketRead { daemon_pid: pid },
                phase: FixedFixturePhase::Main,
                output: evidence.clone(),
            },
            FixedFixtureStep {
                operation: FixedOperation::PublishBoundSocket {
                    daemon_pid: pid,
                    socket,
                },
                phase: FixedFixturePhase::PublishSocketRecheck,
                output: evidence,
            },
        ];
        let mut grant = mapped_grant(&home, HelperInvocation::Recover, false);
        if discovery == "denied" {
            let before = grant.clone();
            let mut expected = before.fixed_operations().clone();
            assert!(expected.remove(&FixedOperationKind::BoundSocketRead));
            assert!(grant.remove_fixed_for_fixture(FixedOperationKind::BoundSocketRead));
            assert_eq!(grant.fixed_operations(), &expected);
            assert_eq!(
                grant.fixed_operations().len() + 1,
                before.fixed_operations().len()
            );
            assert_eq!(grant.needs(), before.needs());
            assert_eq!(grant.rpc_profiles(), before.rpc_profiles());
            assert_eq!(grant.metadata_profiles(), before.metadata_profiles());
            assert_eq!(grant.read_roots(), before.read_roots());
            assert_eq!(grant.write_roots(), before.write_roots());
            assert_eq!(grant.endpoints(), before.endpoints());
        }
        let root = fixture.path().join("r");
        fs::create_dir_all(&root).unwrap();
        let (supervisor, handle) = Supervisor::fixture_with_fixed_effects(
            grant.clone(),
            release(&root),
            Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
            steps,
        )
        .unwrap();
        let mut launch = prepare(
            &grant,
            &std::env::current_exe().unwrap(),
            &root,
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("policies/macos"),
            &[
                "--exact".to_owned(),
                "maintenance_child".to_owned(),
                "--nocapture".to_owned(),
            ],
            None,
        )
        .unwrap();
        launch.set_fixture_deadline(Duration::from_secs(5));
        let result = run_confined(supervisor, launch).await.unwrap();
        responder.abort();
        let _ = responder.await;
        let stdout = String::from_utf8_lossy(&result.stdout);
        let stderr = String::from_utf8_lossy(&result.stderr);
        eprintln!("publication_stdout={stdout}\npublication_stderr={stderr}");
        assert_eq!(result.code, Some(0), "{stderr}");
        assert!(stdout.contains("stage=started"));
        assert!(stdout.contains("bootstrap=verified"));
        let envelope: Value = serde_json::from_str(
            stdout
                .lines()
                .find_map(|line| line.strip_prefix("helperEnvelope="))
                .unwrap(),
        )
        .unwrap();
        let repaired = safe && discovery == "complete";
        assert_eq!(envelope["ok"], repaired);
        assert!(!state.join("recovery.json").exists());
        assert!(envelope.get("startedBy").is_none());
        if discovery == "complete" {
            assert_eq!(published.is_symlink(), safe);
            if safe {
                assert_eq!(fs::read_link(&published).unwrap(), external.socket);
            }
            handle.assert_consumed().unwrap();
            assert_eq!(handle.calls().len(), 2);
        } else {
            assert_eq!(envelope["detail"], "bound socket repair unsuccessful");
            assert_eq!(
                fs::read_link(&published).unwrap(),
                stale.as_ref().unwrap().socket
            );
            let expected_calls = if discovery == "denied" { 0 } else { 1 };
            assert_eq!(handle.calls().len(), expected_calls);
            assert_eq!(handle.remaining(), 2 - expected_calls);
        }
        for call in handle.calls() {
            assert_eq!(
                call.program,
                PathBuf::from(if cfg!(target_os = "macos") {
                    "/usr/sbin/lsof"
                } else {
                    "/usr/bin/lsof"
                })
            );
            assert_eq!(
                call.args,
                vec![
                    "-nP".to_owned(),
                    "-p".to_owned(),
                    pid.to_string(),
                    "-a".to_owned(),
                    "-U".to_owned(),
                    "-Fn".to_owned()
                ]
            );
        }
    }
}
