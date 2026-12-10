#![cfg(target_os = "macos")]

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use watchdog_native::host::ExecutionTarget;
use watchdog_native::platform::grant_for_fixture;
use watchdog_native::platform::macos;
use watchdog_native::platform::PlatformRole;
use watchdog_native::process::{run_bounded, run_bounded_with_fd, ProcessSpec};
use watchdog_native::verb::HelperInvocation;

fn canary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_watchdog-platform-canary"))
}

fn outer_sandbox_allows_nested() -> bool {
    match Command::new("/usr/bin/sandbox-exec")
        .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
        .output()
    {
        Ok(output) => output.status.success(),
        Err(_) => false,
    }
}

fn spec(plan: &macos::SeatbeltPlan, args: &[&str]) -> ProcessSpec {
    let mut argv = plan.args.clone();
    argv.extend(args.iter().map(|value| (*value).to_owned()));
    ProcessSpec {
        program: plan.program.clone(),
        args: argv,
        timeout: Duration::from_secs(5),
        stdin: None,
        max_output_bytes: 64 * 1024,
        env: None,
    }
}

#[ignore = "requires an outer sandbox that permits nested Seatbelt; run the exact command outside the coding sandbox"]
#[tokio::test(flavor = "current_thread")]
async fn started_canaries_prove_allow_deny_and_permission_removal() {
    if !outer_sandbox_allows_nested() {
        eprintln!(
            "actual_enforcement=blocked_by_outer_sandbox command=/usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true"
        );
        return;
    }
    let fixture = tempfile::Builder::new()
        .prefix("watchdog-mac-canary-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    let profile = home.join(".codex");
    let outside = fixture.path().join("outside");
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(profile.join("read"), b"allowed").unwrap();
    std::fs::write(outside.join("read"), b"denied").unwrap();
    let release = fixture.path().join("release");
    std::fs::create_dir_all(&release).unwrap();
    let policy_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/macos");
    let grant = grant_for_fixture(
        home.clone(),
        ExecutionTarget::Remote(watchdog_native::HostId::Mac),
        PlatformRole::Helper,
        HelperInvocation::ConfigEnsure,
        vec![profile.clone()],
        vec![profile.clone()],
    );
    let plan = macos::plan(&grant, &canary(), &release, &policy_root).unwrap();

    let read_allowed = run_bounded(&spec(
        &plan,
        &["read", profile.join("read").to_str().unwrap()],
    ))
    .await
    .unwrap();
    assert_eq!(
        read_allowed.code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&read_allowed.stderr)
    );
    assert!(String::from_utf8_lossy(&read_allowed.stdout).contains("started=1"));

    let read_denied = run_bounded(&spec(
        &plan,
        &["read", outside.join("read").to_str().unwrap()],
    ))
    .await
    .unwrap();
    assert_ne!(read_denied.code, Some(0));
    assert!(String::from_utf8_lossy(&read_denied.stdout).contains("started=1"));

    let write_allowed = run_bounded(&spec(
        &plan,
        &["write", profile.join("written").to_str().unwrap()],
    ))
    .await
    .unwrap();
    assert_eq!(write_allowed.code, Some(0));
    assert!(profile.join("written").exists());

    let write_denied = run_bounded(&spec(
        &plan,
        &["write", outside.join("written").to_str().unwrap()],
    ))
    .await
    .unwrap();
    assert_ne!(write_denied.code, Some(0));
    assert!(String::from_utf8_lossy(&write_denied.stdout).contains("started=1"));
    assert!(!outside.join("written").exists());

    let exec_denied = run_bounded(&spec(&plan, &["exec", "/usr/bin/true"]))
        .await
        .unwrap();
    assert_ne!(exec_denied.code, Some(0));
    assert!(String::from_utf8_lossy(&exec_denied.stdout).contains("started=1"));

    let socket = profile.join("fixture.sock");
    let _listener = UnixListener::bind(&socket).unwrap();
    let network_denied = run_bounded(&spec(&plan, &["connect", socket.to_str().unwrap()]))
        .await
        .unwrap();
    assert_ne!(network_denied.code, Some(0));
    assert!(String::from_utf8_lossy(&network_denied.stdout).contains("started=1"));

    let (mut peer, local) = UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let responder = std::thread::spawn(move || {
        let mut ping = [0_u8; 4];
        peer.read_exact(&mut ping).unwrap();
        assert_eq!(&ping, b"ping");
        peer.write_all(b"pong").unwrap();
    });
    let fd_child = run_bounded_with_fd(&spec(&plan, &["fd", "4"]), local.into(), 4)
        .await
        .unwrap();
    assert_eq!(fd_child.code, Some(0));
    assert!(String::from_utf8_lossy(&fd_child.stdout).contains("started=1"));
    responder.join().unwrap();

    let removed = grant_for_fixture(
        home,
        ExecutionTarget::Remote(watchdog_native::HostId::Mac),
        PlatformRole::Helper,
        HelperInvocation::ConfigEnsure,
        Vec::new(),
        Vec::new(),
    );
    let removed_plan = macos::plan(&removed, &canary(), &release, &policy_root).unwrap();
    let removed_read = run_bounded(&spec(
        &removed_plan,
        &["read", profile.join("read").to_str().unwrap()],
    ))
    .await
    .unwrap();
    assert_ne!(removed_read.code, Some(0));
    assert!(String::from_utf8_lossy(&removed_read.stdout).contains("started=1"));
    eprintln!("actual_enforcement=completed");
}
