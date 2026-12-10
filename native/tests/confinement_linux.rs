#![cfg(target_os = "linux")]

use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;
use watchdog_native::host::ExecutionTarget;
use watchdog_native::platform::grant_for_fixture;
use watchdog_native::platform::linux;
use watchdog_native::platform::PlatformRole;
use watchdog_native::process::{run_bounded, run_bounded_with_fd, ProcessSpec};
use watchdog_native::verb::HelperInvocation;

fn canary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_watchdog-platform-canary"))
}

fn spec(plan: &linux::BubblewrapPlan, args: &[&str]) -> ProcessSpec {
    let mut argv = plan.args.clone();
    if let Some(index) = argv.iter().rposition(|value| value == "--") {
        argv.splice(
            index..index,
            [
                "--setenv".to_owned(),
                "WATCHDOG_CANARY_SECCOMP".to_owned(),
                "1".to_owned(),
            ],
        );
    }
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

#[ignore = "requires bubblewrap 0.8+ and seccomp on Linux; run on Pi/VPS outside the coding sandbox"]
#[tokio::test(flavor = "current_thread")]
async fn started_canaries_prove_namespace_seccomp_and_permission_removal() {
    if !std::path::Path::new("/usr/bin/bwrap").is_file() {
        eprintln!("actual_enforcement=blocked_missing_bwrap");
        return;
    }
    let fixture = tempfile::Builder::new()
        .prefix("watchdog-linux-canary-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    let profile = home.join(".codex");
    let outside = fixture.path().join("outside");
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(profile.join("read"), b"allowed").unwrap();
    std::fs::write(outside.join("read"), b"denied").unwrap();
    let grant = grant_for_fixture(
        home.clone(),
        ExecutionTarget::LocalPi,
        PlatformRole::Helper,
        HelperInvocation::ConfigEnsure,
        vec![profile.clone()],
        vec![profile.clone()],
    );
    let plan = linux::plan(&grant, &canary()).unwrap();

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

    let write_denied = run_bounded(&spec(
        &plan,
        &["write", outside.join("written").to_str().unwrap()],
    ))
    .await
    .unwrap();
    assert_ne!(write_denied.code, Some(0));
    assert!(String::from_utf8_lossy(&write_denied.stdout).contains("started=1"));

    let exec_denied = run_bounded(&spec(&plan, &["exec", "/usr/bin/true"]))
        .await
        .unwrap();
    assert_ne!(exec_denied.code, Some(0));
    assert!(String::from_utf8_lossy(&exec_denied.stdout).contains("started=1"));

    // Runtime construction must happen before the filter; the permitted timer
    // path then runs after the filter has been installed.
    let tokio_allowed = run_bounded(&spec(&plan, &["tokio"])).await.unwrap();
    assert_eq!(
        tokio_allowed.code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&tokio_allowed.stderr)
    );
    let tokio_stdout = String::from_utf8_lossy(&tokio_allowed.stdout);
    assert!(tokio_stdout.contains("started=1 operation=tokio result=0 errno=0"));

    // The runtime's pre-filter internal socket pair must not authorize new
    // sockets after startup.
    let socketpair_denied = run_bounded(&spec(&plan, &["socketpair"])).await.unwrap();
    assert_ne!(socketpair_denied.code, Some(0));
    assert!(String::from_utf8_lossy(&socketpair_denied.stdout)
        .contains("started=1 operation=socketpair result=-1 errno=1"));

    let socket_denied = run_bounded(&spec(&plan, &["socket"])).await.unwrap();
    assert_ne!(socket_denied.code, Some(0));
    assert!(String::from_utf8_lossy(&socket_denied.stdout)
        .contains("started=1 operation=socket result=-1 errno=1"));

    let connect_denied = run_bounded(&spec(&plan, &["connect", "/tmp/fixture.sock"]))
        .await
        .unwrap();
    assert_ne!(connect_denied.code, Some(0));
    assert!(String::from_utf8_lossy(&connect_denied.stdout).contains("started=1"));

    let (mut peer, local) = UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let responder = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let mut ping = [0_u8; 4];
        peer.read_exact(&mut ping).unwrap();
        assert_eq!(&ping, b"ping");
        peer.write_all(b"pong").unwrap();
    });
    let fd_child = run_bounded_with_fd(&spec(&plan, &["fd", "4"]), local.into(), 4)
        .await
        .unwrap();
    assert_eq!(fd_child.code, Some(0));
    responder.join().unwrap();

    let removed = grant_for_fixture(
        home,
        ExecutionTarget::LocalPi,
        PlatformRole::Helper,
        HelperInvocation::ConfigEnsure,
        Vec::new(),
        Vec::new(),
    );
    let removed_plan = linux::plan(&removed, &canary()).unwrap();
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
