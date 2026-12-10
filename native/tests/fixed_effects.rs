use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::Builder;
use watchdog_native::host::{ExecutionTarget, HostId, NativeRelease, ReleasePin};
use watchdog_native::platform::broker::{BrokerRuntime, Supervisor};
use watchdog_native::platform::grant_for_fixture;
use watchdog_native::platform::ipc::FdChannel;
use watchdog_native::platform::transport::{Endpoints, Transport};
use watchdog_native::platform::PlatformRole;
use watchdog_native::runtime::{FixedOperation, RuntimePort};
use watchdog_native::verb::HelperInvocation;

fn target() -> ExecutionTarget {
    if cfg!(target_os = "macos") {
        ExecutionTarget::Remote(HostId::Mac)
    } else {
        ExecutionTarget::Remote(HostId::Vps)
    }
}

fn release(root: &Path) -> NativeRelease {
    NativeRelease {
        pin: ReleasePin::new("a".repeat(40), "b".repeat(64), target().native_target()).unwrap(),
        controller: root.join("run-controller"),
        helper: root.join("run-helper"),
        root: root.to_path_buf(),
    }
}

fn fake_codex(home: &Path) {
    let path = home.join(".local/bin/codex");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        &path,
        br#"#!/bin/sh
printf '%s|%s|%s
' "$HOME" "$CODEX_HOME" "$*" >> "$HOME/fixed-calls.log"
exit 0
"#,
    )
    .unwrap();
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&path, permissions).unwrap();
}

async fn call_fixed(
    home: PathBuf,
    invocation: HelperInvocation,
    operation: FixedOperation,
) -> Result<watchdog_native::process::ProcessOutput, watchdog_native::runtime::RuntimeError> {
    let fixture = Builder::new()
        .prefix("wd-fixed-effects-")
        .tempdir_in("/tmp")
        .unwrap();
    let release_root = fixture.path().join("release");
    fs::create_dir_all(&release_root).unwrap();
    let grant = grant_for_fixture(
        home.clone(),
        target(),
        PlatformRole::Helper,
        invocation,
        vec![home.clone()],
        vec![home.clone()],
    );
    let supervisor = Supervisor::fixture(
        grant,
        release(&release_root),
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let (broker, worker) = FdChannel::pair().unwrap();
    let serving = tokio::spawn(supervisor.serve(broker));
    let mut runtime = BrokerRuntime::new(worker);
    runtime.bootstrap("fixture".to_owned()).await.unwrap();
    let result = runtime.fixed_operation(operation).await;
    drop(runtime);
    serving.await.unwrap().unwrap();
    result
}

#[tokio::test]
async fn refresh_owner_start_and_stop_use_only_the_selected_profile() {
    let fixture = Builder::new()
        .prefix("wd-fixed-owner-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    fs::create_dir_all(&home).unwrap();
    fake_codex(&home);
    let invocation = HelperInvocation::RefreshProfile {
        profile: watchdog_native::ProfileId::Pavlovcik,
    };
    for operation in [
        FixedOperation::NativeOwnerDaemonStart {
            profile: watchdog_native::ProfileId::Pavlovcik,
        },
        FixedOperation::NativeOwnerDaemonStop {
            profile: watchdog_native::ProfileId::Pavlovcik,
        },
    ] {
        let output = call_fixed(home.clone(), invocation.clone(), operation)
            .await
            .unwrap_err();
        assert_eq!(output, watchdog_native::runtime::RuntimeError::Denied);
    }
    assert!(!home.join("fixed-calls.log").exists());
}

#[tokio::test]
async fn restart_family_has_remote_stop_not_transient_owner_stop() {
    let fixture = Builder::new()
        .prefix("wd-fixed-stop-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    fs::create_dir_all(&home).unwrap();
    fake_codex(&home);
    let output = call_fixed(
        home.clone(),
        HelperInvocation::RestartDaemon,
        FixedOperation::NativeRemoteStop {
            profile: watchdog_native::ProfileId::Primary,
        },
    )
    .await
    .unwrap();
    assert_eq!(output.code, Some(0));
    let calls = fs::read_to_string(home.join("fixed-calls.log")).unwrap();
    assert!(calls.contains(&format!(
        "{}|{}|remote-control stop --json",
        home.display(),
        home.join(".codex").display()
    )));
    let denied = call_fixed(
        home,
        HelperInvocation::RefreshProfile {
            profile: watchdog_native::ProfileId::Primary,
        },
        FixedOperation::NativeRemoteStop {
            profile: watchdog_native::ProfileId::Primary,
        },
    )
    .await;
    assert_eq!(
        denied.unwrap_err(),
        watchdog_native::runtime::RuntimeError::Denied
    );
}

#[tokio::test]
async fn update_runs_only_the_fixed_cli_update_effect() {
    let fixture = Builder::new()
        .prefix("wd-fixed-update-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    fs::create_dir_all(&home).unwrap();
    fake_codex(&home);
    let codex = home.join(".local/bin/codex");
    fs::write(
        &codex,
        br#"#!/bin/sh
printf '%s|%s|%s|%s\n' "$HOME" "$CODEX_HOME" "$PATH" "$*" >> "$HOME/fixed-calls.log"
test -n "$PATH"
"#,
    )
    .unwrap();
    let mut permissions = fs::metadata(&codex).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&codex, permissions).unwrap();
    let output = call_fixed(
        home.clone(),
        HelperInvocation::Update,
        FixedOperation::CodexUpdate,
    )
    .await
    .unwrap();
    assert_eq!(output.code, Some(0));
    let calls = fs::read_to_string(home.join("fixed-calls.log")).unwrap();
    let expected_path = format!(
        "{}/.local/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        home.display()
    );
    assert!(calls.contains(&format!(
        "{}|{}|{}|update",
        home.display(),
        home.join(".codex").display(),
        expected_path
    )));
}

#[tokio::test]
async fn wrong_profile_is_denied_before_any_fake_codex_launch() {
    let fixture = Builder::new()
        .prefix("wd-fixed-profile-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    fs::create_dir_all(&home).unwrap();
    fake_codex(&home);
    let error = call_fixed(
        home.clone(),
        HelperInvocation::RefreshProfile {
            profile: watchdog_native::ProfileId::Pavlovcik,
        },
        FixedOperation::NativeOwnerDaemonStart {
            profile: watchdog_native::ProfileId::Primary,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error, watchdog_native::runtime::RuntimeError::Denied);
    assert!(!home.join("fixed-calls.log").exists());
}
