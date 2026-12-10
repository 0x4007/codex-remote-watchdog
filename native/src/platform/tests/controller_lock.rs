//! Actual Controller-role state admission with no cycle or effect requests.

use super::super::*;
use crate::host::{state_root, NativeRelease, NativeTarget};
use crate::platform::broker::{BrokerRuntime, Supervisor};
use crate::platform::launch::{
    bootstrap_worker, inherited_channel, is_worker_process, prepare, run_confined,
};
use crate::platform::transport::{Endpoints, Transport};
use crate::state::{watchdog_paths, FileStateStore, StateError, WatchdogLock, CYCLE_LOCK_FILE};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const CHILD: &str = "platform::tests::controller_lock::confined_controller_lock_child";
const MARKER: &str = "controller-lock-proof ";

fn target() -> ExecutionTarget {
    if cfg!(target_os = "macos") {
        ExecutionTarget::Remote(crate::HostId::Mac)
    } else {
        ExecutionTarget::LocalPi
    }
}

fn remapped_controller(home: &Path) -> WorkerGrant {
    let production = worker_grant(target(), PlatformRole::Controller, None).unwrap();
    let remap = |root: &Path| home.join(root.strip_prefix(production.home()).unwrap());
    let mut grant = production.clone();
    grant.home = home.to_path_buf();
    grant.read_roots = production
        .read_roots
        .iter()
        .map(|root| remap(root))
        .collect();
    grant.write_roots = production
        .write_roots
        .iter()
        .map(|root| remap(root))
        .collect();
    let mut restored = grant.clone();
    restored.home = production.home.clone();
    restored.read_roots = grant
        .read_roots
        .iter()
        .map(|root| production.home.join(root.strip_prefix(home).unwrap()))
        .collect();
    restored.write_roots = grant
        .write_roots
        .iter()
        .map(|root| production.home.join(root.strip_prefix(home).unwrap()))
        .collect();
    assert_eq!(
        restored, production,
        "only exact HOME/root prefix remaps are allowed"
    );
    assert_eq!(grant.invocation, None);
    assert_eq!(grant.role, PlatformRole::Controller);
    grant
}

fn emit(value: Value) {
    println!("{MARKER}{value}");
}

#[test]
fn confined_controller_lock_child() {
    if !is_worker_process() {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    #[cfg(target_os = "linux")]
    crate::platform::linux::install_worker_seccomp().expect("production Controller seccomp");
    runtime.block_on(async {
        let mut broker = BrokerRuntime::new(inherited_channel().unwrap());
        let (_, execution) = bootstrap_worker(&mut broker, PlatformRole::Controller, &[]).await.unwrap();
        assert_eq!(execution, target());
        let home = PathBuf::from(std::env::var_os("HOME").unwrap());
        let store = FileStateStore { paths: watchdog_paths(&home) };
        let mode = fs::read_to_string(store.paths.root.join("fixture-mode")).unwrap();
        emit(json!({"stage":"started", "role":"controller", "args":"empty", "seccomp":cfg!(target_os="linux"), "mode":mode}));
        match mode.as_str() {
            "free" => {
                let first = store.acquire_lock(0).expect("confined Controller must acquire state lock");
                assert!(matches!(first, WatchdogLock::Held { .. }));
                let path = store.paths.root.join(CYCLE_LOCK_FILE);
                let before = fs::symlink_metadata(&path).unwrap();
                assert!(store.acquire_lock(0).unwrap().is_busy());
                drop(first);
                let replacement = store.acquire_lock(0).unwrap();
                assert!(matches!(replacement, WatchdogLock::Held { .. }));
                let after = fs::symlink_metadata(&path).unwrap();
                assert_eq!((before.dev(),before.ino()),(after.dev(),after.ino()));
                drop(replacement);
                assert!(path.is_file(), "release must not unlink permanent inode");
                emit(json!({"stage":"acquired", "second":"busy", "reacquired":true, "permanent":true, "device":after.dev(), "inode":after.ino(), "mode":after.mode()&0o777, "uid":after.uid(), "nlink":after.nlink()}));
            }
            "held" => {
                assert!(store.acquire_lock(0).unwrap().is_busy(), "host keeper and confined worker must contend on the same inode");
                emit(json!({"stage":"host-held-busy"}));
            }
            "denied" => {
                let error = store.acquire_lock(0).expect_err("removed state write grant must deny acquisition");
                let StateError::Io(error) = error else { panic!("expected filesystem denial"); };
                assert!(matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM | libc::EROFS)), "unexpected denial: {error}");
                emit(json!({"stage":"write-root-denied", "errno":error.raw_os_error()}));
            }
            other => panic!("unknown fixture mode {other}"),
        }
        drop(broker);
    });
}

async fn confined_case(
    home: &Path,
    release_root: &Path,
    mode: &str,
    remove_write: bool,
) -> Vec<Value> {
    let mut grant = remapped_controller(home);
    let state = state_root(home);
    if remove_write {
        let matches: Vec<_> = grant
            .write_roots
            .iter()
            .enumerate()
            .filter(|(_, root)| **root == state)
            .map(|(index, _)| index)
            .collect();
        assert_eq!(
            matches.len(),
            1,
            "negative-control removal anchor must match exactly once"
        );
        grant.write_roots.remove(matches[0]);
        assert!(!grant.write_roots.contains(&state));
        assert!(
            grant.read_roots.contains(&state),
            "negative keeps actual read boundary"
        );
    }
    fs::write(state.join("fixture-mode"), mode).unwrap();
    let pin = ReleasePin::new(
        "a".repeat(40),
        "b".repeat(64),
        if cfg!(target_os = "macos") {
            NativeTarget::MacosArm64
        } else {
            NativeTarget::LinuxArm64
        },
    )
    .unwrap();
    let release = NativeRelease {
        controller: release_root.join("run-controller"),
        helper: release_root.join("run-helper"),
        root: release_root.to_path_buf(),
        pin,
    };
    let supervisor = Supervisor::fixture(
        grant.clone(),
        release,
        Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
    );
    let policies = if cfg!(target_os = "macos") {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/macos")
    } else {
        release_root.to_path_buf()
    };
    let args = vec![
        "--exact".to_owned(),
        CHILD.to_owned(),
        "--nocapture".to_owned(),
    ];
    let mut launch = prepare(
        &grant,
        &std::env::current_exe().unwrap(),
        release_root,
        &policies,
        &args,
        None,
    )
    .unwrap();
    launch.set_fixture_deadline(std::time::Duration::from_secs(8));
    let output = run_confined(supervisor, launch).await.unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    println!(
        "controller_case={mode} exit={:?} stdout={stdout} stderr={stderr}",
        output.code
    );
    assert_eq!(
        output.code,
        Some(0),
        "Controller child failed: {stdout} {stderr}"
    );
    assert!(!output.timed_out && !output.stdout_truncated && !output.stderr_truncated);
    let records: Vec<Value> = stdout
        .lines()
        .filter_map(|line| {
            line.find(MARKER)
                .map(|at| serde_json::from_str(&line[at + MARKER.len()..]).unwrap())
        })
        .collect();
    assert!(records.iter().any(|r| r["stage"] == "started"
        && r["role"] == "controller"
        && r["args"] == "empty"
        && r["seccomp"] == cfg!(target_os = "linux")));
    records
}

#[tokio::test(flavor = "current_thread")]
async fn actual_controller_lock_confinement_and_permission_removal() {
    let fixture = tempfile::Builder::new()
        .prefix("wd-controller-lock-")
        .tempdir()
        .unwrap();
    let home = fixture.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let home = fs::canonicalize(home).unwrap();
    let state = state_root(&home);
    fs::create_dir_all(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let release = fixture.path().join("release");
    fs::create_dir_all(&release).unwrap();
    let release = fs::canonicalize(release).unwrap();
    let records = confined_case(&home, &release, "free", false).await;
    let acquired = records
        .iter()
        .find(|r| r["stage"] == "acquired")
        .expect("real acquire marker");
    let path = state.join(CYCLE_LOCK_FILE);
    let original = fs::symlink_metadata(&path).unwrap();
    assert_eq!(
        (acquired["device"].as_u64(), acquired["inode"].as_u64()),
        (Some(original.dev()), Some(original.ino()))
    );
    assert_eq!(original.mode() & 0o777, 0o600);
    assert_eq!(original.nlink(), 1);
    // The host-held descriptor uses the very same FileStateStore implementation
    // and inode a deployment keeper sees outside the worker namespace.
    let store = FileStateStore {
        paths: watchdog_paths(&home),
    };
    let held = store.acquire_lock(0).unwrap();
    assert!(matches!(held, WatchdogLock::Held { .. }));
    let records = confined_case(&home, &release, "held", false).await;
    assert!(records.iter().any(|r| r["stage"] == "host-held-busy"));
    drop(held);
    let records = confined_case(&home, &release, "denied", true).await;
    assert!(records.iter().any(|r| r["stage"] == "write-root-denied"));
    let after = fs::symlink_metadata(&path).unwrap();
    assert_eq!(
        (
            after.dev(),
            after.ino(),
            after.mode(),
            after.uid(),
            after.nlink(),
            after.size()
        ),
        (
            original.dev(),
            original.ino(),
            original.mode(),
            original.uid(),
            original.nlink(),
            original.size()
        )
    );
    let released = store.acquire_lock(0).unwrap();
    assert!(matches!(released, WatchdogLock::Held { .. }));
    drop(released);
    assert!(path.is_file());
    println!("controller_lock_confinement=passed actual_worker=true host_inode_contention=true write_removal_denied=true permanent_inode=true no_effect_requests=true");
}
