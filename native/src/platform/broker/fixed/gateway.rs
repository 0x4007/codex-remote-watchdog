//! Gateway reads, exact Mac reload and external-only pool repair bridge.

use super::{fixed_timeout, FixedFixturePhase, Supervisor, MAX_BROKER_OUTPUT_BYTES};
use crate::host::{host_config, profile_path, ExecutionTarget, ProfileId};
use crate::platform::release::sha256_file;
use crate::process::{ProcessOutput, ProcessSpec};
use crate::runtime::{FixedOperation, RuntimeError};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const GATEWAY_JOB: &str = "gui/501/com.ubiquity.ai.local";
const GATEWAY_PLIST: &str = "/Users/nv/Library/LaunchAgents/com.ubiquity.ai.local.plist";
const GATEWAY_PORT: &str = "7999";
const VPS_GATEWAY_UNIT: &str = "ai-ubq-fi.service";

pub(super) fn listener_spec(
    _supervisor: &Supervisor,
) -> Result<(PathBuf, Vec<String>, Option<BTreeMap<String, String>>), RuntimeError> {
    let lsof = if cfg!(target_os = "macos") {
        "/usr/sbin/lsof"
    } else {
        "/usr/bin/lsof"
    };
    Ok((
        PathBuf::from(lsof),
        vec![
            "-nP".to_owned(),
            format!("-iTCP:{GATEWAY_PORT}"),
            "-sTCP:LISTEN".to_owned(),
        ],
        Some(BTreeMap::new()),
    ))
}

pub(super) fn job_spec(
    _supervisor: &Supervisor,
) -> Result<(PathBuf, Vec<String>, Option<BTreeMap<String, String>>), RuntimeError> {
    if !cfg!(target_os = "macos") {
        return Err(RuntimeError::InvalidRequest);
    }
    Ok((
        PathBuf::from("/bin/launchctl"),
        vec!["print".to_owned(), GATEWAY_JOB.to_owned()],
        Some(BTreeMap::new()),
    ))
}

pub(super) fn unit_spec(
) -> Result<(PathBuf, Vec<String>, Option<BTreeMap<String, String>>), RuntimeError> {
    if cfg!(target_os = "macos") {
        return Err(RuntimeError::InvalidRequest);
    }
    Ok((
        PathBuf::from("/usr/bin/systemctl"),
        vec![
            "show".to_owned(),
            "--property=ActiveState".to_owned(),
            "--value".to_owned(),
            VPS_GATEWAY_UNIT.to_owned(),
        ],
        Some(BTreeMap::new()),
    ))
}

pub(super) fn ensure_start_spec(
) -> Result<(PathBuf, Vec<String>, Option<BTreeMap<String, String>>), RuntimeError> {
    if cfg!(target_os = "macos") {
        Ok((
            PathBuf::from("/bin/launchctl"),
            vec!["kickstart".to_owned(), GATEWAY_JOB.to_owned()],
            Some(BTreeMap::new()),
        ))
    } else {
        Ok((
            PathBuf::from("/usr/bin/sudo"),
            vec![
                "-n".to_owned(),
                "/usr/bin/systemctl".to_owned(),
                "start".to_owned(),
                VPS_GATEWAY_UNIT.to_owned(),
            ],
            None,
        ))
    }
}

pub(super) fn restart_spec(
) -> Result<(PathBuf, Vec<String>, Option<BTreeMap<String, String>>), RuntimeError> {
    if cfg!(target_os = "macos") {
        Ok((
            PathBuf::from("/bin/launchctl"),
            vec![
                "kickstart".to_owned(),
                "-k".to_owned(),
                GATEWAY_JOB.to_owned(),
            ],
            Some(BTreeMap::new()),
        ))
    } else {
        Ok((
            PathBuf::from("/usr/bin/sudo"),
            vec![
                "-n".to_owned(),
                "/usr/bin/systemctl".to_owned(),
                "restart".to_owned(),
                VPS_GATEWAY_UNIT.to_owned(),
            ],
            None,
        ))
    }
}

pub(super) async fn execute(
    supervisor: &Supervisor,
    operation: &FixedOperation,
) -> Result<ProcessOutput, RuntimeError> {
    match operation {
        FixedOperation::GatewayListenerRead => {
            let spec = gateway_spec(supervisor, listener_spec(supervisor)?, operation)?;
            supervisor
                .run_fixtureable_fixed_spec(operation, FixedFixturePhase::Main, &spec)
                .await
        }
        FixedOperation::GatewayJobRead => {
            let spec = gateway_spec(supervisor, job_spec(supervisor)?, operation)?;
            supervisor
                .run_fixtureable_fixed_spec(operation, FixedFixturePhase::Main, &spec)
                .await
        }
        FixedOperation::GatewayUnitRead => {
            let spec = gateway_spec(supervisor, unit_spec()?, operation)?;
            supervisor
                .run_fixtureable_fixed_spec(operation, FixedFixturePhase::Main, &spec)
                .await
        }
        FixedOperation::GatewayEnsureStart => {
            let spec = gateway_spec(supervisor, ensure_start_spec()?, operation)?;
            supervisor
                .run_fixtureable_fixed_spec(operation, FixedFixturePhase::Main, &spec)
                .await
        }
        FixedOperation::GatewayRestart => {
            let spec = gateway_spec(supervisor, restart_spec()?, operation)?;
            supervisor
                .run_fixtureable_fixed_spec(operation, FixedFixturePhase::Main, &spec)
                .await
        }
        FixedOperation::MacGatewayDefinitionReload => mac_reload(supervisor).await,
        _ => Err(RuntimeError::InvalidRequest),
    }
}

fn gateway_spec(
    _supervisor: &Supervisor,
    parts: (PathBuf, Vec<String>, Option<BTreeMap<String, String>>),
    operation: &FixedOperation,
) -> Result<ProcessSpec, RuntimeError> {
    let (program, args, env) = parts;
    Ok(ProcessSpec {
        program,
        args,
        timeout: fixed_timeout(operation),
        stdin: None,
        max_output_bytes: MAX_BROKER_OUTPUT_BYTES,
        env,
    })
}

async fn mac_reload(supervisor: &Supervisor) -> Result<ProcessOutput, RuntimeError> {
    if !cfg!(target_os = "macos") {
        return Err(RuntimeError::InvalidRequest);
    }
    let bootout = launchctl(vec!["bootout".to_owned(), GATEWAY_JOB.to_owned()], 15);
    let operation = FixedOperation::MacGatewayDefinitionReload;
    let _ = supervisor
        .run_fixtureable_fixed_spec(&operation, FixedFixturePhase::GatewayBootout, &bootout)
        .await?;
    let bootstrap = launchctl(
        vec![
            "bootstrap".to_owned(),
            "gui/501".to_owned(),
            GATEWAY_PLIST.to_owned(),
        ],
        15,
    );
    let output = supervisor
        .run_fixtureable_fixed_spec(&operation, FixedFixturePhase::GatewayBootstrap, &bootstrap)
        .await?;
    if output.timed_out || output.code != Some(0) {
        return Ok(output);
    }
    supervisor
        .run_fixtureable_fixed_spec(
            &operation,
            FixedFixturePhase::GatewayVerify,
            &launchctl(vec!["print".to_owned(), GATEWAY_JOB.to_owned()], 15),
        )
        .await
}

fn launchctl(args: Vec<String>, seconds: u64) -> ProcessSpec {
    ProcessSpec {
        program: PathBuf::from("/bin/launchctl"),
        args,
        timeout: Duration::from_secs(seconds),
        stdin: None,
        max_output_bytes: MAX_BROKER_OUTPUT_BYTES,
        env: None,
    }
}

pub(super) async fn external_repair(
    supervisor: &Supervisor,
    profile: ProfileId,
    timeout_ms: u64,
) -> Result<ProcessOutput, RuntimeError> {
    let root = match supervisor.grant.target() {
        ExecutionTarget::Remote(host) => PathBuf::from(host_config(host).gateway_repo),
        ExecutionTarget::LocalPi => return Err(RuntimeError::InvalidRequest),
    };
    #[cfg(debug_assertions)]
    let root = if supervisor.fixture_fixed.is_some() {
        let host = match supervisor.grant.target() {
            ExecutionTarget::Remote(host) => host_config(host),
            ExecutionTarget::LocalPi => return Err(RuntimeError::InvalidRequest),
        };
        supervisor.grant.home().join(
            Path::new(host.gateway_repo)
                .strip_prefix(host.home)
                .map_err(|_| RuntimeError::InvalidRequest)?,
        )
    } else {
        root
    };
    external_repair_at(supervisor, &root, profile, timeout_ms).await
}

async fn external_repair_at(
    supervisor: &Supervisor,
    root: &Path,
    profile: ProfileId,
    timeout_ms: u64,
) -> Result<ProcessOutput, RuntimeError> {
    if profile != ProfileId::Primary {
        return Err(RuntimeError::InvalidRequest);
    }
    let root = fs::canonicalize(root).map_err(|_| RuntimeError::InvalidRequest)?;
    let leaf = profile_path(supervisor.grant.home(), profile);
    require_regular_owned(&leaf)?;
    let database = root.join(".data/kv-bun.sqlite3");
    require_regular_owned(&database)?;
    let release = resolve_release(&root)?;
    let manifest_bytes =
        fs::read(release.join(".uos-release.json")).map_err(|_| RuntimeError::InvalidRequest)?;
    let manifest: serde_json::Value =
        serde_json::from_slice(&manifest_bytes).map_err(|_| RuntimeError::InvalidRequest)?;
    let manifest_sha = release
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|sha| {
            sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
        .ok_or(RuntimeError::InvalidRequest)?;
    let platform = if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    };
    if manifest.get("schema").and_then(serde_json::Value::as_u64) != Some(3)
        || manifest.get("git_sha").and_then(serde_json::Value::as_str) != Some(manifest_sha)
        || manifest.get("platform").and_then(serde_json::Value::as_str) != Some(platform)
        || manifest
            .get("architecture")
            .and_then(serde_json::Value::as_str)
            != Some("arm64")
        || manifest
            .get("native_kv")
            .and_then(serde_json::Value::as_object)
            .is_none()
    {
        return Err(RuntimeError::InvalidRequest);
    }
    let runtime = manifest
        .get("runtime")
        .and_then(serde_json::Value::as_object)
        .ok_or(RuntimeError::InvalidRequest)?;
    let version = runtime
        .get("version")
        .and_then(serde_json::Value::as_str)
        .ok_or(RuntimeError::InvalidRequest)?;
    let runtime_sha = runtime
        .get("binarySha256")
        .and_then(serde_json::Value::as_str)
        .filter(|sha| {
            sha.len() == 64 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
        .ok_or(RuntimeError::InvalidRequest)?;
    let runtime_path = root
        .join(".data/runtimes/bun")
        .join(format!("{platform}-arm64"))
        .join(format!("{version}-{runtime_sha}"))
        .join("bun");
    require_regular_owned(&runtime_path)?;
    if sha256_file(&runtime_path).map_err(|_| RuntimeError::InvalidRequest)? != runtime_sha {
        return Err(RuntimeError::InvalidRequest);
    }
    let config = root.join("ops/runtime-bunfig.toml");
    require_regular_owned(&config)?;
    let bridge = supervisor
        .release
        .root
        .join("ops/gateway-repair-bridge.mjs");
    require_regular_owned(&bridge)?;
    let mut env = BTreeMap::new();
    env.insert(
        "HOME".to_owned(),
        supervisor.grant.home().to_string_lossy().into_owned(),
    );
    env.insert("TMPDIR".to_owned(), "/tmp".to_owned());
    env.insert("LANG".to_owned(), "C".to_owned());
    env.insert(
        "WATCHDOG_GATEWAY_RELEASE".to_owned(),
        release.to_string_lossy().into_owned(),
    );
    let spec = ProcessSpec {
        program: runtime_path,
        args: vec![
            format!("--config={}", config.to_string_lossy()),
            "--no-env-file".to_owned(),
            "--no-install".to_owned(),
            bridge.to_string_lossy().into_owned(),
            "--apply".to_owned(),
            "--json".to_owned(),
            "--auth-json".to_owned(),
            leaf.to_string_lossy().into_owned(),
            "--kv".to_owned(),
            database.to_string_lossy().into_owned(),
        ],
        timeout: Duration::from_millis(timeout_ms.clamp(1, 120_000)),
        stdin: None,
        max_output_bytes: MAX_BROKER_OUTPUT_BYTES,
        env: Some(env),
    };
    supervisor
        .run_fixtureable_fixed_spec(
            &FixedOperation::ExternalOnlyGatewayPoolRepair {
                profile,
                timeout_ms,
            },
            FixedFixturePhase::Main,
            &spec,
        )
        .await
}

fn resolve_release(root: &Path) -> Result<PathBuf, RuntimeError> {
    let current = root.join(".data/current");
    let target = fs::read_link(&current).map_err(|_| RuntimeError::InvalidRequest)?;
    let target = if target.is_absolute() {
        target
    } else {
        current
            .parent()
            .ok_or(RuntimeError::InvalidRequest)?
            .join(target)
    };
    let release = fs::canonicalize(target).map_err(|_| RuntimeError::InvalidRequest)?;
    let releases =
        fs::canonicalize(root.join(".data/releases")).map_err(|_| RuntimeError::InvalidRequest)?;
    if !release.starts_with(&releases) || release.parent() != Some(releases.as_path()) {
        return Err(RuntimeError::InvalidRequest);
    }
    Ok(release)
}

fn require_regular_owned(path: &Path) -> Result<(), RuntimeError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| RuntimeError::InvalidRequest)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(RuntimeError::InvalidRequest);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::broker::Supervisor;
    use crate::platform::grant_for_fixture;
    use crate::platform::transport::{Endpoints, Transport};
    use crate::platform::PlatformRole;
    use crate::verb::HelperInvocation;
    use crate::HostId;
    use std::os::unix::fs::PermissionsExt;

    fn exec(path: &Path, bytes: &[u8], mode: u32) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
        let mut permissions = fs::metadata(path).unwrap().permissions();
        permissions.set_mode(mode);
        fs::set_permissions(path, permissions).unwrap();
    }

    async fn fixture() -> (tempfile::TempDir, Supervisor, PathBuf, PathBuf) {
        let fixture = tempfile::Builder::new()
            .prefix("wd-gateway-repair-")
            .tempdir_in("/tmp")
            .unwrap();
        let root = fixture.path().join("gateway");
        let home = fixture.path().join("home");
        let release_root = fixture.path().join("watchdog-release");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(release_root.join("ops")).unwrap();
        let profile = crate::ProfileId::Primary;
        let leaf = profile_path(&home, profile);
        exec(&leaf, br#"{"tokens":{"account_id":"fixture"}}"#, 0o600);
        let sha = "a".repeat(40);
        let release = root.join(".data/releases").join(&sha);
        fs::create_dir_all(&release).unwrap();
        let platform = if cfg!(target_os = "macos") {
            "darwin"
        } else {
            "linux"
        };
        let config = root.join("ops/runtime-bunfig.toml");
        exec(&config, b"", 0o644);
        let runtime = root
            .join(".data/runtimes/bun")
            .join(format!("{platform}-arm64/1.4.0-runtimehash"))
            .join("bun");
        exec(
            &runtime,
            br#"#!/bin/sh
printf '%s\n' "$WATCHDOG_GATEWAY_RELEASE" > "$HOME/bridge-release.log"
printf '%s\n' "$@" > "$HOME/bridge-args.log"
exit 0
"#,
            0o755,
        );
        let runtime_sha = sha256_file(&runtime).unwrap();
        let final_runtime = root
            .join(".data/runtimes/bun")
            .join(format!("{platform}-arm64/1.4.0-{runtime_sha}"))
            .join("bun");
        fs::create_dir_all(final_runtime.parent().unwrap()).unwrap();
        fs::rename(&runtime, &final_runtime).unwrap();
        let manifest = serde_json::json!({
            "schema": 3,
            "git_sha": sha,
            "platform": platform,
            "architecture": "arm64",
            "native_kv": {},
            "runtime": {
                "version": "1.4.0",
                "platform": platform,
                "arch": "arm64",
                "binarySha256": runtime_sha
            }
        });
        fs::write(
            release.join(".uos-release.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        std::os::unix::fs::symlink(&release, root.join(".data/current")).unwrap();
        exec(
            &root.join(".data/kv-bun.sqlite3"),
            b"fixture-database",
            0o644,
        );
        exec(
            &release_root.join("ops/gateway-repair-bridge.mjs"),
            b"fixture-bridge",
            0o644,
        );
        let target = if cfg!(target_os = "macos") {
            ExecutionTarget::Remote(HostId::Mac)
        } else {
            ExecutionTarget::Remote(HostId::Vps)
        };
        let grant = grant_for_fixture(
            home.clone(),
            target,
            PlatformRole::Helper,
            HelperInvocation::GatewayPoolRepair,
            vec![home.clone()],
            vec![home],
        );
        let supervisor = Supervisor::fixture(
            grant,
            crate::host::NativeRelease {
                pin: crate::ReleasePin::new("a".repeat(40), "b".repeat(64), target.native_target())
                    .unwrap(),
                controller: release_root.join("run-controller"),
                helper: release_root.join("run-helper"),
                root: release_root,
            },
            Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
        );
        (fixture, supervisor, root, leaf)
    }

    #[tokio::test]
    async fn external_repair_uses_pinned_bun_fixed_leaf_and_bridge() {
        let (fixture, supervisor, root, leaf) = fixture().await;
        let output = external_repair_at(&supervisor, &root, crate::ProfileId::Primary, 120_000)
            .await
            .unwrap();
        assert_eq!(output.code, Some(0));
        let args = fs::read_to_string(fixture.path().join("home/bridge-args.log")).unwrap();
        assert!(args.contains("--auth-json"));
        assert!(args.contains(leaf.to_str().unwrap()));
        assert!(args.contains("--kv"));
        assert!(args.contains("kv-bun.sqlite3"));
        assert!(args.contains("--apply"));
        assert!(args.contains("--json"));
        let release = fs::read_to_string(fixture.path().join("home/bridge-release.log")).unwrap();
        assert!(release.contains(".data/releases/"));
    }

    #[tokio::test]
    async fn external_repair_refuses_non_external_profiles() {
        let (_fixture, supervisor, root, _leaf) = fixture().await;
        assert_eq!(
            external_repair_at(&supervisor, &root, crate::ProfileId::Pavlovcik, 120_000,)
                .await
                .unwrap_err(),
            RuntimeError::InvalidRequest
        );
    }

    #[test]
    fn selector_escape_is_refused() {
        let fixture = tempfile::Builder::new()
            .prefix("wd-gateway-selector-")
            .tempdir_in("/tmp")
            .unwrap();
        fs::create_dir_all(fixture.path().join(".data/releases")).unwrap();
        std::os::unix::fs::symlink("/tmp", fixture.path().join(".data/current")).unwrap();
        assert!(resolve_release(fixture.path()).is_err());
    }

    #[tokio::test]
    async fn relative_selector_reaches_only_the_pinned_external_bridge() {
        let (fixture, supervisor, root, _leaf) = fixture().await;
        let current = root.join(".data/current");
        let release = fs::read_link(&current).unwrap();
        fs::remove_file(&current).unwrap();
        std::os::unix::fs::symlink(
            Path::new("releases").join(release.file_name().unwrap()),
            &current,
        )
        .unwrap();
        let release = fs::canonicalize(release).unwrap();
        let output = external_repair_at(&supervisor, &root, crate::ProfileId::Primary, 120_000)
            .await
            .unwrap();
        assert_eq!(output.code, Some(0));
        assert_eq!(
            fs::read_to_string(fixture.path().join("home/bridge-release.log"))
                .unwrap()
                .trim(),
            release.to_str().unwrap()
        );
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(release.join(".uos-release.json")).unwrap()).unwrap();
        let platform = if cfg!(target_os = "macos") {
            "darwin"
        } else {
            "linux"
        };
        let runtime = root.join(".data/runtimes/bun").join(format!(
            "{platform}-arm64/{}-{}/bun",
            manifest["runtime"]["version"].as_str().unwrap(),
            manifest["runtime"]["binarySha256"].as_str().unwrap(),
        ));
        fs::write(runtime, b"tampered runtime").unwrap();
        assert_eq!(
            external_repair_at(&supervisor, &root, crate::ProfileId::Primary, 120_000)
                .await
                .unwrap_err(),
            RuntimeError::InvalidRequest,
        );
        fs::create_dir_all(root.join("outside")).unwrap();
        fs::create_dir_all(release.join("nested")).unwrap();
        std::os::unix::fs::symlink(root.join("outside"), root.join(".data/releases/escaped"))
            .unwrap();
        for target in [
            PathBuf::from("/tmp"),
            PathBuf::from("../outside"),
            PathBuf::from("releases/escaped"),
            PathBuf::from("releases")
                .join(release.file_name().unwrap())
                .join("nested"),
        ] {
            fs::remove_file(&current).unwrap();
            std::os::unix::fs::symlink(target, &current).unwrap();
            assert!(resolve_release(&root).is_err());
        }
    }
}
