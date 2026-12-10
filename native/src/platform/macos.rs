//! Deny-default macOS Seatbelt plans.
//!
//! Profiles are immutable package files. Runtime supplies only canonical paths
//! through sandbox-exec parameters; it never edits or synthesizes a profile.

use crate::host::{profile_config_home, release_root, state_root, ExecutionTarget};
use crate::platform::{PlatformRole, WorkerGrant};
use crate::verb::VerbNeed;
use std::path::{Path, PathBuf};

pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";
pub const PROFILE_READ: &str = "read.sb";
pub const PROFILE_STATE_WRITE: &str = "state-write.sb";
pub const PROFILE_CREDENTIALS_WRITE: &str = "credentials-write.sb";
pub const PROFILE_CONFIG_WRITE: &str = "config-write.sb";
pub const PROFILE_GATEWAY_READ: &str = "gateway-read.sb";
pub const PROFILE_GATEWAY_WRITE: &str = "gateway-write.sb";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatbeltPlan {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub profile: PathBuf,
}

pub fn profile_name(grant: &WorkerGrant) -> &'static str {
    let needs = grant.needs();
    if grant.role() == PlatformRole::Controller || needs.contains(&VerbNeed::Interpreter) {
        return PROFILE_CREDENTIALS_WRITE;
    }
    if grant.invocation().is_some_and(|invocation| {
        matches!(
            invocation,
            crate::verb::HelperInvocation::Recover
                | crate::verb::HelperInvocation::RestartDaemon
                | crate::verb::HelperInvocation::GatewayReload
        )
    }) {
        return PROFILE_STATE_WRITE;
    }
    if needs.contains(&VerbNeed::ScriptWrite) {
        return PROFILE_GATEWAY_WRITE;
    }
    if needs.contains(&VerbNeed::ScriptRoot) {
        return PROFILE_GATEWAY_READ;
    }
    if needs.contains(&VerbNeed::CodexCredentialsWrite) {
        if grant
            .invocation()
            .is_some_and(|invocation| invocation.verb() == crate::verb::Verb::ConfigEnsure)
        {
            return PROFILE_CONFIG_WRITE;
        }
        return PROFILE_CREDENTIALS_WRITE;
    }
    PROFILE_READ
}

pub fn plan(
    grant: &WorkerGrant,
    worker: &Path,
    release: &Path,
    policy_root: &Path,
) -> Result<SeatbeltPlan, String> {
    if !cfg!(target_os = "macos") {
        return Err("Seatbelt is unavailable on this target".to_owned());
    }
    let worker = canonical_regular(worker)?;
    let release = canonical_directory(release)?;
    let policy_root = canonical_directory(policy_root)?;
    let profile = canonical_regular(&policy_root.join(profile_name(grant)))?;
    let home = grant.home().to_path_buf();
    let empty = PathBuf::from("/var/empty");
    let allowed_read = |path: &Path| grant.read_roots().iter().any(|root| root == path);
    let allowed_write = |path: &Path| grant.write_roots().iter().any(|root| root == path);
    let primary = profile_config_home(&home, crate::ProfileId::Primary);
    let pavlovcik = profile_config_home(&home, crate::ProfileId::Pavlovcik);
    let state = state_root(&home);
    let daemon_log = home.join(".codex/app-server-daemon");
    let gateway = match grant.target() {
        ExecutionTarget::Remote(crate::HostId::Mac) => {
            let host = crate::host::host_config(crate::HostId::Mac);
            home.join(
                Path::new(host.gateway_repo)
                    .strip_prefix(host.home)
                    .map_err(|_| "fixed gateway root is outside its host home")?,
            )
        }
        _ => empty.clone(),
    };
    let gateway_plist = home.join("Library/LaunchAgents/com.ubiquity.ai.local.plist");
    let params = [
        ("WORKER", worker.clone()),
        ("RELEASE", release),
        (
            "READ_PRIMARY",
            if allowed_read(&primary) {
                primary.clone()
            } else {
                empty.clone()
            },
        ),
        (
            "READ_PAVLOVCIK",
            if allowed_read(&pavlovcik) {
                pavlovcik.clone()
            } else {
                empty.clone()
            },
        ),
        (
            "READ_STATE",
            if allowed_read(&state) {
                state.clone()
            } else {
                empty.clone()
            },
        ),
        (
            "READ_DAEMON_LOG",
            if allowed_read(&daemon_log) {
                daemon_log
            } else {
                empty.clone()
            },
        ),
        (
            "READ_GATEWAY",
            if allowed_read(&gateway) {
                gateway.clone()
            } else {
                empty.clone()
            },
        ),
        (
            "READ_GATEWAY_PLIST",
            if grant.target() == ExecutionTarget::Remote(crate::HostId::Mac)
                && allowed_read(&gateway_plist)
                && crate::gateway::inspect_trusted_plist(
                    &gateway_plist,
                    crate::gateway::GATEWAY_JOB_UID,
                )
                .trusted
            {
                gateway_plist
            } else {
                empty.clone()
            },
        ),
        (
            "WRITE_PRIMARY",
            if allowed_write(&primary) {
                primary
            } else {
                empty.clone()
            },
        ),
        (
            "WRITE_PAVLOVCIK",
            if allowed_write(&pavlovcik) {
                pavlovcik
            } else {
                empty.clone()
            },
        ),
        (
            "WRITE_STATE",
            if allowed_write(&state) {
                state
            } else {
                empty.clone()
            },
        ),
        (
            "WRITE_GATEWAY",
            if allowed_write(&gateway) {
                gateway
            } else {
                empty.clone()
            },
        ),
    ];
    let mut args = Vec::with_capacity(4 + params.len() * 2 + 2);
    args.push("-f".to_owned());
    args.push(profile.to_string_lossy().into_owned());
    for (key, value) in params {
        let value = canonical_or_literal(value)?;
        reject_profile_injection(&value)?;
        args.push("-D".to_owned());
        args.push(format!("{key}={value}"));
    }
    args.push(worker.to_string_lossy().into_owned());
    Ok(SeatbeltPlan {
        program: PathBuf::from(SANDBOX_EXEC),
        args,
        profile,
    })
}

fn canonical_regular(path: &Path) -> Result<PathBuf, String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("worker/profile is not a regular non-symlink file".to_owned());
    }
    std::fs::canonicalize(path).map_err(|error| error.to_string())
}

fn canonical_directory(path: &Path) -> Result<PathBuf, String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("policy/release root is not a regular non-symlink directory".to_owned());
    }
    std::fs::canonicalize(path).map_err(|error| error.to_string())
}

fn canonical_or_literal(path: PathBuf) -> Result<String, String> {
    match std::fs::canonicalize(&path) {
        Ok(canonical) => Ok(canonical.to_string_lossy().into_owned()),
        Err(_) => {
            if path.is_absolute() {
                Ok(path.to_string_lossy().into_owned())
            } else {
                Err("sandbox parameter is not absolute".to_owned())
            }
        }
    }
}

fn reject_profile_injection(value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.bytes().any(|byte| byte.is_ascii_control())
        || value.contains('"')
        || value.contains('\\')
    {
        return Err("unsafe Seatbelt parameter".to_owned());
    }
    Ok(())
}

#[allow(dead_code)]
fn release_for(target: ExecutionTarget, pin: &crate::ReleasePin) -> PathBuf {
    release_root(target.home(), pin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::worker_grant;
    use crate::verb::HelperInvocation;

    #[test]
    fn profiles_are_deny_default_and_never_grant_broad_execution_or_network() {
        for profile in [
            PROFILE_READ,
            PROFILE_STATE_WRITE,
            PROFILE_CREDENTIALS_WRITE,
            PROFILE_CONFIG_WRITE,
            PROFILE_GATEWAY_READ,
            PROFILE_GATEWAY_WRITE,
        ] {
            let text = std::fs::read_to_string(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("policies/macos")
                    .join(profile),
            )
            .unwrap();
            assert!(text.contains("(deny default)"));
            assert!(text.contains("(allow process-exec (literal (param \"WORKER\")))"));
            assert!(!text.contains("(allow network"));
            assert!(!text.contains("(allow process-exec)"));
        }
    }

    #[test]
    fn removed_roots_become_empty_parameters_in_the_immutable_profile() {
        let fixture = tempfile::Builder::new()
            .prefix("wd-mac-plan-")
            .tempdir_in("/tmp")
            .unwrap();
        let home = fixture.path().join("home");
        let profile = home.join(".codex");
        std::fs::create_dir_all(&profile).unwrap();
        let worker = fixture.path().join("worker");
        std::fs::write(&worker, b"worker").unwrap();
        let release = fixture.path().join("release");
        std::fs::create_dir_all(&release).unwrap();
        let policy_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/macos");
        let enabled = crate::platform::grant_for_fixture(
            home.clone(),
            ExecutionTarget::Remote(crate::HostId::Mac),
            PlatformRole::Helper,
            HelperInvocation::ConfigEnsure,
            vec![profile.clone()],
            vec![profile.clone()],
        );
        let enabled_plan = plan(&enabled, &worker, &release, &policy_root).unwrap();
        let joined = enabled_plan.args.join("\n");
        assert!(joined.contains(&format!(
            "READ_PRIMARY={}",
            std::fs::canonicalize(&profile).unwrap().display()
        )));
        assert!(joined.contains(&format!(
            "WRITE_PRIMARY={}",
            std::fs::canonicalize(&profile).unwrap().display()
        )));

        let removed = crate::platform::grant_for_fixture(
            home,
            ExecutionTarget::Remote(crate::HostId::Mac),
            PlatformRole::Helper,
            HelperInvocation::ConfigEnsure,
            Vec::new(),
            Vec::new(),
        );
        let plan = plan(&removed, &worker, &release, &policy_root).unwrap();
        let joined = plan.args.join("\n");
        let empty = std::fs::canonicalize("/var/empty").unwrap();
        assert!(joined.contains(&format!("READ_PRIMARY={}", empty.display())));
        assert!(joined.contains(&format!("WRITE_PRIMARY={}", empty.display())));
    }

    #[test]
    fn capability_removal_selects_a_stricter_profile() {
        let read = worker_grant(
            ExecutionTarget::Remote(crate::HostId::Mac),
            PlatformRole::Worker,
            Some(HelperInvocation::Inspect),
        )
        .unwrap();
        assert_eq!(profile_name(&read), PROFILE_READ);
        let write = worker_grant(
            ExecutionTarget::Remote(crate::HostId::Mac),
            PlatformRole::Worker,
            Some(HelperInvocation::ConfigEnsure),
        )
        .unwrap();
        assert_eq!(profile_name(&write), PROFILE_CONFIG_WRITE);
    }
}
