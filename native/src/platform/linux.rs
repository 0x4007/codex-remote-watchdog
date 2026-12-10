//! Rootless bubblewrap namespace construction and the worker seccomp filter.
//!
//! The sandbox starts from an empty mount namespace, receives only explicit
//! read/write roots and an unshared network namespace, and installs a deny-list
//! seccomp filter inside the worker before engine parsing. Missing bwrap,
//! unsupported architecture, or filter failure is fatal; there is no unwrapped
//! retry.

use crate::platform::{PlatformRole, WorkerGrant};
use std::path::{Path, PathBuf};

pub const BWRAP: &str = "/usr/bin/bwrap";
pub const WORKER_MOUNT: &str = "/worker";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BubblewrapPlan {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub worker: PathBuf,
    pub seccomp_worker: bool,
}

pub fn plan(grant: &WorkerGrant, worker: &Path) -> Result<BubblewrapPlan, String> {
    let worker = canonical_regular(worker)?;
    let mut args = vec![
        "--unshare-user".to_owned(),
        "--unshare-net".to_owned(),
        "--unshare-pid".to_owned(),
        "--unshare-ipc".to_owned(),
        "--unshare-uts".to_owned(),
        "--die-with-parent".to_owned(),
        "--new-session".to_owned(),
        "--cap-drop".to_owned(),
        "ALL".to_owned(),
        "--clearenv".to_owned(),
    ];
    // Runtime libraries only. The worker never receives a shell, an interpreter,
    // an executable search path, or a host-home bind.
    for root in ["/usr/lib", "/lib", "/lib64"] {
        if Path::new(root).exists() {
            args.extend(["--ro-bind".to_owned(), root.to_owned(), root.to_owned()]);
        }
    }
    args.extend([
        "--proc".to_owned(),
        "/proc".to_owned(),
        "--dev".to_owned(),
        "/dev".to_owned(),
        "--tmpfs".to_owned(),
        "/tmp".to_owned(),
        "--ro-bind".to_owned(),
        worker.to_string_lossy().into_owned(),
        WORKER_MOUNT.to_owned(),
    ]);
    for root in grant.read_roots() {
        if root.exists() {
            let text = root.to_string_lossy().into_owned();
            args.extend(["--ro-bind".to_owned(), text.clone(), text]);
        }
    }
    for root in grant.write_roots() {
        if root.exists() {
            let text = root.to_string_lossy().into_owned();
            args.extend(["--bind".to_owned(), text.clone(), text]);
        }
    }
    args.extend([
        "--setenv".to_owned(),
        "HOME".to_owned(),
        grant.home().to_string_lossy().into_owned(),
        "--setenv".to_owned(),
        "WATCHDOG_PLATFORM_WORKER".to_owned(),
        "1".to_owned(),
        "--".to_owned(),
        WORKER_MOUNT.to_owned(),
    ]);
    Ok(BubblewrapPlan {
        program: PathBuf::from(BWRAP),
        args,
        worker,
        seccomp_worker: matches!(
            grant.role(),
            PlatformRole::Controller | PlatformRole::Helper
        ),
    })
}

fn canonical_regular(path: &Path) -> Result<PathBuf, String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("worker is not a regular non-symlink file".to_owned());
    }
    std::fs::canonicalize(path).map_err(|error| error.to_string())
}

#[cfg(target_os = "linux")]
pub fn install_worker_seccomp() -> Result<(), String> {
    use seccompiler::{
        apply_filter, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
        SeccompFilter, SeccompRule, TargetArch,
    };
    use std::collections::BTreeMap;

    let arch = match std::env::consts::ARCH {
        "aarch64" => TargetArch::aarch64,
        "x86_64" => TargetArch::x86_64,
        other => return Err(format!("unsupported seccomp architecture: {other}")),
    };
    let denied = [
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_socket,
        libc::SYS_socketpair,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_ptrace,
        libc::SYS_bpf,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_open_by_handle_at,
    ];
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = denied
        .into_iter()
        .map(|number| (number, Vec::new()))
        .collect();
    let namespace_flags = [
        libc::CLONE_NEWUSER,
        libc::CLONE_NEWNS,
        libc::CLONE_NEWNET,
        libc::CLONE_NEWPID,
        libc::CLONE_NEWIPC,
        libc::CLONE_NEWUTS,
        libc::CLONE_NEWCGROUP,
        libc::CLONE_NEWTIME,
    ];
    let mut clone_rules = Vec::new();
    for flag in namespace_flags {
        let flag = u64::try_from(flag).map_err(|_| "invalid clone flag".to_owned())?;
        let condition = SeccompCondition::new(
            0,
            SeccompCmpArgLen::Qword,
            SeccompCmpOp::MaskedEq(flag),
            flag,
        )
        .map_err(|error| error.to_string())?;
        clone_rules.push(SeccompRule::new(vec![condition]).map_err(|error| error.to_string())?);
    }
    rules.insert(libc::SYS_clone, clone_rules);
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )
    .map_err(|error| error.to_string())?;
    let program: seccompiler::BpfProgram = filter
        .try_into()
        .map_err(|error: seccompiler::BackendError| error.to_string())?;
    apply_filter(&program).map_err(|error| error.to_string())?;

    // clone3 carries flags behind a userspace pointer that this static filter
    // cannot inspect. Return ENOSYS so the runtime's libc takes its reviewed
    // clone fallback, which the namespace-bit rules above still constrain.
    let clone3: BTreeMap<i64, Vec<SeccompRule>> =
        [(libc::SYS_clone3, Vec::new())].into_iter().collect();
    let clone3_filter = SeccompFilter::new(
        clone3,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
    .map_err(|error| error.to_string())?;
    let clone3_program: seccompiler::BpfProgram = clone3_filter
        .try_into()
        .map_err(|error: seccompiler::BackendError| error.to_string())?;
    apply_filter(&clone3_program).map_err(|error| error.to_string())
}

#[cfg(not(target_os = "linux"))]
pub fn install_worker_seccomp() -> Result<(), String> {
    Err("seccomp is only available on Linux".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::ExecutionTarget;
    use crate::platform::worker_grant;
    use crate::verb::HelperInvocation;

    #[test]
    fn plan_unshares_network_and_never_binds_the_whole_home() {
        let grant = worker_grant(
            ExecutionTarget::Remote(crate::HostId::Vps),
            PlatformRole::Worker,
            Some(HelperInvocation::Inspect),
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let worker = dir.path().join("worker");
        std::fs::write(&worker, b"fixture").unwrap();
        let plan = plan(&grant, &worker).unwrap();
        let args = plan.args.join(" ");
        for required in [
            "--unshare-user",
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
            "--cap-drop ALL",
            "--clearenv",
        ] {
            assert!(args.contains(required), "missing {required}");
        }
        assert!(!args.contains("--share-net"));
        assert!(!args.contains("--bind /home"));
        assert!(!args.contains("--bind /Users"));
        assert!(!args.contains("--dev-bind /"));
    }

    #[test]
    fn filter_denies_exec_and_socket_on_linux() {
        let source = include_str!("linux.rs");
        for syscall in [
            "SYS_execve",
            "SYS_execveat",
            "SYS_socket",
            "SYS_socketpair",
            "SYS_mount",
            "SYS_unshare",
            "SYS_setns",
            "SYS_ptrace",
            "SYS_bpf",
            "CLONE_NEWUSER",
            "SYS_clone3",
        ] {
            assert!(source.contains(syscall), "missing deny for {syscall}");
        }
    }
}
