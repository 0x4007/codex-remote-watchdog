//! Fixed SSH argument generation for the closed helper vocabulary.
//!
//! OpenSSH ultimately hands the remote command to a shell, so this module never
//! accepts caller-provided text. Targets and the helper entrypoint are constants;
//! verb arguments come from a typed invocation and strict hexadecimal/decimal
//! values only.

use crate::host::{host_config, release_root, HostId, ReleasePin, HELPER_PROGRAM};
use crate::verb::HelperInvocation;
use crate::verb::Verb;

pub const SSH_PROGRAM: &str = "/usr/bin/ssh";
pub const SSH_COMMON_ARGS: [&str; 10] = [
    "-o",
    "BatchMode=yes",
    "-o",
    "ConnectTimeout=8",
    "-o",
    "ServerAliveInterval=5",
    "-o",
    "ServerAliveCountMax=1",
    "-o",
    "ConnectionAttempts=1",
];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SshError {
    #[error("SSH target contains unsafe characters")]
    UnsafeTarget,
    #[error("helper path contains unsafe characters")]
    UnsafeHelper,
    #[error("remote helper argument contains unsafe characters")]
    UnsafeArgument,
    #[error("release target does not match the SSH host")]
    MixedReleaseTarget,
}

/// Build `/usr/bin/ssh <common> <target> <native-release-helper> <verb> [typed args]`.
pub fn ssh_argv(
    host: HostId,
    release: &ReleasePin,
    invocation: &HelperInvocation,
) -> Result<Vec<String>, SshError> {
    let config = host_config(host);
    if release.target != host.native_target() {
        return Err(SshError::MixedReleaseTarget);
    }
    if !safe_remote_token(config.ssh_target, false) {
        return Err(SshError::UnsafeTarget);
    }
    let helper = release_root(config.home, release).join(HELPER_PROGRAM);
    let helper = helper.to_string_lossy();
    if !safe_remote_token(&helper, true) {
        return Err(SshError::UnsafeHelper);
    }
    let mut argv = Vec::with_capacity(4 + SSH_COMMON_ARGS.len());
    argv.push(SSH_PROGRAM.to_owned());
    argv.extend(SSH_COMMON_ARGS.into_iter().map(str::to_owned));
    argv.push(config.ssh_target.to_owned());
    if host == HostId::Vps && vps_wrapped(invocation.verb()) {
        argv.extend(vps_wrapper(config.home, invocation.verb()));
    }
    argv.push(helper.into_owned());
    for (index, arg) in invocation.remote_args().into_iter().enumerate() {
        let absence_sentinel = index == 2
            && arg == "-"
            && matches!(
                invocation,
                HelperInvocation::Import {
                    expected_sha256: None,
                    ..
                }
            );
        if !absence_sentinel && !safe_remote_token(&arg, false) {
            return Err(SshError::UnsafeArgument);
        }
        argv.push(arg);
    }
    Ok(argv)
}

/// Exact deployment-selected VPS whole-invocation wrapper. `update` and the
/// mutating/service-manager verbs remain intentionally unwrapped, matching the
/// deployed `sandboxable` set based on the same verb needs.
pub fn vps_wrapped(verb: Verb) -> bool {
    matches!(
        verb,
        Verb::Inspect
            | Verb::Probe
            | Verb::Cycle
            | Verb::Validate
            | Verb::ValidateAll
            | Verb::Export
            | Verb::Logs
            | Verb::GatewayPoolRepair
    )
}

/// Exact `ReadWritePaths` derived from the legacy Deno write scope for the
/// wrapped verb. The list is constants and fixed host paths only.
pub fn vps_wrapper_write_paths(home: &str, verb: Verb) -> Vec<String> {
    match verb {
        Verb::Probe | Verb::Cycle => {
            vec![format!(
                "{home}/.codex/app-server-control/app-server-control.sock"
            )]
        }
        Verb::GatewayPoolRepair => vec![
            format!("{home}/repos/ubiquity/ai.ubq.fi/.data"),
            format!("{home}/.codex"),
            format!("{home}/.codex-pavlovcik"),
            format!("{home}/.local/state/codex-remote-watchdog"),
        ],
        _ => Vec::new(),
    }
}

fn vps_wrapper(home: &str, verb: Verb) -> Vec<String> {
    let mut args = vec![
        "systemd-run".to_owned(),
        "--user".to_owned(),
        "--wait".to_owned(),
        "--pipe".to_owned(),
        "--collect".to_owned(),
        "--property=PrivateUsers=yes".to_owned(),
        "--property=ProtectSystem=strict".to_owned(),
        "--property=ProtectHome=read-only".to_owned(),
    ];
    for path in vps_wrapper_write_paths(home, verb) {
        args.push(format!("--property=ReadWritePaths=-{path}"));
    }
    args.push(format!("--setenv=HOME={home}"));
    args.push("--".to_owned());
    args
}

fn safe_remote_token(value: &str, allow_slash: bool) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'@' | b'.' | b'_' | b'-')
                || (allow_slash && byte == b'/')
        })
}
