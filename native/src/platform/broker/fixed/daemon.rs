//! Native-owner, remote-control and registered service-launcher effects.

use super::{fixed_timeout, FixedFixturePhase, Supervisor, MAX_BROKER_OUTPUT_BYTES};
use crate::process::{ProcessOutput, ProcessSpec};
use crate::runtime::{DaemonLauncherAction, FixedOperation, RuntimeError};
use std::path::PathBuf;
use std::time::Duration;

const MAC_DAEMON_JOB: &str = "gui/501/com.openai.codex-remote-daemon";
const MAC_DAEMON_PLIST: &str =
    "/Users/nv/Library/LaunchAgents/com.openai.codex-remote-daemon.plist";
const LINUX_DAEMON_UNIT: &str = "codex-remote-daemon.service";

pub(super) async fn native_owner(
    supervisor: &Supervisor,
    profile: crate::ProfileId,
    start: bool,
) -> Result<ProcessOutput, RuntimeError> {
    let operation = if start {
        FixedOperation::NativeOwnerDaemonStart { profile }
    } else {
        FixedOperation::NativeOwnerDaemonStop { profile }
    };
    let spec = supervisor.fixed_spec(&operation)?;
    supervisor.run_fixed_spec(&spec).await
}

pub(super) async fn native_remote(
    supervisor: &Supervisor,
    profile: crate::ProfileId,
    operation: &FixedOperation,
) -> Result<ProcessOutput, RuntimeError> {
    let operation = FixedOperation::match_remote(profile, operation);
    let spec = supervisor.fixed_spec(&operation)?;
    supervisor
        .run_fixtureable_fixed_spec(&operation, FixedFixturePhase::Main, &spec)
        .await
}

pub(super) fn launcher_spec(
    _supervisor: &Supervisor,
    action: DaemonLauncherAction,
) -> Result<
    (
        PathBuf,
        Vec<String>,
        Option<std::collections::BTreeMap<String, String>>,
    ),
    RuntimeError,
> {
    if cfg!(target_os = "macos") {
        let args = match action {
            DaemonLauncherAction::Start => vec!["kickstart".to_owned(), MAC_DAEMON_JOB.to_owned()],
            DaemonLauncherAction::Restart | DaemonLauncherAction::Kickstart => {
                vec![
                    "kickstart".to_owned(),
                    "-k".to_owned(),
                    MAC_DAEMON_JOB.to_owned(),
                ]
            }
            DaemonLauncherAction::Stop => return Err(RuntimeError::InvalidRequest),
        };
        Ok((PathBuf::from("/bin/launchctl"), args, None))
    } else {
        let verb = match action {
            DaemonLauncherAction::Start => "start",
            DaemonLauncherAction::Restart => "restart",
            DaemonLauncherAction::Stop | DaemonLauncherAction::Kickstart => {
                return Err(RuntimeError::InvalidRequest)
            }
        };
        Ok((
            PathBuf::from("/usr/bin/systemctl"),
            vec![
                "--user".to_owned(),
                verb.to_owned(),
                LINUX_DAEMON_UNIT.to_owned(),
            ],
            None,
        ))
    }
}

pub(super) async fn launcher(
    supervisor: &Supervisor,
    action: DaemonLauncherAction,
) -> Result<ProcessOutput, RuntimeError> {
    let (program, args, env) = launcher_spec(supervisor, action)?;
    let timeout = fixed_timeout(&FixedOperation::DaemonLauncher { action });
    let spec = ProcessSpec {
        program,
        args: args.clone(),
        timeout,
        stdin: None,
        max_output_bytes: MAX_BROKER_OUTPUT_BYTES,
        env: env.clone(),
    };
    let operation = FixedOperation::DaemonLauncher { action };
    let first = supervisor
        .run_fixtureable_fixed_spec(&operation, FixedFixturePhase::Main, &spec)
        .await?;
    if !cfg!(target_os = "macos") || first.timed_out || first.code == Some(0) {
        return Ok(first);
    }
    let bootstrap = ProcessSpec {
        program: PathBuf::from("/bin/launchctl"),
        args: vec![
            "bootstrap".to_owned(),
            "gui/501".to_owned(),
            MAC_DAEMON_PLIST.to_owned(),
        ],
        timeout: Duration::from_secs(30),
        stdin: None,
        max_output_bytes: MAX_BROKER_OUTPUT_BYTES,
        env,
    };
    let boot = supervisor
        .run_fixtureable_fixed_spec(&operation, FixedFixturePhase::DaemonBootstrap, &bootstrap)
        .await?;
    if boot.timed_out || boot.code != Some(0) {
        return Ok(boot);
    }
    let retry = ProcessSpec {
        program: PathBuf::from("/bin/launchctl"),
        args,
        timeout,
        stdin: None,
        max_output_bytes: MAX_BROKER_OUTPUT_BYTES,
        env: None,
    };
    supervisor
        .run_fixtureable_fixed_spec(&operation, FixedFixturePhase::DaemonRetry, &retry)
        .await
}

impl FixedOperation {
    fn match_remote(profile: crate::ProfileId, operation: &FixedOperation) -> FixedOperation {
        match operation {
            FixedOperation::NativeRemoteStop { .. } => FixedOperation::NativeRemoteStop { profile },
            FixedOperation::NativeRemoteRecover { .. } => {
                FixedOperation::NativeRemoteRecover { profile }
            }
            _ => FixedOperation::NativeRemoteEnable { profile },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launcher_argv_is_registered_and_bounded() {
        let (_program, start, _) =
            launcher_spec(&supervisor_for_test(), DaemonLauncherAction::Start).unwrap();
        let (_program, restart, _) =
            launcher_spec(&supervisor_for_test(), DaemonLauncherAction::Restart).unwrap();
        if cfg!(target_os = "macos") {
            assert_eq!(
                start,
                ["kickstart", "gui/501/com.openai.codex-remote-daemon"]
            );
            assert_eq!(
                restart,
                ["kickstart", "-k", "gui/501/com.openai.codex-remote-daemon"]
            );
        } else {
            assert_eq!(start, ["--user", "start", "codex-remote-daemon.service"]);
            assert_eq!(
                restart,
                ["--user", "restart", "codex-remote-daemon.service"]
            );
        }
        assert!(launcher_spec(&supervisor_for_test(), DaemonLauncherAction::Stop).is_err());
    }

    fn supervisor_for_test() -> Supervisor {
        let target = if cfg!(target_os = "macos") {
            crate::ExecutionTarget::Remote(crate::HostId::Mac)
        } else {
            crate::ExecutionTarget::Remote(crate::HostId::Vps)
        };
        let grant = crate::platform::worker_grant(
            target,
            crate::platform::PlatformRole::Helper,
            Some(crate::verb::HelperInvocation::RestartDaemon),
        )
        .unwrap();
        let root = std::path::PathBuf::from("/tmp/fixture-release");
        Supervisor::fixture(
            grant,
            crate::host::NativeRelease {
                pin: crate::ReleasePin::new("a".repeat(40), "b".repeat(64), target.native_target())
                    .unwrap(),
                controller: root.join("run-controller"),
                helper: root.join("run-helper"),
                root,
            },
            crate::platform::transport::Transport::new(
                crate::platform::transport::Endpoints::fixture("http://127.0.0.1:1"),
            )
            .unwrap(),
        )
    }
}
