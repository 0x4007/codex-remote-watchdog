//! Closed fixed-operation orchestration and exact argv construction.

mod daemon;
mod gateway;
mod socket;
mod update;

use super::{Supervisor, MAX_BROKER_OUTPUT_BYTES};
use crate::host::{host_config, profile_config_home, ExecutionTarget, ProfileId};
use crate::process::{run_bounded, ProcessError, ProcessOutput, ProcessSpec};
use crate::runtime::{FixedOperation, RuntimeError, VersionReadKind};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixedFixturePhase {
    Main,
    DaemonBootstrap,
    DaemonRetry,
    GatewayBootout,
    GatewayBootstrap,
    GatewayVerify,
    PublishSocketRecheck,
}

impl Supervisor {
    pub(super) async fn execute_fixed(
        &self,
        operation: &FixedOperation,
    ) -> Result<ProcessOutput, RuntimeError> {
        #[cfg(debug_assertions)]
        if self.fixture_fixed.is_some() && !super::fixture_fixed::supported(operation) {
            return Err(RuntimeError::Denied);
        }
        match operation {
            FixedOperation::NativeOwnerDaemonStart { profile } => {
                daemon::native_owner(self, *profile, true).await
            }
            FixedOperation::NativeOwnerDaemonStop { profile } => {
                daemon::native_owner(self, *profile, false).await
            }
            FixedOperation::NativeRemoteEnable { profile }
            | FixedOperation::NativeRemoteRecover { profile }
            | FixedOperation::NativeRemoteStop { profile } => {
                daemon::native_remote(self, *profile, operation).await
            }
            FixedOperation::DaemonLauncher { action } => daemon::launcher(self, *action).await,
            FixedOperation::CodexUpdate => update::codex_update(self).await,
            FixedOperation::BoundSocketRead { daemon_pid } => {
                socket::bound_socket_read(self, *daemon_pid).await
            }
            FixedOperation::PublishBoundSocket { daemon_pid, socket } => {
                socket::publish(self, *daemon_pid, socket.as_path()).await
            }
            FixedOperation::ClearStalePrimarySocket => socket::clear_stale_primary(self).await,
            FixedOperation::GatewayListenerRead
            | FixedOperation::GatewayJobRead
            | FixedOperation::GatewayUnitRead
            | FixedOperation::GatewayEnsureStart
            | FixedOperation::GatewayRestart
            | FixedOperation::MacGatewayDefinitionReload => gateway::execute(self, operation).await,
            FixedOperation::ExternalOnlyGatewayPoolRepair {
                profile,
                timeout_ms,
            } => gateway::external_repair(self, *profile, *timeout_ms).await,
            FixedOperation::VersionRead { .. } => {
                self.run_fixtureable_fixed_spec(
                    operation,
                    FixedFixturePhase::Main,
                    &self.fixed_spec(operation)?,
                )
                .await
            }
        }
    }

    pub(super) async fn run_fixed_spec(
        &self,
        spec: &ProcessSpec,
    ) -> Result<ProcessOutput, RuntimeError> {
        #[cfg(debug_assertions)]
        if self.fixture_fixed.is_some() {
            return Err(RuntimeError::Denied);
        }
        run_bounded(spec).await.map_err(map_process_error)
    }

    async fn run_fixtureable_fixed_spec(
        &self,
        operation: &FixedOperation,
        phase: FixedFixturePhase,
        spec: &ProcessSpec,
    ) -> Result<ProcessOutput, RuntimeError> {
        self.fixed_allowed(operation)?;
        #[cfg(debug_assertions)]
        if let Some(fixture) = &self.fixture_fixed {
            return fixture.reply(operation, phase, spec, self.grant.home());
        }
        let _ = phase;
        self.run_fixed_spec(spec).await
    }

    pub(super) fn fixed_spec(
        &self,
        operation: &FixedOperation,
    ) -> Result<ProcessSpec, RuntimeError> {
        let timeout = fixed_timeout(operation);
        if let FixedOperation::BoundSocketRead { daemon_pid } = operation {
            let mut spec = socket::read_spec(*daemon_pid)?;
            spec.timeout = timeout;
            return Ok(spec);
        }
        let (program, args, env) = match operation {
            FixedOperation::VersionRead { kind } => {
                let codex = self.resolve_codex()?;
                let args = match kind {
                    VersionReadKind::Cli => vec!["--version".to_owned()],
                    VersionReadKind::ManagedPackage => {
                        vec![
                            "app-server".to_owned(),
                            "daemon".to_owned(),
                            "version".to_owned(),
                        ]
                    }
                };
                (codex, args, self.codex_env(ProfileId::Primary))
            }
            FixedOperation::NativeOwnerDaemonStart { profile }
            | FixedOperation::NativeOwnerDaemonStop { profile } => {
                let codex = self.resolve_codex()?;
                let action = if matches!(operation, FixedOperation::NativeOwnerDaemonStart { .. }) {
                    "start"
                } else {
                    "stop"
                };
                (
                    codex,
                    vec![
                        "app-server".to_owned(),
                        "daemon".to_owned(),
                        action.to_owned(),
                    ],
                    self.codex_env(*profile),
                )
            }
            FixedOperation::NativeRemoteEnable { profile }
            | FixedOperation::NativeRemoteRecover { profile }
            | FixedOperation::NativeRemoteStop { profile } => {
                let codex = self.resolve_codex()?;
                let action = if matches!(operation, FixedOperation::NativeRemoteStop { .. }) {
                    "stop"
                } else {
                    "start"
                };
                (
                    codex,
                    vec![
                        "remote-control".to_owned(),
                        action.to_owned(),
                        "--json".to_owned(),
                    ],
                    self.codex_env(*profile),
                )
            }
            FixedOperation::CodexUpdate => {
                let codex = self.resolve_codex()?;
                (
                    codex,
                    vec!["update".to_owned()],
                    self.codex_env(ProfileId::Primary),
                )
            }
            FixedOperation::DaemonLauncher { action } => daemon::launcher_spec(self, *action)?,
            FixedOperation::GatewayListenerRead => gateway::listener_spec(self)?,
            FixedOperation::GatewayJobRead => gateway::job_spec(self)?,
            FixedOperation::BoundSocketRead { .. }
            | FixedOperation::PublishBoundSocket { .. }
            | FixedOperation::ClearStalePrimarySocket
            | FixedOperation::GatewayUnitRead
            | FixedOperation::GatewayEnsureStart
            | FixedOperation::GatewayRestart
            | FixedOperation::MacGatewayDefinitionReload
            | FixedOperation::ExternalOnlyGatewayPoolRepair { .. } => {
                return Err(RuntimeError::InvalidRequest);
            }
        };
        Ok(ProcessSpec {
            program,
            args,
            timeout,
            stdin: None,
            max_output_bytes: MAX_BROKER_OUTPUT_BYTES,
            env,
        })
    }

    pub(super) fn resolve_codex(&self) -> Result<PathBuf, RuntimeError> {
        let home = self.grant.home();
        let mut candidates = vec![
            home.join(".local/bin/codex"),
            home.join(".codex/packages/standalone/current/bin/codex"),
        ];
        if let ExecutionTarget::Remote(host) = self.grant.target() {
            candidates.extend(host_config(host).codex.iter().map(PathBuf::from));
        }
        candidates
            .into_iter()
            .find(|path| path.is_file())
            .ok_or(RuntimeError::Denied)
    }

    pub(super) fn codex_env(&self, profile: ProfileId) -> Option<BTreeMap<String, String>> {
        let mut env = BTreeMap::new();
        env.insert(
            "HOME".to_owned(),
            self.grant.home().to_string_lossy().into_owned(),
        );
        env.insert(
            "CODEX_HOME".to_owned(),
            profile_config_home(self.grant.home(), profile)
                .to_string_lossy()
                .into_owned(),
        );
        Some(env)
    }

    pub(super) fn codex_update_env(&self) -> Option<BTreeMap<String, String>> {
        let mut env = self.codex_env(ProfileId::Primary)?;
        // `codex update` invokes the supported installer through `sh` and
        // `curl`. These absolute system roots are the only update-specific
        // environment addition; the updater remains a fixed operation and no
        // caller-controlled path is accepted.
        env.insert(
            "PATH".to_owned(),
            format!(
                "{}/.local/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
                self.grant.home().display()
            ),
        );
        Some(env)
    }
}

pub(super) fn fixed_timeout(operation: &FixedOperation) -> Duration {
    match operation {
        FixedOperation::CodexUpdate => Duration::from_secs(180),
        FixedOperation::ExternalOnlyGatewayPoolRepair { timeout_ms, .. } => {
            Duration::from_millis((*timeout_ms).clamp(1, 120_000))
        }
        FixedOperation::DaemonLauncher { .. } => Duration::from_secs(60),
        FixedOperation::NativeOwnerDaemonStart { .. }
        | FixedOperation::NativeOwnerDaemonStop { .. } => Duration::from_secs(30),
        FixedOperation::NativeRemoteEnable { .. } | FixedOperation::NativeRemoteStop { .. } => {
            Duration::from_secs(20)
        }
        FixedOperation::NativeRemoteRecover { .. } => Duration::from_secs(30),
        FixedOperation::PublishBoundSocket { .. } | FixedOperation::ClearStalePrimarySocket => {
            Duration::from_secs(10)
        }
        FixedOperation::MacGatewayDefinitionReload => Duration::from_secs(45),
        FixedOperation::GatewayEnsureStart => Duration::from_secs(30),
        FixedOperation::GatewayRestart => Duration::from_secs(45),
        _ => Duration::from_secs(15),
    }
}

pub(super) fn map_process_error(error: ProcessError) -> RuntimeError {
    match error {
        ProcessError::Spawn(_) => RuntimeError::Denied,
        ProcessError::InvalidOutputLimit | ProcessError::InvalidTimeout => {
            RuntimeError::InvalidRequest
        }
        ProcessError::StdinTimeout | ProcessError::WaitTimeout => RuntimeError::Deadline,
        _ => RuntimeError::Io,
    }
}

fn elapsed_ms(started: std::time::Instant) -> u64 {
    started.elapsed().as_millis().min(u64::MAX as u128) as u64
}

pub(super) fn output(
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    started: std::time::Instant,
) -> ProcessOutput {
    ProcessOutput {
        code,
        timed_out: false,
        stdout,
        stderr,
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: elapsed_ms(started),
    }
}
