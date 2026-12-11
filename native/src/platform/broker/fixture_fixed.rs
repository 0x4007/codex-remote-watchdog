//! Debug-only finite maintenance subprocess replies, after real authorization.

use super::fixed::FixedFixturePhase;
use super::MAX_BROKER_OUTPUT_BYTES;
use crate::host::state_root;
use crate::process::{ProcessOutput, ProcessSpec};
use crate::runtime::{DaemonLauncherAction, FixedOperation, RuntimeError};
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_STEPS: usize = 64;
const MAX_STATE_BYTES: u64 = 8192;

#[doc(hidden)]
pub struct FixedFixtureStep {
    pub operation: FixedOperation,
    pub phase: FixedFixturePhase,
    pub output: ProcessOutput,
}

#[doc(hidden)]
#[derive(Clone)]
pub struct FixedFixtureCall {
    pub operation: FixedOperation,
    pub phase: FixedFixturePhase,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub timeout: Duration,
    pub max_output_bytes: usize,
    pub stdin_present: bool,
    pub env: Option<BTreeMap<String, String>>,
    pub state_snapshots: BTreeMap<String, Value>,
}

struct FixedFixtureState {
    steps: VecDeque<FixedFixtureStep>,
    calls: Vec<FixedFixtureCall>,
}

#[doc(hidden)]
#[derive(Clone)]
pub struct FixedFixtureHandle(Arc<Mutex<FixedFixtureState>>);

pub(super) fn supported(operation: &FixedOperation) -> bool {
    matches!(
        operation,
        FixedOperation::VersionRead { .. }
            | FixedOperation::DaemonLauncher { .. }
            | FixedOperation::NativeRemoteEnable { .. }
            | FixedOperation::NativeRemoteRecover { .. }
            | FixedOperation::NativeRemoteStop { .. }
            | FixedOperation::GatewayListenerRead
            | FixedOperation::GatewayJobRead
            | FixedOperation::GatewayUnitRead
            | FixedOperation::GatewayEnsureStart
            | FixedOperation::GatewayRestart
            | FixedOperation::MacGatewayDefinitionReload
            | FixedOperation::BoundSocketRead { .. }
            | FixedOperation::PublishBoundSocket { .. }
            | FixedOperation::ClearStalePrimarySocket
    ) || matches!(operation, FixedOperation::ExternalOnlyGatewayPoolRepair { profile, .. }
        if *profile == crate::ProfileId::Primary)
}

fn supported_pair(operation: &FixedOperation, phase: FixedFixturePhase) -> bool {
    use FixedFixturePhase::*;
    match operation {
        FixedOperation::VersionRead { .. }
        | FixedOperation::GatewayListenerRead
        | FixedOperation::GatewayJobRead
        | FixedOperation::GatewayUnitRead
        | FixedOperation::GatewayEnsureStart
        | FixedOperation::GatewayRestart
        | FixedOperation::BoundSocketRead { .. } => phase == Main,
        FixedOperation::NativeRemoteEnable { profile }
        | FixedOperation::NativeRemoteRecover { profile }
        | FixedOperation::NativeRemoteStop { profile } => {
            *profile == crate::ProfileId::Primary && phase == Main
        }
        FixedOperation::DaemonLauncher { action } => {
            *action != DaemonLauncherAction::Stop
                && (phase == Main
                    || cfg!(target_os = "macos") && matches!(phase, DaemonBootstrap | DaemonRetry))
        }
        FixedOperation::MacGatewayDefinitionReload => {
            cfg!(target_os = "macos")
                && matches!(phase, GatewayBootout | GatewayBootstrap | GatewayVerify)
        }
        FixedOperation::PublishBoundSocket { .. } => phase == PublishSocketRecheck,
        FixedOperation::ExternalOnlyGatewayPoolRepair { profile, .. } => {
            *profile == crate::ProfileId::Primary && phase == Main
        }
        _ => false,
    }
}

impl FixedFixtureHandle {
    pub(super) fn new(steps: Vec<FixedFixtureStep>) -> Result<Self, RuntimeError> {
        if steps.len() > MAX_STEPS
            || steps.iter().any(|step| {
                !supported_pair(&step.operation, step.phase)
                    || step.output.stdout.len() > MAX_BROKER_OUTPUT_BYTES
                    || step.output.stderr.len() > MAX_BROKER_OUTPUT_BYTES
            })
        {
            return Err(RuntimeError::InvalidRequest);
        }
        Ok(Self(Arc::new(Mutex::new(FixedFixtureState {
            steps: steps.into(),
            calls: Vec::new(),
        }))))
    }

    pub fn calls(&self) -> Vec<FixedFixtureCall> {
        self.0
            .lock()
            .map(|state| state.calls.clone())
            .unwrap_or_default()
    }

    pub fn remaining(&self) -> usize {
        self.0
            .lock()
            .map(|state| state.steps.len())
            .unwrap_or(usize::MAX)
    }

    pub fn assert_consumed(&self) -> Result<(), RuntimeError> {
        let state = self.0.lock().map_err(|_| RuntimeError::InvalidRequest)?;
        if state.steps.is_empty() {
            Ok(())
        } else {
            Err(RuntimeError::InvalidRequest)
        }
    }

    pub(super) fn reply(
        &self,
        operation: &FixedOperation,
        phase: FixedFixturePhase,
        spec: &ProcessSpec,
        home: &Path,
    ) -> Result<ProcessOutput, RuntimeError> {
        let mut state = self.0.lock().map_err(|_| RuntimeError::InvalidRequest)?;
        let step = state.steps.front().ok_or(RuntimeError::InvalidRequest)?;
        if &step.operation != operation || step.phase != phase || state.calls.len() >= MAX_STEPS {
            return Err(RuntimeError::InvalidRequest);
        }
        let output = state
            .steps
            .pop_front()
            .ok_or(RuntimeError::InvalidRequest)?
            .output;
        state.calls.push(FixedFixtureCall {
            operation: operation.clone(),
            phase,
            program: spec.program.clone(),
            args: spec.args.clone(),
            timeout: spec.timeout,
            max_output_bytes: spec.max_output_bytes,
            stdin_present: spec.stdin.is_some(),
            env: spec.env.clone(),
            state_snapshots: snapshots(home),
        });
        Ok(output)
    }
}

fn snapshots(home: &Path) -> BTreeMap<String, Value> {
    let mut result = BTreeMap::new();
    for name in [
        "gateway-recovery.json",
        "recovery.json",
        "daemon-restart.json",
    ] {
        let Ok(file) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(state_root(home).join(name))
        else {
            continue;
        };
        if !file
            .metadata()
            .is_ok_and(|metadata| metadata.is_file() && metadata.len() <= MAX_STATE_BYTES)
        {
            continue;
        }
        let mut bytes = Vec::new();
        if file
            .take(MAX_STATE_BYTES + 1)
            .read_to_end(&mut bytes)
            .is_ok()
            && bytes.len() <= MAX_STATE_BYTES as usize
        {
            if let Ok(value) = serde_json::from_slice(&bytes) {
                result.insert(name.to_owned(), value);
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn output() -> ProcessOutput {
        ProcessOutput {
            code: Some(0),
            timed_out: false,
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 1,
        }
    }
    #[test]
    fn finite_plan_rejects_unsupported_phases_and_over_budget_outputs() {
        for operation in [
            FixedOperation::CodexUpdate,
            FixedOperation::NativeOwnerDaemonStop {
                profile: crate::ProfileId::Primary,
            },
            FixedOperation::ExternalOnlyGatewayPoolRepair {
                profile: crate::ProfileId::Pavlovcik,
                timeout_ms: 120_000,
            },
        ] {
            assert!(FixedFixtureHandle::new(vec![FixedFixtureStep {
                operation,
                phase: FixedFixturePhase::Main,
                output: output()
            }])
            .is_err());
        }
        assert!(FixedFixtureHandle::new(vec![FixedFixtureStep {
            operation: FixedOperation::NativeRemoteStop {
                profile: crate::ProfileId::Primary
            },
            phase: FixedFixturePhase::GatewayBootout,
            output: output()
        }])
        .is_err());
        let mut large = output();
        large.stderr = vec![0; MAX_BROKER_OUTPUT_BYTES + 1];
        assert!(FixedFixtureHandle::new(vec![FixedFixtureStep {
            operation: FixedOperation::GatewayListenerRead,
            phase: FixedFixturePhase::Main,
            output: large
        }])
        .is_err());
        assert!(FixedFixtureHandle::new(
            (0..65)
                .map(|_| FixedFixtureStep {
                    operation: FixedOperation::GatewayListenerRead,
                    phase: FixedFixturePhase::Main,
                    output: output()
                })
                .collect()
        )
        .is_err());
    }
    #[tokio::test]
    async fn legacy_subprocess_entry_refuses_when_fixture_mode_is_active() {
        use crate::host::{ExecutionTarget, HostId, NativeRelease, ReleasePin};
        use crate::platform::broker::Supervisor;
        use crate::platform::transport::{Endpoints, Transport};
        use crate::platform::{worker_grant, PlatformRole};
        use crate::verb::HelperInvocation;
        let target = if cfg!(target_os = "macos") {
            ExecutionTarget::Remote(HostId::Mac)
        } else {
            ExecutionTarget::Remote(HostId::Vps)
        };
        let grant = worker_grant(
            target,
            PlatformRole::Helper,
            Some(HelperInvocation::Recover),
        )
        .unwrap();
        let root = PathBuf::from("/tmp/unexecuted-fixture-release");
        let release = NativeRelease {
            pin: ReleasePin::new("a".repeat(40), "b".repeat(64), target.native_target()).unwrap(),
            controller: root.join("run-controller"),
            helper: root.join("run-helper"),
            root,
        };
        let (supervisor, _) = Supervisor::fixture_with_fixed_effects(
            grant,
            release,
            Transport::new(Endpoints::fixture("http://127.0.0.1:1")).unwrap(),
            Vec::new(),
        )
        .unwrap();
        let spec = ProcessSpec {
            program: PathBuf::from("/usr/bin/true"),
            args: Vec::new(),
            timeout: Duration::from_secs(1),
            stdin: None,
            max_output_bytes: 1024,
            env: Some(BTreeMap::new()),
        };
        assert!(matches!(
            supervisor.run_fixed_spec(&spec).await,
            Err(RuntimeError::Denied)
        ));
        assert!(matches!(
            supervisor.execute_fixed(&FixedOperation::CodexUpdate).await,
            Err(RuntimeError::Denied)
        ));
    }
}
