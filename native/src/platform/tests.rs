//! Focused platform engine and capability tests.

mod controller_lock;

use super::*;
use crate::controller::run_cycle;
use crate::helper::{dispatch, HelperRequest};
use crate::host::{NativeTarget, ProfileId};
use crate::process::ProcessOutput;
use crate::rpc::RpcSession;
use crate::runtime::{Clock, HelperRun, HttpReply, NetworkRequest, RuntimeError, RuntimePort};
use crate::verb::{verb_needs, Verb};
use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;

struct FakeClock;

impl Clock for FakeClock {
    fn wall_ms(&self) -> i64 {
        1000
    }

    fn monotonic_ms(&self) -> u64 {
        0
    }
}

#[derive(Default)]
struct RecordingRuntime {
    calls: Vec<String>,
}

impl RuntimePort for RecordingRuntime {
    fn run_helper(
        &mut self,
        target: ExecutionTarget,
        invocation: HelperInvocation,
        _stdin: Option<Vec<u8>>,
        _deadline: Duration,
    ) -> impl Future<Output = Result<HelperRun, RuntimeError>> + Send {
        self.calls.push(format!(
            "helper:{}:{}",
            target.as_str(),
            invocation.verb().as_str()
        ));
        async { Err(RuntimeError::Denied) }
    }

    fn network(
        &mut self,
        _request: NetworkRequest,
    ) -> impl Future<Output = Result<HttpReply, RuntimeError>> + Send {
        self.calls.push("network".to_owned());
        async { Err(RuntimeError::Denied) }
    }

    fn rpc(
        &mut self,
        _profile: ProfileId,
    ) -> impl Future<Output = Result<RpcSession, RuntimeError>> + Send {
        self.calls.push("rpc".to_owned());
        async { Err(RuntimeError::Denied) }
    }

    fn socket_state(
        &mut self,
        _profile: ProfileId,
    ) -> impl Future<Output = Result<bool, RuntimeError>> + Send {
        async { Ok(false) }
    }

    fn fixed_operation(
        &mut self,
        operation: FixedOperation,
    ) -> impl Future<Output = Result<ProcessOutput, RuntimeError>> + Send {
        self.calls.push(format!("fixed:{operation:?}"));
        async { Err(RuntimeError::Denied) }
    }
}

fn release_pin() -> ReleasePin {
    ReleasePin::new("a".repeat(40), "b".repeat(64), NativeTarget::LinuxArm64).unwrap()
}

#[test]
fn grant_roots_cannot_escape_home_through_a_symlink() {
    let fixture = tempfile::Builder::new()
        .prefix("wd-grant-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fixture.path().join("home");
    let outside = fixture.path().join("outside");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, home.join(".codex")).unwrap();
    let grant = WorkerGrant {
        target: ExecutionTarget::LocalPi,
        home: home.clone(),
        role: PlatformRole::Helper,
        invocation: Some(HelperInvocation::Inspect),
        needs: verb_needs(Verb::Inspect).to_vec(),
        read_roots: vec![home.join(".codex")],
        write_roots: Vec::new(),
        endpoints: BTreeSet::new(),
        fixed_operations: BTreeSet::new(),
        rpc_profiles: BTreeSet::new(),
        metadata_profiles: BTreeSet::new(),
    };
    assert!(validate_grant_paths(&grant).is_err());
}

#[test]
fn bound_socket_effects_require_the_exact_process_and_socket_capabilities() {
    let process_only = EnforcedCapabilities::for_platform([VerbNeed::ProcessTable]);
    assert!(process_only
        .assert_operation(&FixedOperation::BoundSocketRead { daemon_pid: 431 })
        .is_ok());
    assert!(process_only
        .assert_operation(&FixedOperation::PublishBoundSocket {
            daemon_pid: 431,
            socket: crate::runtime::VerifiedSocketPath::new(PathBuf::from(
                "/tmp/codex-daemon-431/0123456789abcdef",
            ))
            .unwrap(),
        })
        .is_err());

    let socket_only = EnforcedCapabilities::for_platform([VerbNeed::Socket]);
    assert!(socket_only
        .assert_operation(&FixedOperation::PublishBoundSocket {
            daemon_pid: 431,
            socket: crate::runtime::VerifiedSocketPath::new(PathBuf::from(
                "/tmp/codex-daemon-431/0123456789abcdef",
            ))
            .unwrap(),
        })
        .is_err());

    let both = EnforcedCapabilities::for_platform([VerbNeed::Socket, VerbNeed::ProcessTable]);
    assert!(both
        .assert_operation(&FixedOperation::PublishBoundSocket {
            daemon_pid: 431,
            socket: crate::runtime::VerifiedSocketPath::new(PathBuf::from(
                "/tmp/codex-daemon-431/0123456789abcdef",
            ))
            .unwrap(),
        })
        .is_ok());

    let none = EnforcedCapabilities::for_platform([]);
    assert!(none
        .assert_operation(&FixedOperation::BoundSocketRead { daemon_pid: 431 })
        .is_err());
}

#[test]
fn cycle_listener_capability_has_a_removable_negative_control() {
    let read_only = EnforcedCapabilities::for_platform([VerbNeed::ServiceRead]);
    assert!(read_only
        .assert_operation(&FixedOperation::GatewayListenerRead)
        .is_ok());
    assert!(read_only
        .assert_operation(&FixedOperation::GatewayJobRead)
        .is_ok());
    assert!(read_only
        .assert_operation(&FixedOperation::MacGatewayDefinitionReload)
        .is_err());

    let removed = EnforcedCapabilities::for_platform([]);
    assert!(removed
        .assert_operation(&FixedOperation::GatewayListenerRead)
        .is_err());
}

#[test]
fn helper_context_requires_the_exact_cycle_read_capability() {
    let positive = HelperContext::from_platform(
        ExecutionTarget::LocalPi,
        PathBuf::from("/tmp/watchdog-fixture-home"),
        release_pin(),
        NATIVE_PROTOCOL_VERSION,
        EnforcedCapabilities::for_platform(verb_needs(Verb::Cycle).iter().copied()),
        HelperInvocation::Cycle,
    )
    .unwrap();
    assert!(positive.capabilities().allows(VerbNeed::ServiceRead));

    let missing: Vec<_> = verb_needs(Verb::Cycle)
        .iter()
        .copied()
        .filter(|need| *need != VerbNeed::ServiceRead)
        .collect();
    let negative = HelperContext::from_platform(
        ExecutionTarget::LocalPi,
        PathBuf::from("/tmp/watchdog-fixture-home"),
        release_pin(),
        NATIVE_PROTOCOL_VERSION,
        EnforcedCapabilities::for_platform(missing),
        HelperInvocation::Cycle,
    );
    assert!(matches!(negative, Err(PlatformError::Capability(_))));
}

#[tokio::test]
async fn real_engines_return_documented_degraded_evidence_without_mutations() {
    let fixture = tempfile::Builder::new()
        .prefix("wd-real-engine-")
        .tempdir_in("/tmp")
        .unwrap();
    let helper_home = fixture.path().join("helper-home");
    std::fs::create_dir_all(&helper_home).unwrap();
    let context = HelperContext::from_platform(
        ExecutionTarget::LocalPi,
        helper_home,
        release_pin(),
        NATIVE_PROTOCOL_VERSION,
        EnforcedCapabilities::for_platform(verb_needs(Verb::Cycle).iter().copied()),
        HelperInvocation::Cycle,
    )
    .unwrap();
    let request = HelperRequest::new(HelperInvocation::Cycle, None).unwrap();
    let mut runtime = RecordingRuntime::default();
    let helper = dispatch(&context, request, &mut runtime, &FakeClock)
        .await
        .unwrap();
    assert_eq!(helper.op.as_deref(), Some("cycle"));
    assert_eq!(helper.ok, Some(false));
    assert!(!runtime.calls.contains(&"rpc".to_owned()));

    runtime.calls.clear();
    let paths = crate::state::watchdog_paths(fixture.path().join("controller-home"));
    let state = crate::state::FileStateStore { paths };
    let summary = run_cycle(&state, &mut runtime, &FakeClock).await.unwrap();
    assert_eq!(summary.overall_status, "degraded");
    assert_eq!(summary.shares_applied, 0);
    assert_eq!(summary.repairs_attempted, 0);
    assert_eq!(summary.notifications_sent, 0);
    assert!(!runtime.calls.iter().any(|call| {
        call.ends_with(":export")
            || call.ends_with(":import")
            || call.ends_with(":adopt")
            || call.ends_with(":gateway-pool-repair")
    }));
    assert!(!runtime.calls.iter().any(|call| {
        call.contains("NativeOwnerDaemonStart")
            || call.contains("NativeOwnerDaemonStop")
            || call.contains("PublishBoundSocket")
            || call.contains("CodexUpdate")
            || call.contains("DaemonLauncher")
            || call.contains("MacGatewayDefinitionReload")
            || call.contains("ExternalOnlyGatewayPoolRepair")
    }));
}
