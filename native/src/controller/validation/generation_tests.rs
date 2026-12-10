use super::*;
use crate::controller::model::{ProfileAuthMode, ProfileSummary};
use crate::host::HostId;
use crate::process::ProcessOutput;
use crate::protocol::{HelperEnvelope, ProbeStatus};
use crate::rpc::RpcSession;
use crate::runtime::{FixedOperation, HelperRun, HttpReply, NetworkRequest, RuntimeError};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io;
use std::sync::Mutex;

const NOW: i64 = 1_900_000_000_000;
struct TestClock;
impl Clock for TestClock {
    fn wall_ms(&self) -> i64 {
        NOW
    }
    fn monotonic_ms(&self) -> u64 {
        0
    }
}
#[derive(Default)]
struct TestState {
    writes: Mutex<Vec<ValidationCache>>,
}
impl ControllerStatePort for TestState {
    type Error = io::Error;
    fn load(&self, _now: i64) -> Result<crate::state::WatchdogState, io::Error> {
        Ok(crate::state::fresh_state(NOW))
    }
    fn save(&self, _state: &crate::state::WatchdogState) -> Result<(), io::Error> {
        Ok(())
    }
    fn save_validation_cache(&self, cache: &ValidationCache) -> Result<(), io::Error> {
        self.writes.lock().unwrap().push(cache.clone());
        Ok(())
    }
}
struct TestRuntime {
    replies: VecDeque<Value>,
    calls: Vec<(ExecutionTarget, ProfileId)>,
}
impl RuntimePort for TestRuntime {
    fn run_helper(
        &mut self,
        target: ExecutionTarget,
        invocation: HelperInvocation,
        _stdin: Option<Vec<u8>>,
        _deadline: Duration,
    ) -> impl std::future::Future<Output = Result<HelperRun, RuntimeError>> + Send {
        let HelperInvocation::Validate { profile } = invocation else {
            panic!("unexpected helper");
        };
        self.calls.push((target, profile));
        let result = self
            .replies
            .pop_front()
            .expect("one bounded validation reply");
        let run = HelperRun {
            process: ProcessOutput {
                code: Some(0),
                timed_out: false,
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 1,
            },
            envelope: Some(HelperEnvelope {
                op: Some("validate".to_owned()),
                ok: Some(true),
                detail: None,
                fields: json!({"result":result}).as_object().unwrap().clone(),
            }),
        };
        async move { Ok(run) }
    }
    fn network(
        &mut self,
        _request: NetworkRequest,
    ) -> impl std::future::Future<Output = Result<HttpReply, RuntimeError>> + Send {
        async { panic!("no network in controller generation fixture") }
    }
    fn rpc(
        &mut self,
        _profile: ProfileId,
    ) -> impl std::future::Future<Output = Result<RpcSession, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }
    fn fixed_operation(
        &mut self,
        _operation: FixedOperation,
    ) -> impl std::future::Future<Output = Result<ProcessOutput, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }
}
fn observation(target: ExecutionTarget, profile: ProfileId, sha: &str) -> Observation {
    Observation {
        target,
        status: ProbeStatus::Ok,
        report: None,
        profiles: vec![ProfileSummary {
            profile,
            exists: true,
            mode: None,
            size_bytes: None,
            sha256: Some(sha.to_owned()),
            account_id_hash: None,
            has_refresh_token: true,
            access_expires_ms: None,
            last_refresh_ms: None,
            auth_mode: Some(ProfileAuthMode::Chatgpt),
            user_id_hash: None,
            leaf_sha256: None,
            access_owner: None,
        }],
        validations: BTreeMap::new(),
        gateway: None,
        pool: None,
        pool_lineage: Vec::new(),
        verbs: None,
        credential_policy: Some("host-local".to_owned()),
        access_sharing: None,
        gateway_auth: None,
    }
}
#[tokio::test]
async fn round1_rotated_generation_never_poisoned_old_generation_cache() {
    for class in ["valid", "invalid"] {
        let old = "a".repeat(64);
        let new = "b".repeat(64);
        let state = TestState::default();
        let mut runtime = TestRuntime {
            replies: VecDeque::from([
                json!({"profile":"pavlovcik","class":class,"httpStatus":if class=="valid" {200}else{401},"validatedSha256":new}),
            ]),
            calls: Vec::new(),
        };
        let mut observations = HashMap::from([
            (
                ExecutionTarget::LocalPi,
                observation(ExecutionTarget::LocalPi, ProfileId::Pavlovcik, &old),
            ),
            (
                ExecutionTarget::Remote(HostId::Vps),
                observation(
                    ExecutionTarget::Remote(HostId::Vps),
                    ProfileId::Primary,
                    &old,
                ),
            ),
        ]);
        let mut cache = ValidationCache::new();
        fill_validations(
            &state,
            &mut runtime,
            &TestClock,
            &mut cache,
            &mut observations,
            &mut CycleLog::default(),
        )
        .await;
        assert!(
            cache.is_empty(),
            "a replacement verdict must not be cached as the old generation"
        );
        assert!(state.writes.lock().unwrap().is_empty());
        for observation in observations.values() {
            assert!(observation
                .validations
                .values()
                .all(|v| v.class == ValidationClass::Unknown));
        }
        assert_eq!(
            runtime.calls,
            [(ExecutionTarget::LocalPi, ProfileId::Pavlovcik)]
        );
    }
}
#[tokio::test]
async fn round1_missing_wrong_profile_or_unknown_digest_stays_uncached() {
    let sha = "a".repeat(64);
    for result in [
        json!({"profile":"pavlovcik","class":"valid"}),
        json!({"profile":"primary","class":"valid","validatedSha256":sha}),
        json!({"profile":"pavlovcik","class":"unknown","validatedSha256":sha}),
        json!({"profile":"pavlovcik","class":"valid","validatedSha256":"bad"}),
    ] {
        let state = TestState::default();
        let mut runtime = TestRuntime {
            replies: VecDeque::from([result]),
            calls: Vec::new(),
        };
        let mut cache = ValidationCache::new();
        let mut observations = HashMap::from([(
            ExecutionTarget::LocalPi,
            observation(ExecutionTarget::LocalPi, ProfileId::Pavlovcik, &sha),
        )]);
        fill_validations(
            &state,
            &mut runtime,
            &TestClock,
            &mut cache,
            &mut observations,
            &mut CycleLog::default(),
        )
        .await;
        assert!(cache.is_empty());
        assert!(state.writes.lock().unwrap().is_empty());
        assert_eq!(
            observations[&ExecutionTarget::LocalPi].validations[&ProfileId::Pavlovcik].class,
            ValidationClass::Unknown
        );
    }
}
#[tokio::test]
async fn round1_matching_generation_caches_once_for_exact_donor_profile() {
    for (text, class) in [
        ("valid", ValidationClass::Valid),
        ("invalid", ValidationClass::Invalid),
    ] {
        let sha = "a".repeat(64);
        let state = TestState::default();
        let mut runtime = TestRuntime {
            replies: VecDeque::from([
                json!({"profile":"pavlovcik","class":text,"validatedSha256":sha}),
            ]),
            calls: Vec::new(),
        };
        let mut cache = ValidationCache::new();
        let mut observations = HashMap::from([
            (
                ExecutionTarget::LocalPi,
                observation(ExecutionTarget::LocalPi, ProfileId::Pavlovcik, &sha),
            ),
            (
                ExecutionTarget::Remote(HostId::Vps),
                observation(
                    ExecutionTarget::Remote(HostId::Vps),
                    ProfileId::Primary,
                    &sha,
                ),
            ),
        ]);
        for _ in 0..2 {
            fill_validations(
                &state,
                &mut runtime,
                &TestClock,
                &mut cache,
                &mut observations,
                &mut CycleLog::default(),
            )
            .await;
        }
        assert_eq!(
            runtime.calls,
            [(ExecutionTarget::LocalPi, ProfileId::Pavlovcik)]
        );
        assert_eq!(cache[&sha].class, class);
        assert_eq!(state.writes.lock().unwrap().len(), 1);
        for observation in observations.values() {
            assert!(observation.validations.values().all(|v| v.class == class));
        }
    }
}
