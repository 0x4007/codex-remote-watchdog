//! Synthetic Validate readback races; no production credentials or HTTP.
use serde_json::json;
use std::path::PathBuf;
use std::time::Duration;
use watchdog_native::credentials::sha256_hex;
use watchdog_native::helper::{run_scope, HelperRequest, HelperScope};
use watchdog_native::host::{ExecutionTarget, ProfileId};
use watchdog_native::process::ProcessOutput;
use watchdog_native::rpc::RpcSession;
use watchdog_native::runtime::{
    Clock, FixedOperation, HelperRun, HttpReply, NetworkRequest, RuntimeError, RuntimePort,
};
use watchdog_native::verb::HelperInvocation;

struct TestClock;
impl Clock for TestClock {
    fn wall_ms(&self) -> i64 {
        1_900_000_000_000
    }
    fn monotonic_ms(&self) -> u64 {
        0
    }
}
struct Runtime {
    path: PathBuf,
    original: Vec<u8>,
    replacement: Option<Vec<u8>>,
    status: u16,
    calls: usize,
}
impl RuntimePort for Runtime {
    fn run_helper(
        &mut self,
        _target: ExecutionTarget,
        _invocation: HelperInvocation,
        _stdin: Option<Vec<u8>>,
        _deadline: Duration,
    ) -> impl std::future::Future<Output = Result<HelperRun, RuntimeError>> + Send {
        async { panic!("no subprocesses") }
    }
    fn network(
        &mut self,
        request: NetworkRequest,
    ) -> impl std::future::Future<Output = Result<HttpReply, RuntimeError>> + Send {
        let NetworkRequest::Usage {
            profile,
            access_token,
            expected_sha256,
        } = request
        else {
            panic!("only usage is authorized")
        };
        assert_eq!(profile, ProfileId::Pavlovcik);
        assert_eq!(expected_sha256, sha256_hex(&self.original));
        assert_eq!(access_token, "snapshot-token");
        if let Some(bytes) = &self.replacement {
            std::fs::write(&self.path, bytes).unwrap();
        }
        self.calls += 1;
        let status = self.status;
        async move {
            Ok(HttpReply {
                status,
                body: br#"{"plan_type":"plus","rate_limit":{}}"#.to_vec(),
                headers: Default::default(),
                truncated: false,
            })
        }
    }
    fn rpc(
        &mut self,
        _profile: ProfileId,
    ) -> impl std::future::Future<Output = Result<RpcSession, RuntimeError>> + Send {
        async { panic!("no RPC") }
    }
    fn fixed_operation(
        &mut self,
        _operation: FixedOperation,
    ) -> impl std::future::Future<Output = Result<ProcessOutput, RuntimeError>> + Send {
        async { panic!("no fixed operation") }
    }
}

#[tokio::test]
async fn round1_validate_only_reports_digest_after_same_snapshot_readback() {
    for status in [200, 401] {
        for rotate in [false, true] {
            let fixture = tempfile::tempdir().unwrap();
            let profile = ProfileId::Pavlovcik;
            let path = watchdog_native::host::profile_path(fixture.path(), profile);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let original=serde_json::to_vec(&json!({"tokens":{"account_id":"snapshot-account","access_token":"snapshot-token"}})).unwrap();
            std::fs::write(&path, &original).unwrap();
            let replacement=rotate.then(||serde_json::to_vec(&json!({"tokens":{"account_id":"replacement-account","access_token":"replacement-token"}})).unwrap());
            let mut runtime = Runtime {
                path,
                original: original.clone(),
                replacement,
                status,
                calls: 0,
            };
            let invocation = HelperInvocation::Validate { profile };
            let scope = HelperScope::fixture(
                ExecutionTarget::LocalPi,
                fixture.path(),
                invocation.clone(),
                watchdog_native::verb::verb_needs(invocation.verb())
                    .iter()
                    .copied(),
            );
            let reply = run_scope(
                &scope,
                HelperRequest::new(invocation, None).unwrap(),
                &mut runtime,
                &TestClock,
            )
            .await
            .unwrap();
            let result = &reply.fields["result"];
            assert_eq!(runtime.calls, 1);
            assert_eq!(result["profile"], "pavlovcik");
            if rotate {
                assert_eq!(result["class"], "unknown");
                assert!(result.get("validatedSha256").is_none());
            } else {
                assert_eq!(
                    result["class"],
                    if status == 200 { "valid" } else { "invalid" }
                );
                assert_eq!(result["validatedSha256"], sha256_hex(&original));
            }
            let text = serde_json::to_string(&reply).unwrap();
            assert!(!text.contains("snapshot-token"));
            assert!(!text.contains("snapshot-account"));
        }
    }
}
