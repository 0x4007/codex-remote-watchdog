use super::diagnostics::{
    AuthHealthCause, GatewayJsonClass, GatewayReadOutcome, GatewayRuntimeErrorClass,
};
use super::*;
use crate::process::ProcessOutput;
use crate::rpc::RpcSession;
use crate::runtime::{Clock, FixedOperation, HelperRun, HttpReply, NetworkRequest};
use crate::verb::HelperInvocation;
use serde_json::json;
use std::collections::VecDeque;
use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;

struct FakeRuntime {
    replies: VecDeque<Result<HttpReply, RuntimeError>>,
    kinds: Vec<GatewayReadKind>,
}

impl RuntimePort for FakeRuntime {
    fn run_helper(
        &mut self,
        _target: ExecutionTarget,
        _invocation: HelperInvocation,
        _stdin: Option<Vec<u8>>,
        _deadline: Duration,
    ) -> impl Future<Output = Result<HelperRun, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }

    fn network(
        &mut self,
        request: NetworkRequest,
    ) -> impl Future<Output = Result<HttpReply, RuntimeError>> + Send {
        let result = match request {
            NetworkRequest::GatewayRead { kind } => {
                self.kinds.push(kind);
                self.replies
                    .pop_front()
                    .unwrap_or(Err(RuntimeError::Denied))
            }
            _ => Err(RuntimeError::Denied),
        };
        async move { result }
    }

    fn rpc(
        &mut self,
        _profile: crate::ProfileId,
    ) -> impl Future<Output = Result<RpcSession, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }

    fn fixed_operation(
        &mut self,
        _operation: FixedOperation,
    ) -> impl Future<Output = Result<ProcessOutput, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }
}

struct FakeClock;
impl Clock for FakeClock {
    fn wall_ms(&self) -> i64 {
        1_900_000_000_000
    }
    fn monotonic_ms(&self) -> u64 {
        0
    }
}

fn scope() -> HelperScope {
    let invocation = HelperInvocation::GatewayPool;
    HelperScope::fixture(
        ExecutionTarget::Remote(HostId::Vps),
        PathBuf::from("/home/codex"),
        invocation.clone(),
        crate::verb::verb_needs(invocation.verb()).iter().copied(),
    )
}

fn reply(status: u16, body: Value) -> Result<HttpReply, RuntimeError> {
    Ok(HttpReply {
        status,
        body: serde_json::to_vec(&body).unwrap(),
        headers: Default::default(),
        truncated: false,
    })
}

fn upstream() -> Value {
    json!({
        "auth": {
            "account_count": 1,
            "accounts": [{
                "slot": 1,
                "access_token_expired": false,
                "native_owner_codex_home": null
            }]
        }
    })
}

fn capacity() -> Value {
    json!({
        "cache_state": "live",
        "sources": [{
            "source": "codex",
            "slot": 1,
            "state": "available",
            "account_cohort_id": "a".repeat(64)
        }]
    })
}

fn identities() -> Value {
    json!({
        "data": [{
            "slot": 1,
            "account_id_hash": "b".repeat(64),
            "account_cohort_id": "a".repeat(64)
        }]
    })
}

fn raw_reply(
    status: u16,
    body: impl Into<Vec<u8>>,
    truncated: bool,
) -> Result<HttpReply, RuntimeError> {
    Ok(HttpReply {
        status,
        body: body.into(),
        headers: Default::default(),
        truncated,
    })
}

fn stale_capacity() -> Value {
    json!({
        "cache_state": "persisted",
        "snapshot_at_ms": 1,
        "stale_after_ms": 1,
        "sources": [{
            "source": "codex",
            "slot": 1,
            "state": "available",
            "account_cohort_id": "a".repeat(64)
        }]
    })
}

fn inconsistent_upstream() -> Value {
    json!({
        "auth": {
            "account_count": 2,
            "accounts": [{
                "slot": 1,
                "access_token_expired": false,
                "native_owner_codex_home": null
            }]
        }
    })
}

fn mismatched_identities() -> Value {
    json!({
        "data": [{
            "slot": 1,
            "account_id_hash": "b".repeat(64),
            "account_cohort_id": "c".repeat(64)
        }]
    })
}

fn assert_three_reads(kinds: &[GatewayReadKind]) {
    assert_eq!(
        kinds,
        [
            GatewayReadKind::UpstreamHealth,
            GatewayReadKind::AdminCapacity,
            GatewayReadKind::AdminIdentity
        ]
    );
}

async fn run_with_upstream(
    upstream: Value,
    capacity_reply: Result<HttpReply, RuntimeError>,
    identity_reply: Result<HttpReply, RuntimeError>,
) -> (GatewayPoolResult, Vec<GatewayReadKind>) {
    let mut runtime = FakeRuntime {
        replies: VecDeque::from([reply(200, upstream), capacity_reply, identity_reply]),
        kinds: Vec::new(),
    };
    let result = gateway_pool_result(&scope(), &mut runtime, &FakeClock).await;
    (result, runtime.kinds)
}

async fn run_pair(
    capacity_reply: Result<HttpReply, RuntimeError>,
    identity_reply: Result<HttpReply, RuntimeError>,
) -> (GatewayPoolResult, Vec<GatewayReadKind>) {
    run_with_upstream(upstream(), capacity_reply, identity_reply).await
}

async fn assert_failure_pair(
    capacity_reply: Result<HttpReply, RuntimeError>,
    identity_reply: Result<HttpReply, RuntimeError>,
    expected_capacity: GatewayReadOutcome,
    expected_identity: GatewayReadOutcome,
    expected_cause: AuthHealthCause,
) {
    let (result, kinds) = run_pair(capacity_reply, identity_reply).await;
    assert_three_reads(&kinds);
    assert_eq!(
        result.facts.auth_health.as_ref().unwrap().state,
        crate::gateway::GatewayAccountHealthState::Unknown
    );
    assert_eq!(result.diagnostics.capacity_read, expected_capacity);
    assert_eq!(result.diagnostics.identity_read, expected_identity);
    assert_eq!(result.diagnostics.auth_health_cause, expected_cause);
}

async fn run(
    admin_reply: Result<HttpReply, RuntimeError>,
) -> (GatewayPoolResult, Vec<GatewayReadKind>) {
    run_pair(admin_reply.clone(), admin_reply).await
}

#[tokio::test]
async fn valid_admin_payloads_keep_health_ok_and_closed_diagnostics() {
    let (result, kinds) = run_pair(reply(200, capacity()), reply(200, identities())).await;
    assert_eq!(
        kinds,
        [
            GatewayReadKind::UpstreamHealth,
            GatewayReadKind::AdminCapacity,
            GatewayReadKind::AdminIdentity
        ]
    );
    assert_eq!(
        result.facts.auth_health.as_ref().unwrap().state,
        crate::gateway::GatewayAccountHealthState::Ok
    );
    assert_eq!(result.diagnostics.auth_health_cause, AuthHealthCause::Ok);
    assert_eq!(
        result.diagnostics.capacity_read,
        GatewayReadOutcome::Http {
            status: 200,
            truncated: false,
            json: GatewayJsonClass::Valid
        }
    );
    assert_eq!(
        result.diagnostics.identity_read,
        GatewayReadOutcome::Http {
            status: 200,
            truncated: false,
            json: GatewayJsonClass::Valid
        }
    );
}

#[tokio::test]
async fn failed_or_malformed_admin_reads_keep_unknown_and_bounded_outcomes() {
    let cases = [
        (
            Err(RuntimeError::Denied),
            GatewayReadOutcome::Runtime {
                error: GatewayRuntimeErrorClass::Denied,
            },
            AuthHealthCause::ReadInconclusive,
        ),
        (
            reply(401, Value::Null),
            GatewayReadOutcome::Http {
                status: 401,
                truncated: false,
                json: GatewayJsonClass::NotAttempted,
            },
            AuthHealthCause::ReadInconclusive,
        ),
        (
            Ok(HttpReply {
                status: 200,
                body: b"not-json".to_vec(),
                headers: Default::default(),
                truncated: false,
            }),
            GatewayReadOutcome::Http {
                status: 200,
                truncated: false,
                json: GatewayJsonClass::Invalid,
            },
            AuthHealthCause::ReadInconclusive,
        ),
        (
            Ok(HttpReply {
                status: 200,
                body: b"{}".to_vec(),
                headers: Default::default(),
                truncated: true,
            }),
            GatewayReadOutcome::Http {
                status: 200,
                truncated: true,
                json: GatewayJsonClass::NotAttempted,
            },
            AuthHealthCause::ReadInconclusive,
        ),
        (
            reply(200, json!({"unexpected": true})),
            GatewayReadOutcome::Http {
                status: 200,
                truncated: false,
                json: GatewayJsonClass::Valid,
            },
            AuthHealthCause::MetadataShape,
        ),
    ];
    for (admin_reply, expected, cause) in cases {
        let (result, _) = run(admin_reply).await;
        assert_eq!(
            result.facts.auth_health.as_ref().unwrap().state,
            crate::gateway::GatewayAccountHealthState::Unknown
        );
        assert_eq!(result.diagnostics.capacity_read, expected);
        assert_eq!(result.diagnostics.identity_read, expected);
        assert_eq!(result.diagnostics.auth_health_cause, cause);
    }
}

#[tokio::test]
async fn all_runtime_variants_are_reported_in_both_admin_read_positions() {
    let valid = GatewayReadOutcome::Http {
        status: 200,
        truncated: false,
        json: GatewayJsonClass::Valid,
    };
    for error in [
        RuntimeError::Unresolved,
        RuntimeError::Deadline,
        RuntimeError::Denied,
        RuntimeError::InvalidRequest,
        RuntimeError::Transport,
        RuntimeError::Protocol,
        RuntimeError::Truncated,
        RuntimeError::Io,
    ] {
        let failed = GatewayReadOutcome::Runtime {
            error: GatewayRuntimeErrorClass::from(error),
        };
        assert_failure_pair(
            Err(error),
            reply(200, identities()),
            failed,
            valid,
            AuthHealthCause::ReadInconclusive,
        )
        .await;
        assert_failure_pair(
            reply(200, capacity()),
            Err(error),
            valid,
            failed,
            AuthHealthCause::ReadInconclusive,
        )
        .await;
    }
}

#[tokio::test]
async fn non_200_statuses_are_reported_in_both_admin_read_positions() {
    let valid = GatewayReadOutcome::Http {
        status: 200,
        truncated: false,
        json: GatewayJsonClass::Valid,
    };
    for status in [401, 403, 404] {
        let failed = GatewayReadOutcome::Http {
            status,
            truncated: false,
            json: GatewayJsonClass::NotAttempted,
        };
        assert_failure_pair(
            raw_reply(status, b"{}".to_vec(), false),
            reply(200, identities()),
            failed,
            valid,
            AuthHealthCause::ReadInconclusive,
        )
        .await;
        assert_failure_pair(
            reply(200, capacity()),
            raw_reply(status, b"{}".to_vec(), false),
            valid,
            failed,
            AuthHealthCause::ReadInconclusive,
        )
        .await;
    }
}

#[tokio::test]
async fn truncation_invalid_json_and_missing_schema_are_reported_in_both_positions() {
    let valid = GatewayReadOutcome::Http {
        status: 200,
        truncated: false,
        json: GatewayJsonClass::Valid,
    };
    let outcomes = [
        (
            raw_reply(200, b"not-json".to_vec(), false),
            GatewayReadOutcome::Http {
                status: 200,
                truncated: false,
                json: GatewayJsonClass::Invalid,
            },
            AuthHealthCause::ReadInconclusive,
        ),
        (
            raw_reply(200, b"{}".to_vec(), true),
            GatewayReadOutcome::Http {
                status: 200,
                truncated: true,
                json: GatewayJsonClass::NotAttempted,
            },
            AuthHealthCause::ReadInconclusive,
        ),
        (
            reply(200, json!({"unexpected": true})),
            GatewayReadOutcome::Http {
                status: 200,
                truncated: false,
                json: GatewayJsonClass::Valid,
            },
            AuthHealthCause::MetadataShape,
        ),
    ];
    for (failed_reply, failed, cause) in outcomes {
        assert_failure_pair(
            failed_reply.clone(),
            reply(200, identities()),
            failed,
            valid,
            cause,
        )
        .await;
        assert_failure_pair(reply(200, capacity()), failed_reply, valid, failed, cause).await;
    }
}

#[tokio::test]
async fn parser_stale_count_cohort_and_joined_cases_keep_three_ordered_reads() {
    let cases = [
        (
            upstream(),
            stale_capacity(),
            identities(),
            crate::gateway::GatewayAccountHealthState::Unknown,
            AuthHealthCause::CapacityNotFresh,
        ),
        (
            inconsistent_upstream(),
            capacity(),
            identities(),
            crate::gateway::GatewayAccountHealthState::Unknown,
            AuthHealthCause::SlotMetadataInconsistent,
        ),
        (
            upstream(),
            capacity(),
            mismatched_identities(),
            crate::gateway::GatewayAccountHealthState::Unknown,
            AuthHealthCause::SlotsNotFullyVerified,
        ),
        (
            upstream(),
            capacity(),
            identities(),
            crate::gateway::GatewayAccountHealthState::Ok,
            AuthHealthCause::Ok,
        ),
    ];
    for (upstream, capacity, identity, state, cause) in cases {
        let (result, kinds) =
            run_with_upstream(upstream, reply(200, capacity), reply(200, identity)).await;
        assert_three_reads(&kinds);
        assert_eq!(result.facts.auth_health.as_ref().unwrap().state, state);
        assert_eq!(result.diagnostics.auth_health_cause, cause);
        assert_eq!(
            result.diagnostics.capacity_read,
            GatewayReadOutcome::Http {
                status: 200,
                truncated: false,
                json: GatewayJsonClass::Valid
            }
        );
        assert_eq!(
            result.diagnostics.identity_read,
            GatewayReadOutcome::Http {
                status: 200,
                truncated: false,
                json: GatewayJsonClass::Valid
            }
        );
    }
}

#[tokio::test]
async fn upstream_failure_does_not_attempt_admin_reads() {
    let mut runtime = FakeRuntime {
        replies: VecDeque::from([Err(RuntimeError::Denied)]),
        kinds: Vec::new(),
    };
    let result = gateway_pool_result(&scope(), &mut runtime, &FakeClock).await;
    assert_eq!(runtime.kinds, [GatewayReadKind::UpstreamHealth]);
    assert_eq!(
        result.diagnostics.capacity_read,
        GatewayReadOutcome::NotAttempted
    );
    assert_eq!(
        result.diagnostics.identity_read,
        GatewayReadOutcome::NotAttempted
    );
    assert_eq!(
        result.diagnostics.auth_health_cause,
        AuthHealthCause::NotAttempted
    );
}

#[test]
fn auth_health_detail_mapping_is_closed() {
    let cases = [
        (
            crate::gateway::GatewayAccountHealthState::Unknown,
            "gateway account health metadata was unavailable",
            AuthHealthCause::MetadataShape,
        ),
        (
            crate::gateway::GatewayAccountHealthState::Unknown,
            "gateway account capacity snapshot was not fresh",
            AuthHealthCause::CapacityNotFresh,
        ),
        (
            crate::gateway::GatewayAccountHealthState::Unknown,
            "gateway account slot metadata was inconsistent",
            AuthHealthCause::SlotMetadataInconsistent,
        ),
        (
            crate::gateway::GatewayAccountHealthState::Unknown,
            "gateway account usage was not fully verified",
            AuthHealthCause::SlotsNotFullyVerified,
        ),
        (
            crate::gateway::GatewayAccountHealthState::Unknown,
            "gateway account health read was inconclusive",
            AuthHealthCause::ReadInconclusive,
        ),
        (
            crate::gateway::GatewayAccountHealthState::Unknown,
            "SECRET_SENTINEL",
            AuthHealthCause::Unrecognized,
        ),
    ];
    for (state, detail, expected) in cases {
        let health = crate::gateway::GatewayAccountHealth {
            state,
            slots: Vec::new(),
            detail: Some(detail.to_owned()),
        };
        assert_eq!(auth_health_cause(&health), expected);
    }
}

struct ServiceRuntime {
    outputs: VecDeque<Result<ProcessOutput, RuntimeError>>,
    calls: Vec<FixedOperation>,
}

impl ServiceRuntime {
    fn new(outputs: Vec<Result<ProcessOutput, RuntimeError>>) -> Self {
        Self {
            outputs: outputs.into(),
            calls: Vec::new(),
        }
    }
}

impl RuntimePort for ServiceRuntime {
    fn run_helper(
        &mut self,
        _target: ExecutionTarget,
        _invocation: HelperInvocation,
        _stdin: Option<Vec<u8>>,
        _deadline: Duration,
    ) -> impl Future<Output = Result<HelperRun, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }

    fn network(
        &mut self,
        _request: NetworkRequest,
    ) -> impl Future<Output = Result<HttpReply, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }

    fn rpc(
        &mut self,
        _profile: crate::ProfileId,
    ) -> impl Future<Output = Result<RpcSession, RuntimeError>> + Send {
        async { Err(RuntimeError::Denied) }
    }

    fn fixed_operation(
        &mut self,
        operation: FixedOperation,
    ) -> impl Future<Output = Result<ProcessOutput, RuntimeError>> + Send {
        self.calls.push(operation);
        let result = self
            .outputs
            .pop_front()
            .unwrap_or(Err(RuntimeError::Denied));
        async move { result }
    }
}

fn service_output(code: i32, stdout: &str) -> Result<ProcessOutput, RuntimeError> {
    Ok(ProcessOutput {
        code: Some(code),
        timed_out: false,
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: 1,
    })
}

fn service_scope(target: ExecutionTarget, invocation: HelperInvocation) -> HelperScope {
    let home = match target {
        ExecutionTarget::Remote(HostId::Mac) => PathBuf::from("/Users/nv"),
        ExecutionTarget::Remote(HostId::Vps) => PathBuf::from("/home/codex"),
        ExecutionTarget::LocalPi => PathBuf::from("/home/pi"),
    };
    HelperScope::fixture(
        target,
        home,
        invocation.clone(),
        crate::verb::verb_needs(invocation.verb()).iter().copied(),
    )
}

fn running_job() -> Result<ProcessOutput, RuntimeError> {
    service_output(
        0,
        "state = running\npath = /Users/nv/Library/LaunchAgents/com.ubiquity.ai.local.plist\nlast exit code = 0\narguments = {\n/usr/bin/x\n}\n",
    )
}

fn stopped_job() -> Result<ProcessOutput, RuntimeError> {
    service_output(
        0,
        "state = spawn scheduled\npath = /Users/nv/Library/LaunchAgents/com.ubiquity.ai.local.plist\nlast exit code = 1\narguments = {\n/usr/bin/x\n}\n",
    )
}

#[tokio::test]
async fn vps_inactive_unit_starts_once_with_the_fixed_verb() {
    let target = ExecutionTarget::Remote(HostId::Vps);
    let invocation = HelperInvocation::GatewayEnsure;
    let mut runtime = ServiceRuntime::new(vec![
        service_output(0, "inactive\n"),
        service_output(0, ""),
        service_output(0, "active\n"),
    ]);
    let result = gateway_ensure(&service_scope(target, invocation), &mut runtime).await;
    assert_eq!(result.ok, Some(true));
    assert_eq!(result.fields["result"], "started");
    assert_eq!(result.fields["action"], "start");
    assert_eq!(result.fields["activeState"], "active");
    assert_eq!(
        runtime.calls,
        [
            FixedOperation::GatewayUnitRead,
            FixedOperation::GatewayEnsureStart,
            FixedOperation::GatewayUnitRead,
        ]
    );
}

#[tokio::test]
async fn vps_active_unit_is_running_and_is_never_restarted() {
    let target = ExecutionTarget::Remote(HostId::Vps);
    let invocation = HelperInvocation::GatewayEnsure;
    let mut runtime = ServiceRuntime::new(vec![service_output(0, "active\n")]);
    let result = gateway_ensure(&service_scope(target, invocation), &mut runtime).await;
    assert_eq!(result.ok, Some(true));
    assert_eq!(result.fields["result"], "running");
    assert_eq!(result.fields["action"], "none");
    assert_eq!(runtime.calls, [FixedOperation::GatewayUnitRead]);
}

#[tokio::test]
async fn mac_running_job_is_running_and_is_never_kicked() {
    let target = ExecutionTarget::Remote(HostId::Mac);
    let invocation = HelperInvocation::GatewayEnsure;
    let mut runtime = ServiceRuntime::new(vec![running_job()]);
    let result = gateway_ensure(&service_scope(target, invocation), &mut runtime).await;
    assert_eq!(result.ok, Some(true));
    assert_eq!(result.fields["result"], "running");
    assert_eq!(result.fields["action"], "none");
    assert_eq!(runtime.calls, [FixedOperation::GatewayJobRead]);
}

#[tokio::test]
async fn mac_stopped_job_is_kickstarted_and_verified() {
    let target = ExecutionTarget::Remote(HostId::Mac);
    let invocation = HelperInvocation::GatewayEnsure;
    let mut runtime =
        ServiceRuntime::new(vec![stopped_job(), service_output(0, ""), running_job()]);
    let result = gateway_ensure(&service_scope(target, invocation), &mut runtime).await;
    assert_eq!(result.ok, Some(true));
    assert_eq!(result.fields["result"], "started");
    assert_eq!(result.fields["action"], "start");
    assert_eq!(result.fields["activeState"], "active");
    assert_eq!(
        runtime.calls,
        [
            FixedOperation::GatewayJobRead,
            FixedOperation::GatewayEnsureStart,
            FixedOperation::GatewayJobRead,
        ]
    );
}

#[tokio::test]
async fn restart_refuses_an_inactive_unit_without_touching_it() {
    let target = ExecutionTarget::Remote(HostId::Vps);
    let invocation = HelperInvocation::GatewayRestart;
    let mut runtime = ServiceRuntime::new(vec![service_output(0, "inactive\n")]);
    let result = gateway_restart(&service_scope(target, invocation), &mut runtime).await;
    assert_eq!(result.ok, Some(false));
    assert_eq!(result.fields["result"], "not-active");
    assert_eq!(result.fields["action"], "none");
    assert_eq!(runtime.calls, [FixedOperation::GatewayUnitRead]);
}

#[tokio::test]
async fn restart_kickstarts_an_active_mac_job_once() {
    let target = ExecutionTarget::Remote(HostId::Mac);
    let invocation = HelperInvocation::GatewayRestart;
    let mut runtime =
        ServiceRuntime::new(vec![running_job(), service_output(0, ""), running_job()]);
    let result = gateway_restart(&service_scope(target, invocation), &mut runtime).await;
    assert_eq!(result.ok, Some(true));
    assert_eq!(result.fields["result"], "restarted");
    assert_eq!(result.fields["action"], "restart");
    assert_eq!(
        runtime.calls,
        [
            FixedOperation::GatewayJobRead,
            FixedOperation::GatewayRestart,
            FixedOperation::GatewayJobRead,
        ]
    );
}

#[test]
fn vps_health_200_resolves_wrapped_lsof_absence() {
    let mut evaluation =
        crate::gateway::evaluate_vps_gateway(crate::gateway::GatewayListenerState::Absent, None);
    evaluation.health = Some(200);
    apply_vps_health_fallback(&mut evaluation);
    assert_eq!(evaluation.status, crate::gateway::GatewayStatus::Ok);
    assert!(evaluation.detail.is_none());

    let mut stopped =
        crate::gateway::evaluate_vps_gateway(crate::gateway::GatewayListenerState::Absent, None);
    stopped.health = None;
    apply_vps_health_fallback(&mut stopped);
    assert_eq!(stopped.status, crate::gateway::GatewayStatus::Unavailable);
}
