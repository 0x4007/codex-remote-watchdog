//! Real helper envelopes cross the controller observation boundary here.

use super::*;
use futures_util::{SinkExt, StreamExt};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use tokio::net::UnixStream;
use tokio_tungstenite::tungstenite::Message;
use watchdog_native::helper::{run_scope, HelperRequest, HelperScope};
use watchdog_native::rpc::{RpcDeadlines, RpcSession};
use watchdog_native::runtime::{GatewayReadKind, VersionReadKind};
use watchdog_native::verb::verb_needs;

const NOW: i64 = 1_800_000_000_000;

#[derive(Clone)]
struct HelperFacts {
    daemon: bool,
    empty_pool: bool,
    old_refresh: bool,
    expired: bool,
    usage: Option<u16>,
    native: bool,
    owner: Option<Option<&'static str>>,
    stale_capacity: bool,
    gateway_account: &'static str,
    managed: Option<&'static str>,
    running: &'static str,
}

impl Default for HelperFacts {
    fn default() -> Self {
        Self {
            daemon: true,
            empty_pool: false,
            old_refresh: false,
            expired: false,
            usage: Some(200),
            native: true,
            owner: Some(None),
            stale_capacity: false,
            gateway_account: FIXTURE_ACCOUNT_ID,
            managed: Some("0.163.0"),
            running: "0.163.0",
        }
    }
}

struct HelperRuntime {
    facts: HelperFacts,
    session: Option<RpcSession>,
}

impl RuntimePort for HelperRuntime {
    async fn run_helper(
        &mut self,
        _target: ExecutionTarget,
        _invocation: HelperInvocation,
        _stdin: Option<Vec<u8>>,
        _deadline: Duration,
    ) -> Result<HelperRun, RuntimeError> {
        panic!("the helper fixture cannot launch another helper")
    }

    async fn network(&mut self, request: NetworkRequest) -> Result<HttpReply, RuntimeError> {
        let NetworkRequest::GatewayRead { kind } = request else {
            panic!("only passive gateway reads are allowed in this helper fixture")
        };
        let body = match kind {
            GatewayReadKind::Models => json!({"data": [{"id": "fixture"}]}),
            GatewayReadKind::Health => {
                return Ok(HttpReply {
                    status: 200,
                    body: br#"{"status":"available"}"#.to_vec(),
                    headers: Default::default(),
                    truncated: false,
                });
            }
            GatewayReadKind::AuthStatus => {
                return Ok(HttpReply {
                    status: 401,
                    body: Vec::new(),
                    headers: Default::default(),
                    truncated: false,
                });
            }
            GatewayReadKind::UpstreamHealth => {
                let mut slot = json!({
                    "slot": 1,
                    "access_token_expired": self.facts.expired,
                    "refresh_recommended": self.facts.expired
                });
                if let Some(owner) = self.facts.owner {
                    slot["native_owner_codex_home"] = json!(owner);
                }
                json!({"auth": {"source": "kv", "account_count": if self.facts.empty_pool {0} else {1}, "accounts": if self.facts.empty_pool {vec![]} else {vec![slot]}}})
            }
            GatewayReadKind::AdminCapacity => {
                let Some(status) = self.facts.usage else {
                    return Err(RuntimeError::Deadline);
                };
                json!({
                    "cache_state": if self.facts.stale_capacity { "persisted" } else { "live" },
                    "snapshot_at_ms": NOW - 60_000,
                    "stale_after_ms": 30_000,
                    "sources": [{"source": "codex", "slot": 1,
                        "state": if status == 200 { "available" } else { "unavailable" },
                        "failure_status": if status == 200 { Value::Null } else { json!(status) },
                        "account_cohort_id": "c".repeat(64)}]
                })
            }
            GatewayReadKind::AdminIdentity => json!({"data": [{"slot": 1,
                "account_id_hash": sha256_hex(self.facts.gateway_account.as_bytes()),
                "account_cohort_id": "c".repeat(64)}]}),
        };
        Ok(HttpReply {
            status: 200,
            body: serde_json::to_vec(&body).unwrap(),
            headers: Default::default(),
            truncated: false,
        })
    }

    async fn socket_state(&mut self, _profile: ProfileId) -> Result<bool, RuntimeError> {
        Ok(self.facts.daemon)
    }

    async fn rpc(&mut self, profile: ProfileId) -> Result<RpcSession, RuntimeError> {
        assert_eq!(profile, ProfileId::Primary);
        self.session.take().ok_or(RuntimeError::Unresolved)
    }

    async fn fixed_operation(
        &mut self,
        operation: FixedOperation,
    ) -> Result<ProcessOutput, RuntimeError> {
        Ok(match operation {
            FixedOperation::VersionRead {
                kind: VersionReadKind::Cli,
            } => process_output(0, b"codex-cli 0.163.0\n".to_vec()),
            FixedOperation::VersionRead {
                kind: VersionReadKind::ManagedPackage,
            } => process_output(
                0,
                serde_json::to_vec(&json!({"managedCodexVersion": self.facts.managed})).unwrap(),
            ),
            FixedOperation::GatewayListenerRead => process_output(
                0,
                b"bun 42 fixture 10u IPv4 TCP 127.0.0.1:7999 (LISTEN)\n".to_vec(),
            ),
            FixedOperation::GatewayUnitRead => process_output(0, b"active\n".to_vec()),
            _ => panic!("the helper fixture cannot perform a mutating operation"),
        })
    }
}

async fn helper_output(invocation: HelperInvocation, facts: HelperFacts) -> HelperRun {
    let home = tempfile::tempdir().unwrap();
    fs::create_dir_all(home.path().join(".codex")).unwrap();
    fs::create_dir_all(home.path().join(".local/bin")).unwrap();
    fs::write(
        home.path().join(".local/bin/codex"),
        b"fixture only; never executed",
    )
    .unwrap();
    fs::write(home.path().join(".codex/config.toml"),
        "model_provider = 'uos'\nmodel = 'fixture'\n[model_providers.uos]\nbase_url = 'http://127.0.0.1:7999/v1'\n").unwrap();
    let auth = json!({
        "auth_mode": if facts.native { "chatgpt" } else { "chatgptAuthTokens" },
        "tokens": {"access_token": fixture_jwt(), "id_token": fixture_jwt(),
            "refresh_token": if facts.native { "fabricated-refresh" } else { "" },
            "account_id": FIXTURE_ACCOUNT_ID},
        "last_refresh": if facts.old_refresh {"2026-01-01T00:00:00Z"} else {"2027-01-15T08:00:00Z"}
    });
    let path = home.path().join(".codex/auth.json");
    fs::write(&path, serde_json::to_vec(&auth).unwrap()).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();

    let mut server = None;
    let session = if facts.daemon {
        let (client, peer) = UnixStream::pair().unwrap();
        let running = facts.running;
        server = Some(tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(peer).await.unwrap();
            while let Some(message) = ws.next().await {
                let message = message.unwrap();
                let Message::Text(text) = message else { break };
                let request: Value = serde_json::from_str(&text).unwrap();
                let result = match request["method"].as_str().unwrap() {
                    "initialize" => json!({"userAgent": format!("codex/{running}")}),
                    "initialized" => continue,
                    "model/list" => json!({"data": [{"id": "fixture"}], "nextCursor": null}),
                    "remoteControl/status/read" => {
                        json!({"status": "connected", "environmentId": "fixture"})
                    }
                    "account/read" => {
                        assert_eq!(request["params"]["refreshToken"], false);
                        json!({})
                    }
                    "account/rateLimits/read" => json!({}),
                    "thread/list" => json!({"data": [], "nextCursor": null}),
                    method => panic!("unexpected non-passive RPC: {method}"),
                };
                ws.send(Message::Text(
                    json!({"id": request["id"], "result": result})
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
            }
        }));
        Some(
            RpcSession::from_stream(client, RpcDeadlines::default())
                .await
                .unwrap(),
        )
    } else {
        None
    };
    let scope = HelperScope::fixture(
        ExecutionTarget::Remote(HostId::Vps),
        home.path(),
        invocation.clone(),
        verb_needs(invocation.verb()).iter().copied(),
    );
    let mut runtime = HelperRuntime { facts, session };
    let envelope = run_scope(
        &scope,
        HelperRequest::new(invocation, None).unwrap(),
        &mut runtime,
        &FakeClock::new(NOW),
    )
    .await
    .unwrap();
    if let Some(server) = server {
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
    }
    assert!(!envelope.fields.contains_key("gatewayAuth"));
    HelperRun {
        process: process_output(0, serde_json::to_vec(&envelope).unwrap()),
        envelope: None,
    }
}

async fn observe_in_controller(
    run: HelperRun,
) -> (
    watchdog_native::controller::CycleSummary,
    FakeRuntime,
    FakeState,
) {
    let state = FakeState::with_cooldown(fresh_state(NOW));
    let mut runtime = FakeRuntime::new();
    runtime.push(ExecutionTarget::Remote(HostId::Vps), "cycle", run);
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        healthy_cycle(),
    );
    let summary = run_cycle(&state, &mut runtime, &FakeClock::new(NOW))
        .await
        .unwrap();
    (summary, runtime, state)
}

#[tokio::test]
async fn real_unhealthy_cycle_preserves_daemon_pool_profiles_and_policy() {
    for (facts, status, pool) in [
        (
            HelperFacts {
                daemon: false,
                ..HelperFacts::default()
            },
            "daemon_down",
            "ok",
        ),
        (
            HelperFacts {
                expired: true,
                ..HelperFacts::default()
            },
            "ok",
            "dead_slot",
        ),
        (
            HelperFacts {
                usage: Some(401),
                ..HelperFacts::default()
            },
            "ok",
            "ok",
        ),
        (
            HelperFacts {
                usage: None,
                ..HelperFacts::default()
            },
            "ok",
            "ok",
        ),
    ] {
        let run = helper_output(HelperInvocation::Cycle, facts).await;
        let envelope: Value = serde_json::from_slice(&run.process.stdout).unwrap();
        assert_eq!(envelope["ok"], false);
        assert_eq!(envelope["credentialPolicy"], "host-local");
        let (summary, runtime, state) = observe_in_controller(run).await;
        assert_eq!(state.snapshot().hosts.vps.last_status, status);
        let host = summary
            .events
            .iter()
            .find(|e| e.action == "host" && e.host.as_deref() == Some("vps"))
            .unwrap();
        assert_eq!(host.fields.get("pool").map(String::as_str), Some(pool));
        assert!(runtime
            .helper_calls("validate")
            .iter()
            .any(|call| call.target == ExecutionTarget::Remote(HostId::Vps)));
        if status == "daemon_down" {
            assert!(runtime
                .helper_calls("recover")
                .iter()
                .any(|call| call.target == ExecutionTarget::Remote(HostId::Vps)));
        }
        assert_eq!(runtime.network_calls("system-one"), 0);
    }
}

#[tokio::test]
async fn incomplete_or_untrusted_real_cycle_discards_all_observations() {
    let base = helper_output(HelperInvocation::Cycle, HelperFacts::default()).await;
    for kind in [
        "malformed",
        "missing-report",
        "truncated",
        "timed-out",
        "wrong-operation",
        "missing-operation",
        "missing-ok",
        "wrong-protocol",
        "malformed-protocol",
        "exit-failure",
        "unknown-exit",
        "unreachable",
    ] {
        let mut run = base.clone();
        match kind {
            "malformed" => run.process.stdout = b"{broken".to_vec(),
            "truncated" => run.process.stdout_truncated = true,
            "timed-out" => run.process.timed_out = true,
            "exit-failure" => run.process.code = Some(65),
            "unknown-exit" => run.process.code = None,
            "unreachable" => run.process.code = Some(255),
            _ => {
                let mut value: Value = serde_json::from_slice(&run.process.stdout).unwrap();
                match kind {
                    "missing-report" => value["report"] = Value::Null,
                    "wrong-operation" => value["op"] = json!("probe"),
                    "missing-operation" => {
                        value.as_object_mut().unwrap().remove("op");
                    }
                    "missing-ok" => {
                        value.as_object_mut().unwrap().remove("ok");
                    }
                    "wrong-protocol" => value["protocolVersion"] = json!(999),
                    "malformed-protocol" => value["protocolVersion"] = json!("invalid"),
                    _ => unreachable!(),
                }
                run.process.stdout = serde_json::to_vec(&value).unwrap();
            }
        }
        let (_, runtime, state) = observe_in_controller(run).await;
        assert_eq!(
            state.snapshot().hosts.vps.last_status,
            if kind == "unreachable" {
                "unreachable"
            } else {
                "helper_error"
            },
            "{kind}"
        );
        assert!(runtime.helper_calls("validate").is_empty(), "{kind}");
        assert!(runtime.helper_calls("recover").is_empty(), "{kind}");
        assert!(runtime.helper_calls("restart-daemon").is_empty(), "{kind}");
    }
}

#[tokio::test]
async fn real_probe_readback_reaches_only_stable_selected_package_reload() {
    for (managed, running, probe_managed, probe_running, probe_op, expected) in [
        (
            Some("0.164.0"),
            "0.163.0",
            Some("0.164.0"),
            "0.163.0",
            HelperInvocation::Probe,
            1,
        ),
        (
            Some("0.164.0"),
            "0.163.0",
            Some("0.164.0"),
            "0.164.0",
            HelperInvocation::Probe,
            0,
        ),
        (
            Some("0.164.0"),
            "0.163.0",
            None,
            "0.163.0",
            HelperInvocation::Probe,
            0,
        ),
        (
            Some("0.164.0"),
            "0.163.0",
            Some("0.164.0-alpha.1"),
            "0.163.0",
            HelperInvocation::Probe,
            0,
        ),
        (
            Some("0.164.0"),
            "0.163.0",
            Some("0.164.0"),
            "0.163.0",
            HelperInvocation::Cycle,
            0,
        ),
        (
            Some("0.163.0"),
            "0.163.0",
            Some("0.163.0"),
            "0.163.0",
            HelperInvocation::Probe,
            0,
        ),
    ] {
        let cycle = helper_output(
            HelperInvocation::Cycle,
            HelperFacts {
                managed,
                running,
                ..HelperFacts::default()
            },
        )
        .await;
        let probe = helper_output(
            probe_op,
            HelperFacts {
                managed: probe_managed,
                running: probe_running,
                ..HelperFacts::default()
            },
        )
        .await;
        let state = FakeState::new(fresh_state(NOW));
        let mut runtime = FakeRuntime::new();
        runtime.push(ExecutionTarget::Remote(HostId::Vps), "cycle", cycle);
        runtime.push(
            ExecutionTarget::Remote(HostId::Mac),
            "cycle",
            healthy_cycle(),
        );
        runtime.push(ExecutionTarget::Remote(HostId::Vps), "probe", probe);
        run_cycle(&state, &mut runtime, &FakeClock::new(NOW))
            .await
            .unwrap();
        assert_eq!(
            runtime.helper_calls("restart-daemon").len(),
            expected,
            "managed={managed:?} readback={probe_managed:?}/{probe_running}"
        );
        assert_eq!(runtime.network_calls("system-one"), 0);
    }
}

#[tokio::test]
async fn real_gateway_health_joins_only_valid_same_account_native_logins() {
    for (facts, validation_class, expected, drift) in [
        (
            HelperFacts {
                usage: Some(401),
                ..HelperFacts::default()
            },
            "valid",
            "auth_drift",
            "1",
        ),
        (
            HelperFacts {
                gateway_account: "independent-account",
                ..HelperFacts::default()
            },
            "valid",
            "ok",
            "",
        ),
        (
            HelperFacts {
                usage: Some(401),
                gateway_account: "independent-account",
                ..HelperFacts::default()
            },
            "valid",
            "auth_failed",
            "",
        ),
        (
            HelperFacts {
                usage: Some(401),
                owner: Some(Some("/fixture/.codex")),
                ..HelperFacts::default()
            },
            "valid",
            "auth_failed",
            "",
        ),
        (
            HelperFacts {
                usage: Some(401),
                owner: None,
                ..HelperFacts::default()
            },
            "valid",
            "auth_failed",
            "",
        ),
        (
            HelperFacts {
                usage: Some(401),
                native: false,
                ..HelperFacts::default()
            },
            "valid",
            "auth_failed",
            "",
        ),
        (
            HelperFacts {
                usage: Some(401),
                ..HelperFacts::default()
            },
            "unknown",
            "auth_failed",
            "",
        ),
        (
            HelperFacts {
                usage: Some(401),
                ..HelperFacts::default()
            },
            "invalid",
            "auth_failed",
            "",
        ),
        (
            HelperFacts {
                usage: None,
                ..HelperFacts::default()
            },
            "valid",
            "unknown",
            "",
        ),
        (
            HelperFacts {
                usage: Some(401),
                stale_capacity: true,
                ..HelperFacts::default()
            },
            "valid",
            "unknown",
            "",
        ),
    ] {
        let run = helper_output(HelperInvocation::Cycle, facts).await;
        let envelope: Value = serde_json::from_slice(&run.process.stdout).unwrap();
        let validated_sha = envelope["profiles"][0]["sha256"].clone();
        let state = FakeState::with_cooldown(fresh_state(NOW));
        let mut runtime = FakeRuntime::new();
        runtime.push(ExecutionTarget::Remote(HostId::Vps), "cycle", run);
        runtime.push(
            ExecutionTarget::Remote(HostId::Mac),
            "cycle",
            healthy_cycle(),
        );
        runtime.push(
            ExecutionTarget::Remote(HostId::Vps),
            "validate",
            envelope_run(
                "validate",
                Some(true),
                json!({"result": {"profile":"primary", "class": validation_class, "httpStatus": null, "detail": null, "validatedSha256":validated_sha}}),
                None,
            ),
        );
        let summary = run_cycle(&state, &mut runtime, &FakeClock::new(NOW))
            .await
            .unwrap();
        let auth = summary
            .events
            .iter()
            .find(|event| event.action == "gateway-auth" && event.host.as_deref() == Some("vps"))
            .unwrap();
        assert_eq!(auth.result.as_deref(), Some(expected));
        assert_eq!(
            auth.fields.get("driftSlots").map(String::as_str),
            Some(drift)
        );
        assert!(runtime.helper_calls("restart-daemon").is_empty());
        assert_eq!(runtime.network_calls("system-one"), 0);
    }
}

pub(super) async fn round1_health_fixture(kind: &str) -> HelperRun {
    let mut facts = HelperFacts::default();
    match kind {
        "empty" => facts.empty_pool = true,
        "expired" => facts.expired = true,
        "unknown" => facts.stale_capacity = true,
        "healthy" => {}
        other => panic!("unknown fixture {other}"),
    }
    helper_output(HelperInvocation::Cycle, facts).await
}

pub(super) async fn round1_deferred_refresh_fixture() -> HelperRun {
    helper_output(
        HelperInvocation::RefreshProfile {
            profile: ProfileId::Primary,
        },
        HelperFacts {
            daemon: false,
            old_refresh: true,
            ..HelperFacts::default()
        },
    )
    .await
}

#[tokio::test]
async fn unreachable_vps_alerts_a_person_while_an_unreachable_mac_stays_quiet() {
    let mut unreachable = helper_output(HelperInvocation::Cycle, HelperFacts::default()).await;
    unreachable.process.code = Some(255);

    let state = FakeState::with_cooldown(fresh_state(NOW));
    let mut runtime = FakeRuntime::new();
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        unreachable.clone(),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        healthy_cycle(),
    );
    let first = run_cycle(&state, &mut runtime, &FakeClock::new(NOW))
        .await
        .unwrap();
    assert_eq!(first.notifications_sent, 0);
    assert!(first.events.iter().any(|event| {
        event.action == "host-unobservable-alert"
            && event.host.as_deref() == Some("vps")
            && event.result.as_deref() == Some("pending")
    }));

    let second_now = NOW + 300_000;
    runtime.push(ExecutionTarget::Remote(HostId::Vps), "cycle", unreachable);
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        healthy_cycle(),
    );
    let summary = run_cycle(&state, &mut runtime, &FakeClock::new(second_now))
        .await
        .unwrap();
    assert_eq!(summary.notifications_sent, 1);
    assert_eq!(runtime.notify_requests.len(), 1);
    assert_eq!(runtime.notify_requests[0].issue_key, "unobservable:vps");
    assert!(runtime.notify_requests[0]
        .message
        .contains("Probe result: unreachable"));
    assert!(summary.events.iter().any(|event| {
        event.action == "host-unobservable-alert"
            && event.host.as_deref() == Some("vps")
            && event.result.as_deref() == Some("sent")
    }));

    let state = FakeState::with_cooldown(fresh_state(NOW));
    let mut runtime = FakeRuntime::new();
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        healthy_cycle(),
    );
    runtime.push(ExecutionTarget::Remote(HostId::Mac), "cycle", {
        let mut run = helper_output(HelperInvocation::Cycle, HelperFacts::default()).await;
        run.process.code = Some(255);
        run
    });
    let summary = run_cycle(&state, &mut runtime, &FakeClock::new(NOW))
        .await
        .unwrap();
    assert_eq!(state.snapshot().hosts.mac.last_status, "unreachable");
    assert!(runtime
        .notify_requests
        .iter()
        .all(|request| !request.issue_key.starts_with("unobservable:")));
    assert!(!summary
        .events
        .iter()
        .any(|event| event.action == "host-unobservable-alert"));
}
