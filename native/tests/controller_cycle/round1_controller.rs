//! Final-review controller corrections over real durable state and typed helpers.
use super::*;

fn typed_envelope(run: &HelperRun) -> HelperEnvelope {
    run.envelope
        .clone()
        .unwrap_or_else(|| serde_json::from_slice(&run.process.stdout).unwrap())
}
use watchdog_native::protocol::ValidationClass;
use watchdog_native::state::{FileStateStore, ReleaseCheckState, ValidationCacheEntry};

const NOW: i64 = 1_800_000_000_000;
const SHA: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const ACCOUNT: &str = "aaaaaaaaaaaaaaaa";

struct DurableMaintenance {
    disk: FileStateStore,
    _temp: TempDir,
    saves: AtomicUsize,
    fail_at: usize,
    cache_now: AtomicI64,
}
impl DurableMaintenance {
    fn new(fail_at: usize) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let disk = FileStateStore {
            paths: watchdog_paths(temp.path()),
        };
        let mut initial = fresh_state(NOW);
        initial.hosts.mac.next_due_ms = NOW + 10 * 86_400_000;
        initial.release = Some(ReleaseCheckState {
            checked_ms: NOW,
            latest: Some("0.163.0".to_owned()),
            extra: Map::new(),
        });
        initial
            .pins
            .insert("primary".to_owned(), ACCOUNT.to_owned());
        disk.save(&initial).unwrap();
        Self {
            disk,
            _temp: temp,
            saves: AtomicUsize::new(0),
            fail_at,
            cache_now: AtomicI64::new(NOW),
        }
    }
}
impl ControllerStatePort for DurableMaintenance {
    type Error = io::Error;
    fn load(&self, now: i64) -> Result<WatchdogState, Self::Error> {
        self.disk.load(now).map_err(io::Error::other)
    }
    fn save(&self, state: &WatchdogState) -> Result<(), Self::Error> {
        if self.saves.fetch_add(1, Ordering::SeqCst) + 1 == self.fail_at {
            return Err(io::Error::other("synthetic reservation/final save failure"));
        }
        self.disk.save(state).map_err(io::Error::other)
    }
    fn acquire_cycle_lock(
        &self,
        now: i64,
    ) -> Result<watchdog_native::state::WatchdogLock, Self::Error> {
        self.disk.acquire_lock(now).map_err(io::Error::other)
    }
    fn load_validation_cache(&self) -> Result<ValidationCache, Self::Error> {
        Ok(ValidationCache::from([(
            SHA.to_owned(),
            ValidationCacheEntry {
                sha256: SHA.to_owned(),
                class: watchdog_native::protocol::ValidationClass::Valid,
                http_status: Some(200),
                detail: None,
                checked_ms: self.cache_now.load(Ordering::SeqCst),
            },
        )]))
    }
}

struct AuditRuntime {
    inner: FakeRuntime,
    paths: watchdog_native::state::WatchdogPaths,
    verb: &'static str,
    audit: bool,
    pause: bool,
    effects: usize,
    expected_ms: i64,
}
impl AuditRuntime {
    fn new(state: &DurableMaintenance, verb: &'static str) -> Self {
        Self {
            inner: FakeRuntime::new(),
            paths: state.disk.paths.clone(),
            verb,
            audit: true,
            pause: false,
            effects: 0,
            expected_ms: NOW,
        }
    }
}
impl RuntimePort for AuditRuntime {
    async fn run_helper(
        &mut self,
        target: ExecutionTarget,
        invocation: HelperInvocation,
        stdin: Option<Vec<u8>>,
        deadline: Duration,
    ) -> Result<HelperRun, RuntimeError> {
        if invocation.verb().as_str() == self.verb {
            self.effects += 1;
            if self.audit {
                let saved = watchdog_native::state::load_watchdog_state(&self.paths, NOW).unwrap();
                let timestamp = if self.verb == "update" {
                    saved.hosts.vps.last_update_ms
                } else {
                    saved.refresh_attempts.get("vps:primary").copied()
                };
                assert_eq!(
                    timestamp,
                    Some(self.expected_ms),
                    "reservation must be durable before maintenance effect"
                );
                assert_eq!(saved.pins.get("primary").map(String::as_str), Some(ACCOUNT));
            }
            if self.pause {
                std::future::pending::<()>().await;
            }
        }
        self.inner
            .run_helper(target, invocation, stdin, deadline)
            .await
    }
    async fn network(&mut self, request: NetworkRequest) -> Result<HttpReply, RuntimeError> {
        self.inner.network(request).await
    }
    async fn rpc(
        &mut self,
        profile: ProfileId,
    ) -> Result<watchdog_native::rpc::RpcSession, RuntimeError> {
        self.inner.rpc(profile).await
    }
    async fn socket_state(&mut self, profile: ProfileId) -> Result<bool, RuntimeError> {
        self.inner.socket_state(profile).await
    }
    async fn fixed_operation(
        &mut self,
        operation: FixedOperation,
    ) -> Result<ProcessOutput, RuntimeError> {
        self.inner.fixed_operation(operation).await
    }
}

fn queue(runtime: &mut FakeRuntime, verb: &str) {
    let mut cycle = healthy_cycle();
    if verb == "update" {
        cycle
            .envelope
            .as_mut()
            .unwrap()
            .fields
            .get_mut("report")
            .unwrap()["codexVersion"] = json!("0.162.0");
    } else {
        cycle.envelope.as_mut().unwrap().fields.insert(
            "profiles".to_owned(),
            json!([profile(
                "primary",
                true,
                Some("chatgpt"),
                Some(SHA),
                Some(ACCOUNT),
                Some("bbbbbbbbbbbbbbbb"),
                None,
                Some(NOW + 3 * 86_400_000),
                Some(NOW - 2 * 86_400_000),
                None
            )]),
        );
    }
    runtime.push(ExecutionTarget::Remote(HostId::Vps), "cycle", cycle);
}

#[tokio::test]
async fn round1_reservation_failure_prevents_update_and_refresh_effects() {
    for verb in ["update", "refresh-profile"] {
        let state = DurableMaintenance::new(1);
        let mut runtime = AuditRuntime::new(&state, verb);
        runtime.audit = false;
        queue(&mut runtime.inner, verb);
        let result = run_cycle(&state, &mut runtime, &FakeClock::new(NOW)).await;
        assert!(
            matches!(
                result,
                Err(watchdog_native::controller::ControllerError::Persistence)
            ),
            "{verb}"
        );
        assert_eq!(runtime.effects, 0, "{verb}");
    }
}

#[tokio::test]
async fn round1_reservations_survive_cancellation_and_reload() {
    for verb in ["update", "refresh-profile"] {
        let state = DurableMaintenance::new(usize::MAX);
        let mut runtime = AuditRuntime::new(&state, verb);
        runtime.pause = true;
        queue(&mut runtime.inner, verb);
        let clock = FakeClock::new(NOW);
        assert!(tokio::time::timeout(
            Duration::from_millis(25),
            run_cycle(&state, &mut runtime, &clock)
        )
        .await
        .is_err());
        let saved = state.disk.load(NOW).unwrap();
        assert_eq!(
            if verb == "update" {
                saved.hosts.vps.last_update_ms
            } else {
                saved.refresh_attempts.get("vps:primary").copied()
            },
            Some(NOW)
        );
        let mut next = AuditRuntime::new(&state, verb);
        queue(&mut next.inner, verb);
        run_cycle(&state, &mut next, &FakeClock::new(NOW + 299_999))
            .await
            .unwrap();
        assert_eq!(
            next.effects, 0,
            "update failure backoff/daily reservation must survive cancellation: {verb}"
        );
    }
}

#[tokio::test]
async fn round1_reservations_survive_failed_effect_and_final_save() {
    for verb in ["update", "refresh-profile"] {
        let state = DurableMaintenance::new(2);
        let mut runtime = AuditRuntime::new(&state, verb);
        queue(&mut runtime.inner, verb);
        runtime.inner.push(
            ExecutionTarget::Remote(HostId::Vps),
            verb,
            envelope_run(
                verb,
                Some(false),
                json!({"result":"failed","changed":false}),
                None,
            ),
        );
        assert!(matches!(
            run_cycle(&state, &mut runtime, &FakeClock::new(NOW)).await,
            Err(watchdog_native::controller::ControllerError::Persistence)
        ));
        assert_eq!(runtime.effects, 1);
        let mut next = AuditRuntime::new(&state, verb);
        queue(&mut next.inner, verb);
        run_cycle(&state, &mut next, &FakeClock::new(NOW + 299_999))
            .await
            .unwrap();
        assert_eq!(next.effects, 0, "{verb}");
    }
}

#[tokio::test]
async fn round1_refresh_deferral_with_valid_access_is_log_only() {
    let state = FakeState::with_cooldown({
        let mut s = fresh_state(NOW);
        s.hosts.mac.next_due_ms = NOW + 10_000_000;
        s
    });
    state.cache.lock().unwrap().insert(
        SHA.to_owned(),
        ValidationCacheEntry {
            sha256: SHA.to_owned(),
            class: watchdog_native::protocol::ValidationClass::Valid,
            http_status: Some(200),
            detail: None,
            checked_ms: NOW,
        },
    );
    let mut runtime = FakeRuntime::new();
    queue(&mut runtime, "refresh-profile");
    let deferred = super::observation_contracts::round1_deferred_refresh_fixture().await;
    assert_eq!(typed_envelope(&deferred).fields["result"], "deferred");
    assert_eq!(typed_envelope(&deferred).ok, Some(false));
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "refresh-profile",
        deferred,
    );
    let summary = run_cycle(&state, &mut runtime, &FakeClock::new(NOW))
        .await
        .unwrap();
    assert_eq!(summary.notifications_sent, 0);
    assert!(
        runtime.notify_requests.is_empty(),
        "a deferred refresh with valid access must not notify"
    );
    assert!(summary.events.iter().any(|e| {
        e.action == "refresh-profile"
            && e.result.as_deref() == Some("deferred")
            && e.fields.get("outcome").map(String::as_str)
                == Some("refresh_unverified_not_actionable")
            && e.detail.as_deref()
                == Some("dormant owner refresh deferred: generation-bound shutdown unavailable")
    }));
}

const DORMANT_REFRESH_DETAIL: &str =
    "dormant owner refresh deferred: generation-bound shutdown unavailable";
const SIBLING_SHA: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn pi_refresh_state(class: ValidationClass) -> FakeState {
    let mut initial = fresh_state(NOW);
    initial.hosts.mac.next_due_ms = NOW + 10 * 86_400_000;
    let state = FakeState::with_cooldown(initial);
    state.cache.lock().unwrap().insert(
        SHA.to_owned(),
        ValidationCacheEntry {
            sha256: SHA.to_owned(),
            class,
            http_status: Some(if class == ValidationClass::Valid {
                200
            } else {
                401
            }),
            detail: None,
            checked_ms: NOW,
        },
    );
    state
}

fn pi_refresh_runtime(class: ValidationClass, result: &str, detail: &str) -> FakeRuntime {
    let mut runtime = FakeRuntime::new();
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        healthy_cycle(),
    );
    runtime.push(
        ExecutionTarget::LocalPi,
        "inspect",
        envelope_run(
            "inspect",
            Some(true),
            json!({"profiles":[profile(
                "primary", true, Some("chatgpt"), Some(SHA), Some(ACCOUNT),
                Some("bbbbbbbbbbbbbbbb"), None,
                Some(if class == ValidationClass::Valid { NOW + 3 * 86_400_000 } else { NOW - 1_000 }),
                Some(NOW - 2 * 86_400_000), None
            )]}),
            None,
        ),
    );
    let mut refresh = envelope_run(
        "refresh-profile",
        Some(false),
        json!({"profile":"primary","result":result,"mode":null}),
        None,
    );
    refresh.envelope.as_mut().unwrap().detail = Some(detail.to_owned());
    runtime.push(ExecutionTarget::LocalPi, "refresh-profile", refresh);
    runtime
}

#[tokio::test]
async fn quiet_dormant_pi_refresh_preserves_actionable_and_invalid_access_alerts() {
    for (class, result, detail, expected_notice) in [
        (
            ValidationClass::Valid,
            "deferred",
            DORMANT_REFRESH_DETAIL,
            None,
        ),
        (
            ValidationClass::Valid,
            "deferred",
            "control socket state unknown",
            Some("refresh not verified"),
        ),
        (
            ValidationClass::Valid,
            "deferred",
            "external consumer never owns OAuth refresh",
            Some("refresh not verified"),
        ),
        (
            ValidationClass::Valid,
            "failed",
            DORMANT_REFRESH_DETAIL,
            Some("sign in required"),
        ),
        (
            ValidationClass::Invalid,
            "deferred",
            DORMANT_REFRESH_DETAIL,
            Some("sign in required"),
        ),
    ] {
        let state = pi_refresh_state(class);
        let mut runtime = pi_refresh_runtime(class, result, detail);
        let summary = run_cycle(&state, &mut runtime, &FakeClock::new(NOW))
            .await
            .unwrap();
        assert_eq!(
            state.snapshot().refresh_attempts.get("pi:primary"),
            Some(&NOW)
        );
        assert_eq!(
            runtime.notify_requests.len(),
            usize::from(expected_notice.is_some()),
            "{class:?} {result} {detail}"
        );
        if let Some(title) = expected_notice {
            assert!(runtime.notify_requests[0].title.contains(title));
        } else {
            assert_eq!(summary.notifications_sent, 0);
            assert!(summary
                .events
                .iter()
                .any(|event| event.action == "refresh-profile"
                    && event.host.as_deref() == Some("pi")
                    && event.fields.get("profile").map(String::as_str) == Some("primary")
                    && event.fields.get("outcome").map(String::as_str)
                        == Some("refresh_unverified_not_actionable")));
        }
    }
}

#[tokio::test]
async fn quiet_dormant_refresh_requires_successful_helper_completion() {
    for failure in ["exit", "timeout", "truncated"] {
        let state = pi_refresh_state(ValidationClass::Valid);
        let mut runtime =
            pi_refresh_runtime(ValidationClass::Valid, "deferred", DORMANT_REFRESH_DETAIL);
        let refresh = runtime
            .queues
            .get_mut(&HelperKey {
                target: "pi".to_owned(),
                verb: "refresh-profile".to_owned(),
            })
            .unwrap()
            .front_mut()
            .unwrap()
            .as_mut()
            .unwrap();
        match failure {
            "exit" => refresh.process.code = Some(7),
            "timeout" => refresh.process.timed_out = true,
            "truncated" => refresh.process.stdout_truncated = true,
            _ => unreachable!(),
        }
        let summary = run_cycle(&state, &mut runtime, &FakeClock::new(NOW))
            .await
            .unwrap();
        assert_eq!(runtime.notify_requests.len(), 1, "{failure}");
        assert!(runtime.notify_requests[0]
            .title
            .contains("refresh not verified"));
        assert!(!summary.events.iter().any(|event| event
            .fields
            .get("outcome")
            .map(String::as_str)
            == Some("refresh_unverified_not_actionable")));
    }
}

#[tokio::test]
async fn quiet_dormant_refresh_preserves_same_account_actionable_sibling() {
    let state = pi_refresh_state(ValidationClass::Valid);
    state.cache.lock().unwrap().insert(
        SIBLING_SHA.to_owned(),
        ValidationCacheEntry {
            sha256: SIBLING_SHA.to_owned(),
            class: ValidationClass::Invalid,
            http_status: Some(401),
            detail: None,
            checked_ms: NOW,
        },
    );
    let mut runtime =
        pi_refresh_runtime(ValidationClass::Valid, "deferred", DORMANT_REFRESH_DETAIL);
    let vps = runtime
        .queues
        .get_mut(&HelperKey {
            target: "vps".to_owned(),
            verb: "cycle".to_owned(),
        })
        .unwrap()
        .front_mut()
        .unwrap()
        .as_mut()
        .unwrap();
    *vps = cycle_run(
        "ok",
        "connected",
        vec![profile(
            "primary",
            true,
            Some("chatgpt"),
            Some(SIBLING_SHA),
            Some(ACCOUNT),
            Some("bbbbbbbbbbbbbbbb"),
            None,
            None,
            Some(NOW - 2 * 86_400_000),
            None,
        )],
        vec![validation("primary", "invalid", Some(401))],
        Some(gateway("ok")),
        None,
        None,
    );
    run_cycle(&state, &mut runtime, &FakeClock::new(NOW))
        .await
        .unwrap();
    assert_eq!(runtime.notify_requests.len(), 1);
    assert!(runtime.notify_requests[0]
        .title
        .contains("sign in required"));
    assert!(runtime.notify_requests[0].title.contains("vps/primary"));
}

#[tokio::test]
async fn quiet_dormant_refresh_preserves_delivery_receipts_and_failed_send_retry() {
    let state = pi_refresh_state(ValidationClass::Valid);
    let ledger = state.cooldown_path().unwrap();
    let issue = format!("credential:pi:{ACCOUNT}");
    let delivered = NOW - 1_000;
    NotificationCooldown::new(&ledger, None)
        .seed(&std::collections::BTreeMap::from([(
            issue.clone(),
            delivered,
        )]))
        .unwrap();
    let mut quiet = pi_refresh_runtime(ValidationClass::Valid, "deferred", DORMANT_REFRESH_DETAIL);
    run_cycle(&state, &mut quiet, &FakeClock::new(NOW))
        .await
        .unwrap();
    let saved: Value = serde_json::from_slice(&std::fs::read(&ledger).unwrap()).unwrap();
    assert_eq!(saved["deliveredAt"][&issue], delivered);
    assert!(quiet.notify_requests.is_empty());

    let state = pi_refresh_state(ValidationClass::Valid);
    let ledger = state.cooldown_path().unwrap();
    for (step, quiet) in [false, true, false].into_iter().enumerate() {
        let now = NOW + step as i64 * watchdog_native::host::REFRESH_ATTEMPT_INTERVAL_MS;
        state.cache.lock().unwrap().get_mut(SHA).unwrap().checked_ms = now;
        let mut runtime = pi_refresh_runtime(
            ValidationClass::Valid,
            "deferred",
            if quiet {
                DORMANT_REFRESH_DETAIL
            } else {
                "control socket state unknown"
            },
        );
        if step == 0 {
            runtime.push_notify(Err(RuntimeError::Transport));
        }
        let summary = run_cycle(&state, &mut runtime, &FakeClock::new(now))
            .await
            .unwrap();
        assert_eq!(runtime.notify_requests.len(), usize::from(!quiet));
        assert_eq!(summary.notifications_sent, u32::from(step == 2));
        let saved: Value = serde_json::from_slice(&std::fs::read(&ledger).unwrap()).unwrap();
        if step < 2 {
            assert!(saved["deliveredAt"].get(&issue).is_none());
        } else {
            assert_eq!(saved["deliveredAt"][&issue], now);
        }
    }
}

#[tokio::test]
async fn round1_real_unhealthy_helper_retains_facts_and_aggregate_health() {
    for kind in ["empty", "expired", "unknown", "healthy"] {
        let run = super::observation_contracts::round1_health_fixture(kind).await;
        assert_eq!(typed_envelope(&run).ok, Some(kind == "healthy"));
        assert_eq!(typed_envelope(&run).fields["report"]["status"], "ok");
        let state = FakeState::new({
            let mut s = fresh_state(NOW);
            s.hosts.mac.next_due_ms = NOW + 10_000_000;
            s
        });
        let mut runtime = FakeRuntime::new();
        runtime.push(ExecutionTarget::Remote(HostId::Vps), "cycle", run);
        let summary = run_cycle(&state, &mut runtime, &FakeClock::new(NOW))
            .await
            .unwrap();
        assert_eq!(
            summary.overall_status,
            if kind == "healthy" { "ok" } else { "degraded" },
            "{kind}"
        );
        assert!(
            summary.events.iter().any(|e| e.action == "host"
                && e.result.as_deref() == Some("ok")
                && e.fields.get("codexVersion").map(String::as_str) == Some("0.163.0")),
            "typed probe facts must remain available"
        );
    }
}

#[tokio::test]
async fn round1_successful_update_and_daily_windows_have_exact_reentry_boundaries() {
    let state = DurableMaintenance::new(usize::MAX);
    let window = watchdog_native::host::UPDATE_COOLDOWN_MS;
    for (now, expected) in [(NOW, 1), (NOW + window - 1, 0), (NOW + window, 1)] {
        state.cache_now.store(now, Ordering::SeqCst);
        let mut runtime = AuditRuntime::new(&state, "update");
        runtime.expected_ms = now;
        queue(&mut runtime.inner, "update");
        runtime.inner.push(
            ExecutionTarget::Remote(HostId::Vps),
            "update",
            envelope_run(
                "update",
                Some(true),
                json!({
                    "after": "0.163.0",
                    "changed": true,
                    "exitCode": 0,
                    "timedOut": false
                }),
                None,
            ),
        );
        run_cycle(&state, &mut runtime, &FakeClock::new(now))
            .await
            .unwrap();
        assert_eq!(runtime.effects, expected, "update at {now}");
    }

    let state = DurableMaintenance::new(usize::MAX);
    let verb = "refresh-profile";
    let window = watchdog_native::host::REFRESH_ATTEMPT_INTERVAL_MS;
    for (now, expected) in [(NOW, 1), (NOW + window - 1, 0), (NOW + window, 1)] {
        state.cache_now.store(now, Ordering::SeqCst);
        let mut runtime = AuditRuntime::new(&state, verb);
        runtime.expected_ms = now;
        queue(&mut runtime.inner, verb);
        run_cycle(&state, &mut runtime, &FakeClock::new(now))
            .await
            .unwrap();
        assert_eq!(runtime.effects, expected, "{verb} at {now}");
    }
}

#[tokio::test]
async fn round1_refresh_keeps_native_owner_pin_and_external_consumer_guards() {
    for external in [false, true] {
        let state = DurableMaintenance::new(usize::MAX);
        if !external {
            let mut saved = state.disk.load(NOW).unwrap();
            saved
                .pins
                .insert("primary".to_owned(), "cccccccccccccccc".to_owned());
            state.disk.save(&saved).unwrap();
        }
        let mut runtime = AuditRuntime::new(&state, "refresh-profile");
        queue(&mut runtime.inner, "refresh-profile");
        if external {
            let key = HelperKey {
                target: "vps".to_owned(),
                verb: "cycle".to_owned(),
            };
            let run = runtime
                .inner
                .queues
                .get_mut(&key)
                .unwrap()
                .front_mut()
                .unwrap()
                .as_mut()
                .unwrap();
            run.envelope.as_mut().unwrap().fields["profiles"][0]["authMode"] =
                json!("chatgptAuthTokens");
            run.envelope.as_mut().unwrap().fields["profiles"][0]["hasRefreshToken"] = json!(false);
        }
        run_cycle(&state, &mut runtime, &FakeClock::new(NOW))
            .await
            .unwrap();
        assert_eq!(runtime.effects, 0);
        assert!(!state
            .disk
            .load(NOW)
            .unwrap()
            .refresh_attempts
            .contains_key("vps:primary"));
    }
}

#[tokio::test]
async fn round1_refresh_rejects_wrong_op_or_unknown_result_and_preserves_explicit_failure() {
    for (op, result, expected_event, expected_title) in [
        ("inspect", "deferred", "unknown", "refresh not verified"),
        (
            "refresh-profile",
            "unrecognized",
            "unknown",
            "refresh not verified",
        ),
        ("refresh-profile", "failed", "failed", "sign in required"),
    ] {
        let state = FakeState::with_cooldown({
            let mut s = fresh_state(NOW);
            s.hosts.mac.next_due_ms = NOW + 10_000_000;
            s
        });
        state.cache.lock().unwrap().insert(
            SHA.to_owned(),
            ValidationCacheEntry {
                sha256: SHA.to_owned(),
                class: watchdog_native::protocol::ValidationClass::Valid,
                http_status: Some(200),
                detail: None,
                checked_ms: NOW,
            },
        );
        let mut runtime = FakeRuntime::new();
        queue(&mut runtime, "refresh-profile");
        runtime.push(
            ExecutionTarget::Remote(HostId::Vps),
            "refresh-profile",
            envelope_run(
                op,
                Some(false),
                json!({"profile":"primary","result":result,"mode":null}),
                None,
            ),
        );
        let summary = run_cycle(&state, &mut runtime, &FakeClock::new(NOW))
            .await
            .unwrap();
        assert_eq!(runtime.notify_requests.len(), 1);
        assert!(
            runtime.notify_requests[0].title.contains(expected_title),
            "{}",
            runtime.notify_requests[0].title
        );
        assert!(summary
            .events
            .iter()
            .any(|e| e.action == "refresh-profile" && e.result.as_deref() == Some(expected_event)));
    }
}
