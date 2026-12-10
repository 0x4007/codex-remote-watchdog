use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tempfile::TempDir;
use watchdog_native::controller::{run_cycle, ControllerStatePort};
use watchdog_native::credentials::{
    account_hash, auth_bytes, sha256_hex, user_hash, AccessBinding, AccessEnvelope,
    AccessOperation, AccessOwnerHost, AuthMode, ExternalAuth, ExternalTokens, SharedProfile,
    ACCESS_SHARING,
};
use watchdog_native::host::{ExecutionTarget, HostId, ProfileId};
use watchdog_native::notifications::NotificationCooldown;
use watchdog_native::process::ProcessOutput;
use watchdog_native::protocol::HelperEnvelope;
use watchdog_native::runtime::{
    Clock, FixedOperation, HelperRun, HttpReply, NetworkRequest, RuntimeError, RuntimePort,
};
use watchdog_native::state::{
    fresh_state, repair_attempt_key, save_watchdog_state, watchdog_paths, FixedRepairFault,
    RepairAttemptState, ValidationCache, WatchdogState, REPAIR_ATTEMPT_COOLDOWN_MS,
};
use watchdog_native::verb::HelperInvocation;

#[path = "controller_cycle/observation_contracts.rs"]
mod observation_contracts;

#[path = "controller_cycle/round1_controller.rs"]
mod round1_controller;

#[path = "controller_cycle/update_recovery.rs"]
mod update_recovery;

struct FakeClock {
    wall: AtomicI64,
}

impl FakeClock {
    fn new(wall: i64) -> Self {
        Self {
            wall: AtomicI64::new(wall),
        }
    }

    fn set(&self, wall: i64) {
        self.wall.store(wall, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn wall_ms(&self) -> i64 {
        self.wall.load(Ordering::SeqCst)
    }

    fn monotonic_ms(&self) -> u64 {
        self.wall.load(Ordering::SeqCst) as u64
    }
}

struct FakeState {
    state: Mutex<WatchdogState>,
    cache: Mutex<ValidationCache>,
    saves: AtomicUsize,
    directory: Option<TempDir>,
}

impl FakeState {
    fn new(state: WatchdogState) -> Self {
        Self {
            state: Mutex::new(state),
            cache: Mutex::new(ValidationCache::new()),
            saves: AtomicUsize::new(0),
            directory: None,
        }
    }

    fn with_cooldown(state: WatchdogState) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let paths = watchdog_paths(directory.path());
        save_watchdog_state(&paths, &state).unwrap();
        Self {
            state: Mutex::new(state),
            cache: Mutex::new(ValidationCache::new()),
            saves: AtomicUsize::new(0),
            directory: Some(directory),
        }
    }

    fn snapshot(&self) -> WatchdogState {
        self.state.lock().unwrap().clone()
    }

    fn saves(&self) -> usize {
        self.saves.load(Ordering::SeqCst)
    }

    fn cooldown_path(&self) -> Option<PathBuf> {
        self.directory
            .as_ref()
            .map(|directory| directory.path().join("notification-cooldowns.json"))
    }
}

impl ControllerStatePort for FakeState {
    type Error = io::Error;

    fn load(&self, _now_ms: i64) -> Result<WatchdogState, Self::Error> {
        Ok(self.state.lock().unwrap().clone())
    }

    fn save(&self, state: &WatchdogState) -> Result<(), Self::Error> {
        *self.state.lock().unwrap() = state.clone();
        self.saves.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn acquire_cycle_lock(
        &self,
        _now_ms: i64,
    ) -> Result<watchdog_native::state::WatchdogLock, Self::Error> {
        Ok(watchdog_native::state::WatchdogLock::Unlocked)
    }

    fn load_validation_cache(&self) -> Result<ValidationCache, Self::Error> {
        Ok(self.cache.lock().unwrap().clone())
    }

    fn save_validation_cache(&self, cache: &ValidationCache) -> Result<(), Self::Error> {
        *self.cache.lock().unwrap() = cache.clone();
        Ok(())
    }

    fn notification_cooldown(&self) -> Option<NotificationCooldown> {
        self.cooldown_path().map(|path| {
            NotificationCooldown::new(
                path,
                self.directory
                    .as_ref()
                    .map(|directory| watchdog_paths(directory.path()).state_file),
            )
        })
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct HelperKey {
    target: String,
    verb: String,
}

#[derive(Clone)]
struct HelperCall {
    target: ExecutionTarget,
    verb: String,
    profile: Option<ProfileId>,
    stdin_op: Option<String>,
}

struct FakeRuntime {
    queues: HashMap<HelperKey, VecDeque<Result<HelperRun, RuntimeError>>>,
    notify: VecDeque<Result<HttpReply, RuntimeError>>,
    system_one: VecDeque<Result<HttpReply, RuntimeError>>,
    helper_calls: Vec<HelperCall>,
    network_calls: Vec<String>,
    notify_requests: Vec<watchdog_native::notifications::NotifyRequest>,
    repair_disk: Option<watchdog_native::state::WatchdogPaths>,
    pause_routing: bool,
}

impl FakeRuntime {
    fn new() -> Self {
        Self {
            queues: HashMap::new(),
            notify: VecDeque::new(),
            system_one: VecDeque::new(),
            helper_calls: Vec::new(),
            network_calls: Vec::new(),
            notify_requests: Vec::new(),
            repair_disk: None,
            pause_routing: false,
        }
    }

    fn push(&mut self, target: ExecutionTarget, verb: &str, run: HelperRun) {
        self.queues
            .entry(HelperKey {
                target: target.as_str().to_owned(),
                verb: verb.to_owned(),
            })
            .or_default()
            .push_back(Ok(run));
    }

    fn push_err(&mut self, target: ExecutionTarget, verb: &str, error: RuntimeError) {
        self.queues
            .entry(HelperKey {
                target: target.as_str().to_owned(),
                verb: verb.to_owned(),
            })
            .or_default()
            .push_back(Err(error));
    }

    fn push_notify(&mut self, reply: Result<HttpReply, RuntimeError>) {
        self.notify.push_back(reply);
    }

    fn push_system_one(&mut self, reply: Result<HttpReply, RuntimeError>) {
        self.system_one.push_back(reply);
    }

    fn helper_calls(&self, verb: &str) -> Vec<&HelperCall> {
        self.helper_calls
            .iter()
            .filter(|call| call.verb == verb)
            .collect()
    }

    fn network_calls(&self, label: &str) -> usize {
        self.network_calls
            .iter()
            .filter(|call| call.as_str() == label)
            .count()
    }

    fn default_run(verb: &str) -> HelperRun {
        match verb {
            "inspect" => envelope_run("inspect", Some(true), json!({"profiles": []}), None),
            "validate" => envelope_run(
                "validate",
                Some(true),
                json!({"result": {"profile":"primary", "class": "valid", "httpStatus": 200, "detail": null, "validatedSha256":"e".repeat(64)}}),
                None,
            ),
            "import" => envelope_run(
                "import",
                Some(true),
                json!({"result": {"code": "promoted"}}),
                None,
            ),
            "adopt" | "recover" | "restart-daemon" | "gateway-reload" | "gateway-pool-repair" => {
                envelope_run(verb, Some(true), json!({}), None)
            }
            "update" => envelope_run("update", Some(true), json!({"changed": false}), None),
            "probe" => envelope_run(
                "probe",
                Some(true),
                json!({"report": probe_report("ok", "connected")}),
                None,
            ),
            "refresh-profile" => envelope_run(
                "refresh-profile",
                Some(true),
                json!({"result": "fresh"}),
                None,
            ),
            _ => envelope_run(verb, Some(false), json!({}), None),
        }
    }
}

impl RuntimePort for FakeRuntime {
    fn run_helper(
        &mut self,
        target: ExecutionTarget,
        invocation: HelperInvocation,
        stdin: Option<Vec<u8>>,
        _deadline: Duration,
    ) -> impl std::future::Future<Output = Result<HelperRun, RuntimeError>> + Send {
        let verb = invocation.verb().as_str().to_owned();
        let stdin_op = stdin
            .as_ref()
            .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok())
            .and_then(|value| value.get("op").and_then(Value::as_str).map(str::to_owned));
        self.helper_calls.push(HelperCall {
            target,
            verb: verb.clone(),
            profile: match &invocation {
                HelperInvocation::Validate { profile } => Some(*profile),
                _ => None,
            },
            stdin_op,
        });
        let key = HelperKey {
            target: target.as_str().to_owned(),
            verb: verb.clone(),
        };
        let next = self
            .queues
            .get_mut(&key)
            .and_then(|queue| queue.pop_front())
            .unwrap_or_else(|| Ok(FakeRuntime::default_run(&verb)));
        async move { next }
    }

    fn network(
        &mut self,
        request: NetworkRequest,
    ) -> impl std::future::Future<Output = Result<HttpReply, RuntimeError>> + Send {
        let (label, result) = match request {
            NetworkRequest::LatestStableRelease => {
                self.network_calls.push("release".to_owned());
                (
                    "release",
                    Ok(HttpReply {
                        status: 302,
                        body: Vec::new(),
                        headers: std::collections::BTreeMap::from([(
                            watchdog_native::runtime::SafeHeader::Location,
                            "https://github.com/openai/codex/releases/tag/0.163.0".to_owned(),
                        )]),
                        truncated: false,
                    }),
                )
            }
            NetworkRequest::Notify { request } => {
                self.notify_requests.push(request);
                self.network_calls.push("notify".to_owned());
                let reply = self.notify.pop_front().unwrap_or_else(|| {
                    Ok(HttpReply {
                        status: 200,
                        body: Vec::new(),
                        headers: Default::default(),
                        truncated: false,
                    })
                });
                ("notify", reply)
            }
            NetworkRequest::SystemOne { .. } => {
                if let Some(paths) = &self.repair_disk {
                    let saved = watchdog_native::state::load_watchdog_state(paths, 0).unwrap();
                    assert_eq!(
                        saved.repair_attempts.as_ref().unwrap()
                            [&repair_attempt_key(HostId::Vps, FixedRepairFault::RelayErrored)]
                            .outcome,
                        "requested",
                        "reservation must be on disk before routing"
                    );
                }
                self.network_calls.push("system-one".to_owned());
                let reply = self
                    .system_one
                    .pop_front()
                    .unwrap_or(Err(RuntimeError::Denied));
                ("system-one", reply)
            }
            NetworkRequest::GatewayRead { .. } => {
                self.network_calls.push("gateway".to_owned());
                ("gateway", Err(RuntimeError::Unresolved))
            }
            NetworkRequest::Usage { .. } | NetworkRequest::UsageCandidate { .. } => {
                self.network_calls.push("usage".to_owned());
                ("usage", Err(RuntimeError::Unresolved))
            }
        };
        let pause = label == "system-one" && self.pause_routing;
        async move {
            if pause {
                std::future::pending::<()>().await;
            }
            result
        }
    }

    fn rpc(
        &mut self,
        _profile: ProfileId,
    ) -> impl std::future::Future<Output = Result<watchdog_native::rpc::RpcSession, RuntimeError>> + Send
    {
        async { Err(RuntimeError::Unresolved) }
    }

    fn fixed_operation(
        &mut self,
        operation: FixedOperation,
    ) -> impl std::future::Future<Output = Result<ProcessOutput, RuntimeError>> + Send {
        let result = match operation {
            FixedOperation::VersionRead { .. } => Ok(process_output(0, b"0.163.0\n".to_vec())),
            _ => Err(RuntimeError::Unresolved),
        };
        async move { result }
    }
}

fn process_output(code: i32, stdout: Vec<u8>) -> ProcessOutput {
    ProcessOutput {
        code: Some(code),
        timed_out: false,
        stdout,
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: 1,
    }
}

fn envelope_run(op: &str, ok: Option<bool>, fields: Value, stdout: Option<Vec<u8>>) -> HelperRun {
    HelperRun {
        process: ProcessOutput {
            code: Some(0),
            timed_out: false,
            stdout: stdout.unwrap_or_default(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 1,
        },
        envelope: Some(HelperEnvelope {
            op: Some(op.to_owned()),
            ok,
            detail: None,
            fields: fields.as_object().cloned().unwrap_or_default(),
        }),
    }
}

fn probe_report(status: &str, relay: &str) -> Value {
    json!({
        "status": status,
        "socketPresent": true,
        "codexPath": "/usr/local/bin/codex",
        "codexVersion": "0.163.0",
        "appServerVersion": "0.163.0",
        "managedCodexVersion": null,
        "initializeMs": 1,
        "remoteControl": {"status": relay, "environmentId": "fixture"},
        "account": null,
        "rateLimits": null,
        "threads": {"total": 1, "active": 0},
        "daemonCredential": null,
        "catalog": null,
        "detail": null
    })
}

fn gateway(status: &str) -> Value {
    json!({
        "status": status,
        "applicable": true,
        "reachable": status == "ok",
        "listener": if status == "ok" { "ok" } else { "absent" },
        "plistTrusted": true,
        "jobFailedOrNotRunning": status != "ok",
        "staleDefinition": status == "stale_definition",
        "recoveryEligible": status == "stale_definition",
        "fingerprint": null,
        "detail": null
    })
}

fn profile(
    profile: &str,
    exists: bool,
    auth_mode: Option<&str>,
    sha: Option<&str>,
    account: Option<&str>,
    user: Option<&str>,
    leaf: Option<&str>,
    expires_ms: Option<i64>,
    last_refresh_ms: Option<i64>,
    access_owner: Option<Value>,
) -> Value {
    let mut object = json!({
        "profile": profile,
        "exists": exists,
        "mode": if exists { Value::String("600".to_owned()) } else { Value::Null },
        "sizeBytes": if exists { Value::from(1234) } else { Value::Null },
        "sha256": sha,
        "accountIdHash": account,
        "hasRefreshToken": exists && auth_mode != Some("chatgptAuthTokens"),
        "accessExpiresMs": expires_ms,
        "lastRefreshMs": last_refresh_ms,
        "authMode": auth_mode,
        "userIdHash": user,
        "leafSha256": leaf
    });
    if let Some(owner) = access_owner {
        object
            .as_object_mut()
            .unwrap()
            .insert("accessOwner".to_owned(), owner);
    }
    object
}

fn validation(profile: &str, class: &str, status: Option<u16>) -> Value {
    json!({"profile": profile, "class": class, "httpStatus": status, "detail": null})
}

fn cycle_run(
    report_status: &str,
    relay: &str,
    profiles: Vec<Value>,
    validations: Vec<Value>,
    gateway: Option<Value>,
    pool: Option<Value>,
    gateway_auth: Option<Value>,
) -> HelperRun {
    let mut fields = json!({
        "report": probe_report(report_status, relay),
        "profiles": profiles,
        "validations": validations,
        "verbs": ["cycle", "inspect", "probe", "validate", "validate-all", "refresh-profile",
                  "recover", "restart-daemon", "logs", "update", "config-ensure",
                  "gateway-reload", "gateway-pool", "gateway-pool-repair", "adopt", "export", "import"],
        "credentialPolicy": "host-local",
        "accessSharing": ACCESS_SHARING
    });
    if let Some(gateway) = gateway {
        fields
            .as_object_mut()
            .unwrap()
            .insert("gateway".to_owned(), gateway);
    }
    if let Some(pool) = pool {
        fields
            .as_object_mut()
            .unwrap()
            .insert("pool".to_owned(), pool);
    }
    if let Some(gateway_auth) = gateway_auth {
        fields
            .as_object_mut()
            .unwrap()
            .insert("gatewayAuth".to_owned(), gateway_auth);
    }
    envelope_run("cycle", Some(true), fields, None)
}

fn healthy_cycle() -> HelperRun {
    cycle_run(
        "ok",
        "connected",
        Vec::new(),
        Vec::new(),
        Some(gateway("ok")),
        None,
        None,
    )
}

fn errored_relay_cycle() -> HelperRun {
    cycle_run(
        "ok",
        "errored",
        Vec::new(),
        Vec::new(),
        Some(gateway("ok")),
        None,
        None,
    )
}

fn seed_alerted_repair_attempt(
    initial: &mut WatchdogState,
    host: HostId,
    fault: FixedRepairFault,
    last_ms: i64,
) {
    initial
        .repair_attempts
        .get_or_insert_with(Default::default)
        .insert(
            repair_attempt_key(host, fault),
            RepairAttemptState {
                last_ms,
                runner: host.as_str().to_owned(),
                outcome: "requested".to_owned(),
                consecutive_decision_failures: 2,
                decision_failure_alerted: true,
                extra: Map::new(),
            },
        );
}

fn catalog_missing_model_cycle(relay: &str) -> HelperRun {
    let mut run = cycle_run(
        "ok",
        relay,
        Vec::new(),
        Vec::new(),
        Some(gateway("ok")),
        None,
        None,
    );
    let report = run
        .envelope
        .as_mut()
        .and_then(|envelope| envelope.fields.get_mut("report"))
        .and_then(Value::as_object_mut)
        .expect("cycle fixture has a report");
    report.insert(
        "catalog".to_owned(),
        json!({
            "status": "catalog_missing_model",
            "activeProvider": "openai",
            "configuredModel": null,
            "configuredModelPresent": false,
            "modelCount": null,
            "providerCatalogUrlSet": null,
            "providerCatalogUrlIsGateway": null,
            "apiKeyModelDiscovery": null,
            "detail": null
        }),
    );
    run
}

fn binding(source_sha: &str, leaf_sha: &str, account: &str, user: &str) -> AccessBinding {
    AccessBinding {
        owner_host: AccessOwnerHost::Mac,
        owner_profile: SharedProfile::Primary,
        source_sha256: source_sha.to_owned(),
        leaf_sha256: leaf_sha.to_owned(),
        account_id_hash: account.to_owned(),
        user_id_hash: user.to_owned(),
        extra: Map::new(),
    }
}

const FIXTURE_ACCOUNT_ID: &str = "fixture-account";
const FIXTURE_USER_ID: &str = "fixture-user";
const FIXTURE_EXPIRES_MS: i64 = 1_900_000_000_000;

fn fixture_jwt() -> String {
    let payload = json!({
        "exp": FIXTURE_EXPIRES_MS / 1000,
        "https://api.openai.com/auth": {
            "chatgpt_account_id": FIXTURE_ACCOUNT_ID,
            "chatgpt_user_id": FIXTURE_USER_ID
        }
    });
    format!(
        "e30.{}.fabricated",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
    )
}

fn fixture_auth() -> ExternalAuth {
    ExternalAuth {
        auth_mode: AuthMode::ChatgptAuthTokens,
        openai_api_key: Value::Null,
        tokens: ExternalTokens {
            id_token: fixture_jwt(),
            access_token: fixture_jwt(),
            refresh_token: String::new(),
            account_id: FIXTURE_ACCOUNT_ID.to_owned(),
            extra: Map::new(),
        },
        last_refresh: None,
        extra: Map::new(),
    }
}

fn export_run(binding: &AccessBinding) -> HelperRun {
    let access = AccessEnvelope {
        binding: binding.clone(),
        sharing: ACCESS_SHARING.to_owned(),
        op: AccessOperation::Import,
        auth: Some(fixture_auth()),
        handover: None,
    };
    envelope_run(
        "export",
        Some(true),
        json!({
            "profile": "primary",
            "sharing": ACCESS_SHARING,
            "access": access
        }),
        None,
    )
}

fn pinned_state(now: i64, account: &str) -> WatchdogState {
    let mut state = fresh_state(now);
    state.pins.insert("primary".to_owned(), account.to_owned());
    state
}

#[tokio::test]
async fn healthy_due_cycle_is_silent_and_persists_independent_host_progress() {
    let now = 1_800_000_000_000;
    let clock = FakeClock::new(now);
    let state = FakeState::new(fresh_state(now));
    let mut runtime = FakeRuntime::new();
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        healthy_cycle(),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        healthy_cycle(),
    );

    let summary = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(summary.hosts_checked, vec![HostId::Vps, HostId::Mac]);
    assert_eq!(summary.overall_status, "ok");
    assert_eq!(summary.notifications_sent, 0);
    assert_eq!(runtime.network_calls("system-one"), 0);
    assert!(runtime.helper_calls("restart-daemon").is_empty());
    assert!(runtime.helper_calls("gateway-reload").is_empty());
    let saved = state.snapshot();
    assert_eq!(saved.hosts.vps.consecutive_failures, 0);
    assert_eq!(saved.hosts.mac.consecutive_failures, 0);
    assert!(saved.hosts.vps.next_due_ms > now);
    assert!(saved.hosts.mac.next_due_ms > now);
    assert!(state.saves() >= 1);
}

#[tokio::test]
async fn helper_failure_envelope_cannot_be_read_as_a_successful_probe() {
    let now = 1_800_000_000_000;
    let clock = FakeClock::new(now);
    let state = FakeState::new(fresh_state(now));
    let mut runtime = FakeRuntime::new();
    let mut failed = healthy_cycle();
    failed.envelope.as_mut().unwrap().ok = Some(false);
    failed.envelope.as_mut().unwrap().fields.remove("report");
    runtime.push(ExecutionTarget::Remote(HostId::Vps), "cycle", failed);
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        healthy_cycle(),
    );
    let summary = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(summary.overall_status, "degraded");
    let saved = state.snapshot();
    assert_eq!(saved.hosts.vps.last_status, "helper_error");
    assert_eq!(saved.hosts.vps.consecutive_failures, 1);
}

#[tokio::test]
async fn gateway_outage_uses_persisted_grace_failed_send_retries_then_recovery_is_silent() {
    let start = 1_800_000_000_000;
    let clock = FakeClock::new(start);
    let state = FakeState::with_cooldown(fresh_state(start));
    let mut runtime = FakeRuntime::new();
    for offset in [0, 300_000, 600_000, 900_000, 1_200_000] {
        clock.set(start + offset);
        let gateway_status = if offset >= 1_200_000 {
            "ok"
        } else {
            "unavailable"
        };
        runtime.push(
            ExecutionTarget::Remote(HostId::Vps),
            "cycle",
            cycle_run(
                "ok",
                "connected",
                Vec::new(),
                Vec::new(),
                Some(gateway(gateway_status)),
                None,
                None,
            ),
        );
        runtime.push(
            ExecutionTarget::Remote(HostId::Mac),
            "cycle",
            healthy_cycle(),
        );
        match offset {
            300_000 => runtime.push_notify(Err(RuntimeError::Deadline)),
            600_000 => runtime.push_notify(Ok(HttpReply {
                status: 200,
                body: Vec::new(),
                headers: Default::default(),
                truncated: false,
            })),
            _ => {}
        }
        let summary = run_cycle(&state, &mut runtime, &clock).await.unwrap();
        match offset {
            0 => {
                assert_eq!(summary.overall_status, "degraded");
                assert_eq!(summary.notifications_sent, 0);
                assert_eq!(
                    state.snapshot().hosts.vps.gateway_outage_since_ms,
                    Some(start)
                );
            }
            300_000 => {
                assert_eq!(summary.notifications_sent, 0);
                assert_eq!(
                    summary
                        .events
                        .iter()
                        .filter(|event| event.action == "gateway-outage-alert")
                        .count(),
                    1
                );
                let ledger: Value =
                    serde_json::from_slice(&std::fs::read(state.cooldown_path().unwrap()).unwrap())
                        .unwrap();
                assert!(ledger["deliveredAt"].get("fault:vps:gateway").is_none());
                assert_eq!(
                    state.snapshot().hosts.vps.gateway_outage_alerted,
                    Some(false)
                );
            }
            600_000 => {
                assert_eq!(summary.notifications_sent, 1);
                let ledger: Value =
                    serde_json::from_slice(&std::fs::read(state.cooldown_path().unwrap()).unwrap())
                        .unwrap();
                assert_eq!(ledger["deliveredAt"]["fault:vps:gateway"], start + 600_000);
                assert_eq!(
                    state.snapshot().hosts.vps.gateway_outage_alerted,
                    Some(true)
                );
            }
            900_000 => {
                assert_eq!(summary.notifications_sent, 0);
            }
            1_200_000 => {
                assert_eq!(summary.overall_status, "ok");
                assert_eq!(state.snapshot().hosts.vps.gateway_outage_since_ms, None);
                assert_eq!(summary.notifications_sent, 0);
            }
            _ => unreachable!(),
        }
        assert!(runtime.helper_calls("restart-daemon").is_empty());
        assert!(runtime.helper_calls("gateway-reload").is_empty());
    }
}

#[tokio::test]
async fn gateway_recurrence_stays_pending_until_delivery_succeeds() {
    use watchdog_native::notifications::NOTIFICATION_COOLDOWN_MS;
    let start = 1_800_000_000_000;
    let clock = FakeClock::new(start);
    let state = FakeState::with_cooldown(fresh_state(start));
    let ledger = NotificationCooldown::new(state.cooldown_path().unwrap(), None);
    ledger
        .deliver_with_cooldown("fault:vps:gateway", start, || async { Ok::<(), ()>(()) })
        .await
        .unwrap();
    let mut runtime = FakeRuntime::new();
    for offset in [
        600_000,
        900_000,
        NOTIFICATION_COOLDOWN_MS - 300_000,
        NOTIFICATION_COOLDOWN_MS,
        NOTIFICATION_COOLDOWN_MS + 300_000,
        NOTIFICATION_COOLDOWN_MS + 600_000,
    ] {
        clock.set(start + offset);
        runtime.push(
            ExecutionTarget::Remote(HostId::Vps),
            "cycle",
            cycle_run(
                "ok",
                "connected",
                Vec::new(),
                Vec::new(),
                Some(gateway("unavailable")),
                None,
                None,
            ),
        );
        runtime.push(
            ExecutionTarget::Remote(HostId::Mac),
            "cycle",
            healthy_cycle(),
        );
        if offset == NOTIFICATION_COOLDOWN_MS {
            runtime.push_notify(Err(RuntimeError::Deadline));
        } else if offset == NOTIFICATION_COOLDOWN_MS + 300_000 {
            runtime.push_notify(Ok(HttpReply {
                status: 200,
                body: Vec::new(),
                headers: Default::default(),
                truncated: false,
            }));
        }
        let summary = run_cycle(&state, &mut runtime, &clock).await.unwrap();
        let delivered = offset >= NOTIFICATION_COOLDOWN_MS + 300_000;
        assert_eq!(
            state.snapshot().hosts.vps.gateway_outage_alerted,
            Some(delivered)
        );
        let receipts: Value =
            serde_json::from_slice(&std::fs::read(state.cooldown_path().unwrap()).unwrap())
                .unwrap();
        assert_eq!(
            receipts["deliveredAt"]["fault:vps:gateway"],
            if delivered {
                start + NOTIFICATION_COOLDOWN_MS + 300_000
            } else {
                start
            }
        );
        if offset == 900_000 || offset == NOTIFICATION_COOLDOWN_MS - 300_000 {
            assert_eq!(summary.notifications_suppressed, 1);
            assert!(summary
                .events
                .iter()
                .any(|event| event.action == "gateway-outage-alert"
                    && event.result.as_deref() == Some("cooldown")));
        }
    }
    assert_eq!(runtime.network_calls("notify"), 2);
    assert_eq!(runtime.network_calls("system-one"), 0);
    assert!(runtime.helper_calls("restart-daemon").is_empty());
    assert!(runtime.helper_calls("gateway-reload").is_empty());
}

#[tokio::test]
async fn native_destination_is_never_replaced_even_when_a_valid_owner_exists() {
    let now = 1_800_000_000_000;
    let clock = FakeClock::new(now);
    let account = "1111111111111111";
    let state = FakeState::new(pinned_state(now, account));
    let mut runtime = FakeRuntime::new();
    let source_sha = "a".repeat(64);
    let leaf_sha = "b".repeat(64);
    let user = "c".repeat(16);
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        cycle_run(
            "ok",
            "connected",
            vec![profile(
                "primary",
                true,
                Some("chatgpt"),
                Some(&"d".repeat(64)),
                Some(account),
                Some(&user),
                None,
                Some(now + 60_000),
                Some(now),
                None,
            )],
            vec![validation("primary", "valid", Some(200))],
            Some(gateway("ok")),
            None,
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        cycle_run(
            "ok",
            "connected",
            vec![profile(
                "primary",
                true,
                Some("chatgpt"),
                Some(&source_sha),
                Some(account),
                Some(&user),
                Some(&leaf_sha),
                Some(now + 60_000),
                Some(now),
                None,
            )],
            vec![validation("primary", "valid", Some(200))],
            Some(gateway("ok")),
            None,
            None,
        ),
    );

    let summary = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(summary.shares_applied, 0);
    assert!(runtime.helper_calls("export").is_empty());
    assert!(runtime.helper_calls("import").is_empty());
    assert!(runtime.helper_calls("adopt").is_empty());
    assert!(state.snapshot().access_owners.is_none());
}

#[tokio::test]
async fn refused_owner_refresh_hands_over_and_clears_the_login_alert() {
    let now = 1_800_000_000_000;
    let clock = FakeClock::new(now);
    let account = account_hash(FIXTURE_ACCOUNT_ID);
    let user = user_hash(FIXTURE_USER_ID);
    let source_sha = "a".repeat(64);
    let old_sha = "d".repeat(64);
    let leaf_sha = sha256_hex(auth_bytes(&fixture_auth()).unwrap());
    let state = FakeState::with_cooldown(pinned_state(now, &account));
    let mut runtime = FakeRuntime::new();
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        cycle_run(
            "ok",
            "connected",
            vec![profile(
                "primary",
                true,
                Some("chatgpt"),
                Some(&old_sha),
                Some(&account),
                Some(&user),
                None,
                Some(now + 60_000),
                Some(now - 6 * 24 * 60 * 60_000),
                None,
            )],
            vec![validation("primary", "valid", Some(200))],
            Some(gateway("ok")),
            None,
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        cycle_run(
            "ok",
            "connected",
            vec![profile(
                "primary",
                true,
                Some("chatgpt"),
                Some(&source_sha),
                Some(&account),
                Some(&user),
                Some(&leaf_sha),
                Some(now + 60_000),
                Some(now),
                None,
            )],
            vec![validation("primary", "valid", Some(200))],
            Some(gateway("ok")),
            None,
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "validate",
        envelope_run(
            "validate",
            Some(true),
            json!({"result":{"profile":"primary","class":"valid","httpStatus":200,"validatedSha256":source_sha}}),
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "validate",
        envelope_run(
            "validate",
            Some(true),
            json!({"result":{"profile":"primary","class":"valid","httpStatus":200,"validatedSha256":old_sha}}),
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "refresh-profile",
        envelope_run(
            "refresh-profile",
            Some(true),
            json!({"result":"failed","detail":"refresh refused with 401"}),
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "export",
        export_run(&binding(&source_sha, &leaf_sha, &account, &user)),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "import",
        envelope_run(
            "import",
            Some(true),
            json!({"result": {"code": "promoted"}}),
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "adopt",
        envelope_run("adopt", Some(true), json!({}), None),
    );
    for _ in 0..2 {
        runtime.push(
            ExecutionTarget::Remote(HostId::Vps),
            "inspect",
            envelope_run(
                "inspect",
                Some(true),
                json!({"profiles": [profile(
                    "primary", true, Some("chatgptAuthTokens"), Some(&leaf_sha), Some(&account),
                    Some(&user), Some(&leaf_sha), Some(now + 60_000), Some(now), None
                )]}),
                None,
            ),
        );
    }
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "validate",
        envelope_run(
            "validate",
            Some(true),
            json!({"result":{"profile":"primary","class":"valid","httpStatus":200,"validatedSha256":leaf_sha}}),
            None,
        ),
    );

    let summary = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(summary.shares_applied, 1);
    assert_eq!(summary.notifications_sent, 0);
    assert!(runtime.notify_requests.is_empty());
    assert_eq!(runtime.helper_calls("refresh-profile").len(), 1);
    assert_eq!(runtime.helper_calls("import").len(), 1);
    assert_eq!(runtime.helper_calls("adopt").len(), 1);
    let saved = state.snapshot();
    let owner = &saved.access_owners.as_ref().unwrap()["vps:primary"];
    assert_eq!(owner.owner_host, AccessOwnerHost::Mac);
    assert_eq!(owner.leaf_sha256, leaf_sha);
    assert!(summary.events.iter().any(|event| {
        event.action == "shared-access"
            && event.host.as_deref() == Some("vps")
            && event.fields.get("owner").map(String::as_str) == Some("mac")
            && event.result.as_deref() == Some("applied")
    }));
    assert!(!runtime
        .notify_requests
        .iter()
        .any(|request| request.title.contains("sign in required")));
}

#[tokio::test]
async fn refused_owner_refresh_never_copies_a_different_account() {
    let now = 1_800_000_000_000;
    let clock = FakeClock::new(now);
    let owner_account = "1111111111111111";
    let other_account = "2222222222222222";
    let user = user_hash(FIXTURE_USER_ID);
    let state = FakeState::with_cooldown(pinned_state(now, owner_account));
    let mut runtime = FakeRuntime::new();
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        cycle_run(
            "ok",
            "connected",
            vec![profile(
                "primary",
                true,
                Some("chatgpt"),
                Some(&"d".repeat(64)),
                Some(owner_account),
                Some(&user),
                None,
                Some(now + 60_000),
                Some(now - 6 * 24 * 60 * 60_000),
                None,
            )],
            vec![validation("primary", "valid", Some(200))],
            Some(gateway("ok")),
            None,
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        cycle_run(
            "ok",
            "connected",
            vec![profile(
                "primary",
                true,
                Some("chatgpt"),
                Some(&"a".repeat(64)),
                Some(other_account),
                Some(&user),
                Some(&"b".repeat(64)),
                Some(now + 60_000),
                Some(now),
                None,
            )],
            vec![validation("primary", "valid", Some(200))],
            Some(gateway("ok")),
            None,
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "refresh-profile",
        envelope_run(
            "refresh-profile",
            Some(true),
            json!({"result":"failed","detail":"refresh refused with 401"}),
            None,
        ),
    );

    let summary = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(summary.shares_applied, 0);
    assert!(runtime.helper_calls("export").is_empty());
    assert!(runtime.helper_calls("import").is_empty());
    assert!(state.snapshot().access_owners.is_none());
    assert!(runtime
        .notify_requests
        .iter()
        .any(|request| request.title.contains("sign in required")));
}

#[tokio::test]
async fn successful_share_survives_a_separate_pool_failure() {
    let now = 1_800_000_000_000;
    let clock = FakeClock::new(now);
    let account = account_hash(FIXTURE_ACCOUNT_ID);
    let user = user_hash(FIXTURE_USER_ID);
    let source_sha = "a".repeat(64);
    let leaf_sha = sha256_hex(auth_bytes(&fixture_auth()).unwrap());
    let state = FakeState::new(pinned_state(now, &account));
    let mut runtime = FakeRuntime::new();
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        cycle_run(
            "ok",
            "connected",
            vec![profile(
                "primary",
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )],
            Vec::new(),
            Some(gateway("ok")),
            Some(json!({"state": "ok", "source": "kv", "accountCount": 1, "deadSlots": [], "slots": []})),
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        cycle_run(
            "ok",
            "connected",
            vec![profile(
                "primary",
                true,
                Some("chatgpt"),
                Some(&source_sha),
                Some(&account),
                Some(&user),
                Some(&leaf_sha),
                Some(now + 60_000),
                Some(now),
                None,
            )],
            vec![validation("primary", "valid", Some(200))],
            Some(gateway("ok")),
            None,
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "validate",
        envelope_run(
            "validate",
            Some(true),
            json!({"result":{"profile":"primary","class":"valid","httpStatus":200,"validatedSha256":source_sha}}),
            None,
        ),
    );
    let share_binding = binding(&source_sha, &leaf_sha, &account, &user);
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "export",
        export_run(&share_binding),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "import",
        envelope_run(
            "import",
            Some(true),
            json!({"result": {"code": "promoted"}}),
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "adopt",
        envelope_run("adopt", Some(true), json!({}), None),
    );
    for _ in 0..2 {
        runtime.push(
            ExecutionTarget::Remote(HostId::Vps),
            "inspect",
            envelope_run(
                "inspect",
                Some(true),
                json!({"profiles": [profile(
                    "primary", true, Some("chatgptAuthTokens"), Some(&leaf_sha), Some(&account),
                    Some(&user), Some(&leaf_sha), Some(now + 60_000), Some(now), None
                )]}),
                None,
            ),
        );
    }
    runtime.push_err(
        ExecutionTarget::Remote(HostId::Vps),
        "gateway-pool-repair",
        RuntimeError::Transport,
    );

    let summary = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(summary.shares_applied, 1);
    assert_eq!(summary.pool_failures, 1);
    assert!(!summary.events.iter().any(
        |event| event.action == "shared-access" && event.result.as_deref() == Some("deferred")
    ));
    assert!(summary.events.iter().any(|event| {
        event.action == "shared-access"
            && event.result.as_deref() == Some("applied")
            && event.host.as_deref() == Some("vps")
    }));
    assert!(summary.events.iter().any(|event| {
        event.action == "shared-access-pool"
            && event.result.as_deref() == Some("deferred")
            && event.fields.get("reason").map(String::as_str) == Some("helper_unavailable")
    }));
    let saved = state.snapshot();
    assert!(saved
        .access_owners
        .as_ref()
        .unwrap()
        .contains_key("vps:primary"));
    let receipt = &saved.sharing_receipts.as_ref().unwrap()["vps:primary"];
    assert_eq!(receipt.share_outcome, "applied");
    assert_eq!(receipt.pool_outcome.as_deref(), Some("deferred"));
    assert_eq!(receipt.pool_reason.as_deref(), Some("helper_unavailable"));
    let imports = runtime.helper_calls("import");
    assert_eq!(imports.len(), 1);
    assert_eq!(imports[0].target, ExecutionTarget::Remote(HostId::Vps));
    assert_eq!(imports[0].stdin_op.as_deref(), Some("import"));
    let adopts = runtime.helper_calls("adopt");
    assert_eq!(adopts.len(), 1);
    assert_eq!(adopts[0].stdin_op.as_deref(), Some("adopt"));
}

#[tokio::test]
async fn repair_cooldowns_are_isolated_per_host_and_fault() {
    let start = 1_800_000_000_000;
    let clock = FakeClock::new(start);
    let mut initial = fresh_state(start);
    initial.hosts.vps.consecutive_relay_errored = 1;
    initial.hosts.mac.consecutive_relay_errored = 1;
    let state = FakeState::new(initial);
    let mut runtime = FakeRuntime::new();
    let model =
        json!({"answers": {"repair_action": {"choice": "host_recover", "confidence": 0.9}}});
    for _ in 0..2 {
        runtime.push_system_one(Ok(HttpReply {
            status: 200,
            body: serde_json::to_vec(&model).unwrap(),
            headers: Default::default(),
            truncated: false,
        }));
    }
    for host in [HostId::Vps, HostId::Mac] {
        runtime.push(
            ExecutionTarget::Remote(host),
            "cycle",
            cycle_run(
                "ok",
                "errored",
                Vec::new(),
                Vec::new(),
                Some(gateway("ok")),
                None,
                None,
            ),
        );
    }
    let first = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(first.repairs_attempted, 2);
    assert_eq!(runtime.network_calls("system-one"), 2);
    let saved = state.snapshot();
    assert!(saved
        .repair_attempts
        .as_ref()
        .unwrap()
        .contains_key(&repair_attempt_key(
            HostId::Vps,
            FixedRepairFault::RelayErrored
        )));
    assert!(saved
        .repair_attempts
        .as_ref()
        .unwrap()
        .contains_key(&repair_attempt_key(
            HostId::Mac,
            FixedRepairFault::RelayErrored
        )));

    clock.set(start + 300_000);
    for host in [HostId::Vps, HostId::Mac] {
        runtime.push(
            ExecutionTarget::Remote(host),
            "cycle",
            cycle_run(
                "ok",
                "errored",
                Vec::new(),
                Vec::new(),
                Some(gateway("ok")),
                None,
                None,
            ),
        );
    }
    let second = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(second.repairs_attempted, 0);
    assert_eq!(runtime.network_calls("system-one"), 2);
}

#[tokio::test]
async fn repair_model_events_identify_d1_and_preserve_deferral_and_cooldown() {
    let response = |confidence| {
        Ok(HttpReply {
        status: 200,
        body: serde_json::to_vec(&json!({"model": "~liquid/d1-ultra-latest", "answers": {
            "repair_action": {"type": "choice", "choice": "host_recover", "confidence": confidence,
                "probabilities": {"host_recover": confidence}}
        }})).unwrap(),
        headers: Default::default(),
        truncated: false,
    })
    };
    for (result, reply, confidence) in [
        ("routed", response(0.93), Some("0.93")),
        ("low-confidence", response(0.59), Some("0.59")),
        (
            "unparsed",
            Ok(HttpReply {
                status: 200,
                body: b"{malformed-private-body-canary}".to_vec(),
                headers: Default::default(),
                truncated: false,
            }),
            None,
        ),
        (
            "http-error",
            Ok(HttpReply {
                status: 422,
                body: b"private-error-body-canary".to_vec(),
                headers: Default::default(),
                truncated: false,
            }),
            None,
        ),
        ("error", Err(RuntimeError::Transport), None),
    ] {
        let now = 1_800_000_000_000;
        let clock = FakeClock::new(now);
        let mut initial = fresh_state(now);
        initial.hosts.mac.next_due_ms = now + 10_000_000;
        initial.hosts.vps.consecutive_relay_errored = 1;
        let state = FakeState::new(initial);
        let mut runtime = FakeRuntime::new();
        runtime.push_system_one(reply);
        runtime.push(
            ExecutionTarget::Remote(HostId::Vps),
            "cycle",
            cycle_run(
                "ok",
                "errored",
                Vec::new(),
                Vec::new(),
                Some(gateway("ok")),
                None,
                None,
            ),
        );
        let summary = run_cycle(&state, &mut runtime, &clock).await.unwrap();
        let event = summary
            .events
            .iter()
            .find(|event| event.action == "elephant")
            .unwrap();
        assert_eq!(event.result.as_deref(), Some(result));
        assert_eq!(
            event.fields.get("model").map(String::as_str),
            Some("~liquid/d1-ultra-latest")
        );
        assert_eq!(
            event.fields.get("confidence").map(String::as_str),
            confidence
        );
        assert_eq!(runtime.network_calls("system-one"), 1);
        if result != "routed" {
            assert_eq!(summary.repairs_deferred, 1);
            assert!(runtime.helper_calls("recover").is_empty());
            assert!(runtime.helper_calls("restart-daemon").is_empty());
            assert!(runtime.helper_calls("adopt").is_empty());
        }
        let event_text = serde_json::to_string(event).unwrap();
        assert!(!event_text.contains("private-body-canary"));
        assert!(!event_text.contains("private-error-body-canary"));
        clock.set(now + 300_000);
        runtime.push(
            ExecutionTarget::Remote(HostId::Vps),
            "cycle",
            cycle_run(
                "ok",
                "errored",
                Vec::new(),
                Vec::new(),
                Some(gateway("ok")),
                None,
                None,
            ),
        );
        let next = run_cycle(&state, &mut runtime, &clock).await.unwrap();
        assert_eq!(next.repairs_attempted, 0);
        assert_eq!(runtime.network_calls("system-one"), 1);
    }
}

#[tokio::test]
async fn deterministic_repair_reason_never_calls_the_model() {
    let now = 1_800_000_000_000;
    let clock = FakeClock::new(now);
    let mut initial = fresh_state(now);
    initial.hosts.vps.consecutive_failures = 2;
    let state = FakeState::with_cooldown(initial);
    let mut runtime = FakeRuntime::new();
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        cycle_run(
            "helper_error",
            "connected",
            Vec::new(),
            Vec::new(),
            None,
            None,
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        healthy_cycle(),
    );
    runtime.push_notify(Ok(HttpReply {
        status: 200,
        body: Vec::new(),
        headers: Default::default(),
        truncated: false,
    }));

    let summary = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(runtime.network_calls("system-one"), 0);
    assert_eq!(summary.repairs_attempted, 1);
    assert_eq!(summary.repairs_deferred, 1);
    assert!(summary.events.iter().any(|event| {
        event.action == "repair"
            && event.result.as_deref() == Some("deferred")
            && event
                .fields
                .get("reason")
                .is_some_and(|reason| reason.contains("consecutiveFailures=3"))
    }));
}

#[tokio::test]
async fn validation_cache_reuses_one_generation_without_a_second_helper_probe() {
    let start = 1_800_000_000_000;
    let clock = FakeClock::new(start);
    let mut initial = fresh_state(start);
    initial.hosts.mac.next_due_ms = start + 10_000_000;
    let state = FakeState::new(initial);
    let mut runtime = FakeRuntime::new();
    let account = "1111111111111111";
    for _ in 0..2 {
        runtime.push(
            ExecutionTarget::Remote(HostId::Vps),
            "cycle",
            cycle_run(
                "ok",
                "connected",
                vec![profile(
                    "primary",
                    true,
                    Some("chatgpt"),
                    Some(&"e".repeat(64)),
                    Some(account),
                    Some(&"f".repeat(16)),
                    Some(&"1".repeat(64)),
                    Some(start + 60_000),
                    Some(start),
                    None,
                )],
                Vec::new(),
                Some(gateway("ok")),
                None,
                None,
            ),
        );
    }
    run_cycle(&state, &mut runtime, &clock).await.unwrap();
    clock.set(start + 300_000);
    run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(runtime.helper_calls("validate").len(), 1);
}

#[tokio::test]
async fn gateway_auth_drift_is_degraded_and_alerted_without_a_restart() {
    let now = 1_800_000_000_000;
    let clock = FakeClock::new(now);
    let state = FakeState::with_cooldown(fresh_state(now));
    let mut runtime = FakeRuntime::new();
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        cycle_run(
            "ok",
            "connected",
            Vec::new(),
            Vec::new(),
            Some(gateway("ok")),
            None,
            Some(json!({
                "state": "auth_drift",
                "failedSlots": [1],
                "driftSlots": [1],
                "detail": "gateway account returned HTTP 401 despite a valid same-account host-local native login"
            })),
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        healthy_cycle(),
    );
    runtime.push_notify(Ok(HttpReply {
        status: 200,
        body: Vec::new(),
        headers: Default::default(),
        truncated: false,
    }));

    let summary = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(summary.overall_status, "degraded");
    assert_eq!(summary.notifications_sent, 1);
    assert!(summary.events.iter().any(|event| {
        event.action == "gateway-auth-alert" && event.result.as_deref() == Some("sent")
    }));
    assert!(runtime.helper_calls("restart-daemon").is_empty());
}

#[tokio::test]
async fn healthy_independent_gateway_account_stays_ok_and_silent() {
    let now = 1_800_000_000_000;
    let clock = FakeClock::new(now);
    let state = FakeState::with_cooldown(fresh_state(now));
    let mut runtime = FakeRuntime::new();
    let pool = json!({
        "state": "ok",
        "source": "kv",
        "accountCount": 1,
        "deadSlots": [],
        "slots": [{"slot": 1, "expired": false, "refreshRecommended": false,
                   "refreshSha256": null, "nativeOwnerCodexHome": null}],
        "empty": false,
        "detail": null,
        "authHealth": {
            "state": "ok",
            "slots": [{"slot": 1, "accountIdHash": "2222222222222222",
                       "state": "available", "nativeOwnerKnown": true,
                       "nativeOwnerCodexHome": null}],
            "detail": null
        }
    });
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        cycle_run(
            "ok",
            "connected",
            Vec::new(),
            Vec::new(),
            Some(gateway("ok")),
            Some(pool),
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        healthy_cycle(),
    );
    let summary = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(summary.overall_status, "ok");
    assert_eq!(summary.notifications_sent, 0);
    assert_eq!(runtime.network_calls("notify"), 0);
}

#[tokio::test]
async fn failed_gateway_decision_attempts_alert_only_on_second_consecutive_failure() {
    for (kind, reply, status, truncated) in [
        ("missing_key", Err(RuntimeError::MissingApiKey), None, false),
        ("permission_denied", Err(RuntimeError::Denied), None, false),
        ("timeout", Err(RuntimeError::Deadline), None, false),
        ("transport_error", Err(RuntimeError::Transport), None, false),
        (
            "http_error",
            Ok(HttpReply {
                status: 402,
                body: b"private-provider-body-canary".to_vec(),
                headers: Default::default(),
                truncated: true,
            }),
            Some("402"),
            true,
        ),
        (
            "truncated_response",
            Ok(HttpReply {
                status: 200,
                body: b"private-provider-body-canary".to_vec(),
                headers: Default::default(),
                truncated: true,
            }),
            Some("200"),
            true,
        ),
        (
            "invalid_response",
            Ok(HttpReply {
                status: 200,
                body: b"private-provider-body-canary".to_vec(),
                headers: Default::default(),
                truncated: false,
            }),
            Some("200"),
            false,
        ),
    ] {
        let now = 1_800_000_000_000;
        let clock = FakeClock::new(now);
        let mut initial = fresh_state(now);
        initial.hosts.mac.next_due_ms = now + 10_000_000;
        initial.hosts.vps.consecutive_relay_errored = 1;
        let state = FakeState::with_cooldown(initial);
        let mut runtime = FakeRuntime::new();
        runtime.push_system_one(reply.clone());
        queue_errored_relay(&mut runtime);

        let first = run_cycle(&state, &mut runtime, &clock).await.unwrap();
        let event = first
            .events
            .iter()
            .find(|event| event.action == "gateway-decision")
            .unwrap();
        assert_eq!(event.fields.get("failure").map(String::as_str), Some(kind));
        assert_eq!(event.fields.get("http_status").map(String::as_str), status);
        assert_eq!(event.fields.get("truncated"), Some(&truncated.to_string()));
        assert_eq!(first.repairs_deferred, 1);
        assert_eq!(first.notifications_sent, 0);
        assert_eq!(runtime.network_calls("notify"), 0);
        assert!(first.events.iter().any(|event| {
            event.action == "gateway-decision-alert"
                && event.result.as_deref() == Some("pending")
                && event.fields.get("consecutive").map(String::as_str) == Some("1")
        }));

        let second_now = now + REPAIR_ATTEMPT_COOLDOWN_MS;
        clock.set(second_now);
        runtime.push_system_one(reply.clone());
        queue_errored_relay(&mut runtime);
        let second = run_cycle(&state, &mut runtime, &clock).await.unwrap();
        assert_eq!(second.repairs_deferred, 1);
        assert_eq!(second.notifications_sent, 1);
        let request = runtime
            .notify_requests
            .iter()
            .find(|request| request.issue_key.starts_with("gateway-decision:"))
            .unwrap();
        assert_eq!(
            request.issue_key,
            format!("gateway-decision:vps:{second_now}")
        );
        assert!(request.message.contains(kind));
        assert!(request.message.contains("~liquid/d1-ultra-latest"));
        assert!(request.message.contains("no repair verb executed"));
        assert!(!request.message.contains("private-provider-body-canary"));
        assert!(!serde_json::to_string(event)
            .unwrap()
            .contains("private-provider-body-canary"));
        assert!(runtime.helper_calls("recover").is_empty());
        assert!(runtime.helper_calls("restart-daemon").is_empty());
        assert!(runtime.helper_calls("adopt").is_empty());

        let third_now = second_now + REPAIR_ATTEMPT_COOLDOWN_MS;
        clock.set(third_now);
        runtime.push_system_one(reply);
        queue_errored_relay(&mut runtime);
        let third = run_cycle(&state, &mut runtime, &clock).await.unwrap();
        assert_eq!(third.notifications_sent, 0);
        assert_eq!(runtime.network_calls("notify"), 1);
        assert!(third.events.iter().any(|event| {
            event.action == "gateway-decision-alert"
                && event.result.as_deref() == Some("already-alerted")
                && event.fields.get("consecutive").map(String::as_str) == Some("3")
        }));
    }
}

#[tokio::test]
async fn decision_failure_run_survives_unobserved_and_graceful_skip_cycles() {
    let start = 1_800_000_000_000;
    let clock = FakeClock::new(start);
    let mut initial = fresh_state(start);
    initial.hosts.vps.next_due_ms = start + 60_000;
    initial.hosts.mac.consecutive_relay_errored = 1;
    let state = FakeState::with_cooldown(initial);
    let mut runtime = FakeRuntime::new();

    runtime.push_system_one(Err(RuntimeError::Deadline));
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        errored_relay_cycle(),
    );
    let first = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(first.notifications_sent, 0);
    let key = repair_attempt_key(HostId::Mac, FixedRepairFault::RelayErrored);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 1);
    assert!(!attempt.decision_failure_alerted);

    let mac_cycles = runtime
        .helper_calls("cycle")
        .iter()
        .filter(|call| call.target == ExecutionTarget::Remote(HostId::Mac))
        .count();
    clock.set(start + 60_000);
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        healthy_cycle(),
    );
    let unobserved = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(unobserved.notifications_sent, 0);
    assert_eq!(
        runtime
            .helper_calls("cycle")
            .iter()
            .filter(|call| call.target == ExecutionTarget::Remote(HostId::Mac))
            .count(),
        mac_cycles,
        "Mac must not be observed by the VPS-only cycle"
    );
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 1);

    clock.set(start + 300_000);
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        cycle_run(
            "daemon_down",
            "errored",
            Vec::new(),
            Vec::new(),
            Some(gateway("ok")),
            None,
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        healthy_cycle(),
    );
    let skipped = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(skipped.notifications_sent, 0);
    assert_eq!(runtime.network_calls("system-one"), 1);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 1);

    let second_at = start + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(second_at);
    runtime.push_system_one(Err(RuntimeError::Deadline));
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        errored_relay_cycle(),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        healthy_cycle(),
    );
    let second = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(second.notifications_sent, 1);
    assert_eq!(runtime.network_calls("notify"), 1);
    let request = runtime
        .notify_requests
        .iter()
        .find(|request| request.issue_key.starts_with("gateway-decision:"))
        .unwrap();
    assert_eq!(
        request.issue_key,
        format!("gateway-decision:mac:{second_at}")
    );
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 2);
    assert!(attempt.decision_failure_alerted);

    clock.set(second_at + REPAIR_ATTEMPT_COOLDOWN_MS);
    runtime.push_system_one(Err(RuntimeError::Deadline));
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        errored_relay_cycle(),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        healthy_cycle(),
    );
    let third = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(third.notifications_sent, 0);
    assert_eq!(runtime.network_calls("notify"), 1);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 3);
    assert!(attempt.decision_failure_alerted);
    assert!(third.events.iter().any(|event| {
        event.action == "gateway-decision-alert"
            && event.result.as_deref() == Some("already-alerted")
            && event.fields.get("consecutive").map(String::as_str) == Some("3")
    }));
}

#[tokio::test]
async fn helper_error_observation_does_not_clear_decision_failure_run() {
    let now = 1_800_000_000_000;
    let clock = FakeClock::new(now);
    let mut initial = fresh_state(now);
    initial.hosts.vps.next_due_ms = now + 10_000_000;
    initial.hosts.mac.consecutive_relay_errored = 1;
    let state = FakeState::with_cooldown(initial);
    let mut runtime = FakeRuntime::new();

    runtime.push_system_one(Err(RuntimeError::Deadline));
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        errored_relay_cycle(),
    );
    let first = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(first.notifications_sent, 0);
    let key = repair_attempt_key(HostId::Mac, FixedRepairFault::RelayErrored);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 1);

    clock.set(now + 300_000);
    runtime.push_err(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        RuntimeError::Protocol,
    );
    let untrusted = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(untrusted.notifications_sent, 0);
    assert!(untrusted.events.iter().any(|event| {
        event.action == "host"
            && event.host.as_deref() == Some("mac")
            && event.result.as_deref() == Some("helper_error")
    }));
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 1);
    assert!(!attempt.decision_failure_alerted);
}

#[tokio::test]
async fn pool_dead_slot_does_not_clear_masked_relay_decision_failure() {
    let start = 1_800_000_000_000;
    let clock = FakeClock::new(start);
    let mut initial = fresh_state(start);
    initial.hosts.vps.next_due_ms = start + 100_000_000;
    initial.hosts.mac.consecutive_relay_errored = 1;
    let state = FakeState::with_cooldown(initial);
    let mut runtime = FakeRuntime::new();
    let key = repair_attempt_key(HostId::Mac, FixedRepairFault::RelayErrored);

    runtime.push_system_one(Err(RuntimeError::Deadline));
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        errored_relay_cycle(),
    );
    let first = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(first.notifications_sent, 0);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 1);
    assert!(!attempt.decision_failure_alerted);

    clock.set(start + 300_000);
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        cycle_run(
            "ok",
            "errored",
            Vec::new(),
            Vec::new(),
            Some(gateway("ok")),
            Some(json!({
                "state": "dead_slot",
                "source": "kv",
                "accountCount": 2,
                "deadSlots": [1],
                "slots": []
            })),
            None,
        ),
    );
    let masked = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(masked.repairs_attempted, 1);
    assert_eq!(
        runtime.network_calls("system-one"),
        1,
        "the pool fault must continue before the errored relay requests a decision"
    );
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 1);
    assert!(!attempt.decision_failure_alerted);
}

#[tokio::test]
async fn recovered_relay_resets_alerted_run_while_catalog_need_persists() {
    let start = 1_800_000_000_000;
    let clock = FakeClock::new(start);
    let mut initial = fresh_state(start);
    initial.hosts.vps.next_due_ms = start + 100_000_000;
    initial.hosts.mac.consecutive_relay_errored = 1;
    let state = FakeState::with_cooldown(initial);
    let mut runtime = FakeRuntime::new();
    let key = repair_attempt_key(HostId::Mac, FixedRepairFault::RelayErrored);

    runtime.push_system_one(Err(RuntimeError::Deadline));
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        errored_relay_cycle(),
    );
    let first = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(first.notifications_sent, 0);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 1);
    assert!(!attempt.decision_failure_alerted);

    let alerted_at = start + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(alerted_at);
    runtime.push_system_one(Err(RuntimeError::Deadline));
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        errored_relay_cycle(),
    );
    let alerted = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(alerted.notifications_sent, 1);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 2);
    assert!(attempt.decision_failure_alerted);

    // The relay recovers while an unrelated catalog need stays active. The
    // relay key's own fault is absent, so its run must not survive.
    let recovered_at = alerted_at + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(recovered_at);
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        catalog_missing_model_cycle("connected"),
    );
    let recovered = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(recovered.notifications_sent, 0);
    assert_eq!(recovered.repairs_attempted, 1);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(
        attempt.consecutive_decision_failures, 0,
        "recovered relay must clear its stale run even with a catalog need"
    );
    assert!(!attempt.decision_failure_alerted);

    let failure_at = recovered_at + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(failure_at);
    runtime.push_system_one(Err(RuntimeError::Deadline));
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        catalog_missing_model_cycle("errored"),
    );
    let new_first = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(new_first.notifications_sent, 0);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 1);
    assert!(!attempt.decision_failure_alerted);

    let second_failure_at = failure_at + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(second_failure_at);
    runtime.push_system_one(Err(RuntimeError::Deadline));
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        catalog_missing_model_cycle("errored"),
    );
    let new_second = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(new_second.notifications_sent, 1);
    let request = runtime
        .notify_requests
        .iter()
        .find(|request| request.issue_key == format!("gateway-decision:mac:{second_failure_at}"))
        .expect("the new relay failure run must alert again");
    assert!(request.message.contains("no repair verb executed"));
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 2);
    assert!(attempt.decision_failure_alerted);
}

#[tokio::test]
async fn unreachable_observation_keeps_alerted_decision_failure_run() {
    let now = 1_800_000_000_000;
    let clock = FakeClock::new(now);
    let mut initial = fresh_state(now);
    initial.hosts.vps.next_due_ms = now + 100_000_000;
    let key = repair_attempt_key(HostId::Mac, FixedRepairFault::RelayErrored);
    seed_alerted_repair_attempt(
        &mut initial,
        HostId::Mac,
        FixedRepairFault::RelayErrored,
        now,
    );
    let state = FakeState::with_cooldown(initial);
    let mut runtime = FakeRuntime::new();

    runtime.push_err(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        RuntimeError::Transport,
    );
    let unreachable = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(unreachable.notifications_sent, 0);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 2);
    assert!(attempt.decision_failure_alerted);
}

#[tokio::test]
async fn catalog_and_pool_needs_do_not_mask_relay_key_own_fault() {
    let start = 1_800_000_000_000;
    let clock = FakeClock::new(start);
    let mut initial = fresh_state(start);
    initial.hosts.vps.next_due_ms = start + 100_000_000;
    initial.hosts.mac.consecutive_relay_errored = 2;
    let key = repair_attempt_key(HostId::Mac, FixedRepairFault::RelayErrored);
    seed_alerted_repair_attempt(
        &mut initial,
        HostId::Mac,
        FixedRepairFault::RelayErrored,
        start,
    );
    let state = FakeState::with_cooldown(initial);
    let mut runtime = FakeRuntime::new();

    // An errored relay keeps its run even when a catalog need is also active.
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        catalog_missing_model_cycle("errored"),
    );
    let catalog = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(catalog.repairs_attempted, 1);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 2);
    assert!(attempt.decision_failure_alerted);

    // A recovered relay clears its run even when a pool need is active.
    clock.set(start + REPAIR_ATTEMPT_COOLDOWN_MS);
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        cycle_run(
            "ok",
            "connected",
            Vec::new(),
            Vec::new(),
            Some(gateway("ok")),
            Some(json!({
                "state": "dead_slot",
                "source": "kv",
                "accountCount": 2,
                "deadSlots": [1],
                "slots": []
            })),
            None,
        ),
    );
    let pool = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(pool.repairs_attempted, 1);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 0);
    assert!(!attempt.decision_failure_alerted);
}

#[tokio::test]
async fn healthy_report_resets_decision_failure_and_allows_new_alert() {
    let start = 1_800_000_000_000;
    let clock = FakeClock::new(start);
    let mut initial = fresh_state(start);
    initial.hosts.vps.next_due_ms = start + 100_000_000;
    initial.hosts.mac.consecutive_relay_errored = 1;
    let state = FakeState::with_cooldown(initial);
    let mut runtime = FakeRuntime::new();
    let key = repair_attempt_key(HostId::Mac, FixedRepairFault::RelayErrored);

    runtime.push_system_one(Err(RuntimeError::Deadline));
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        errored_relay_cycle(),
    );
    let first = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(first.notifications_sent, 0);

    let alerted_at = start + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(alerted_at);
    runtime.push_system_one(Err(RuntimeError::Deadline));
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        errored_relay_cycle(),
    );
    let alerted = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(alerted.notifications_sent, 1);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 2);
    assert!(attempt.decision_failure_alerted);

    let healthy_at = alerted_at + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(healthy_at);
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        healthy_cycle(),
    );
    let healthy = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(healthy.notifications_sent, 0);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 0);
    assert!(!attempt.decision_failure_alerted);

    let new_failure_at = healthy_at + 300_000;
    clock.set(new_failure_at);
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        errored_relay_cycle(),
    );
    let new_first = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(new_first.notifications_sent, 0);
    assert_eq!(runtime.network_calls("system-one"), 2);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 0);
    assert!(!attempt.decision_failure_alerted);

    let new_decision_at = new_failure_at + 300_000;
    clock.set(new_decision_at);
    runtime.push_system_one(Err(RuntimeError::Deadline));
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        errored_relay_cycle(),
    );
    let new_decision = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(new_decision.notifications_sent, 0);
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 1);
    assert!(!attempt.decision_failure_alerted);

    let new_alert_at = new_decision_at + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(new_alert_at);
    runtime.push_system_one(Err(RuntimeError::Deadline));
    runtime.push(
        ExecutionTarget::Remote(HostId::Mac),
        "cycle",
        errored_relay_cycle(),
    );
    let new_second = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(new_second.notifications_sent, 1);
    assert_eq!(runtime.network_calls("notify"), 2);
    let request = runtime
        .notify_requests
        .iter()
        .find(|request| request.issue_key == format!("gateway-decision:mac:{new_alert_at}"))
        .unwrap();
    assert!(request.message.contains("no repair verb executed"));
    let attempt = state.snapshot().repair_attempts.unwrap()[&key].clone();
    assert_eq!(attempt.consecutive_decision_failures, 2);
    assert!(attempt.decision_failure_alerted);
}

#[tokio::test]
async fn successful_decision_resets_the_consecutive_failure_run() {
    let now = 1_800_000_000_000;
    let clock = FakeClock::new(now);
    let mut initial = fresh_state(now);
    initial.hosts.mac.next_due_ms = now + 10_000_000;
    initial.hosts.vps.consecutive_relay_errored = 1;
    let state = FakeState::with_cooldown(initial);
    let mut runtime = FakeRuntime::new();
    runtime.push_system_one(Err(RuntimeError::Deadline));
    queue_errored_relay(&mut runtime);
    let first = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(first.notifications_sent, 0);
    let attempt = state.snapshot().repair_attempts.unwrap()
        [&repair_attempt_key(HostId::Vps, FixedRepairFault::RelayErrored)]
        .clone();
    assert_eq!(attempt.consecutive_decision_failures, 1);

    let recovery_now = now + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(recovery_now);
    runtime.push_system_one(Ok(HttpReply {
        status: 200,
        body: serde_json::to_vec(&json!({"answers": {"repair_action": {
            "choice": "host_recover", "confidence": 0.9
        }}}))
        .unwrap(),
        headers: Default::default(),
        truncated: false,
    }));
    queue_errored_relay(&mut runtime);
    let recovered = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(recovered.repairs_attempted, 1);
    assert!(recovered.events.iter().any(|event| {
        event.action == "repair"
            && event.result.as_deref() == Some("applied")
            && event.fields.get("source").map(String::as_str) == Some("model")
    }));
    let attempt = state.snapshot().repair_attempts.unwrap()
        [&repair_attempt_key(HostId::Vps, FixedRepairFault::RelayErrored)]
        .clone();
    assert_eq!(attempt.consecutive_decision_failures, 0);
    assert!(!attempt.decision_failure_alerted);

    let failure_now = recovery_now + REPAIR_ATTEMPT_COOLDOWN_MS;
    clock.set(failure_now);
    runtime.push_system_one(Err(RuntimeError::Deadline));
    queue_errored_relay(&mut runtime);
    let failed_again = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(failed_again.notifications_sent, 0);
    assert_eq!(runtime.network_calls("notify"), 0);
    assert!(failed_again.events.iter().any(|event| {
        event.action == "gateway-decision-alert"
            && event.result.as_deref() == Some("pending")
            && event.fields.get("consecutive").map(String::as_str) == Some("1")
    }));
}

#[tokio::test]
async fn vps_unobservable_alerts_after_two_consecutive_failed_probes_and_ok_resets() {
    for error in [RuntimeError::Deadline, RuntimeError::Transport] {
        let start = 1_800_000_000_000;
        let clock = FakeClock::new(start);
        let mut initial = fresh_state(start);
        initial.hosts.mac.next_due_ms = start + 10_000_000;
        let state = FakeState::with_cooldown(initial);
        let mut runtime = FakeRuntime::new();

        runtime.push_err(ExecutionTarget::Remote(HostId::Vps), "cycle", error);
        let first = run_cycle(&state, &mut runtime, &clock).await.unwrap();
        assert_eq!(first.notifications_sent, 0);
        assert_eq!(runtime.network_calls("notify"), 0);
        assert_eq!(
            state.snapshot().hosts.vps.consecutive_unobservable_failures,
            1
        );
        assert!(first.events.iter().any(|event| {
            event.action == "host-unobservable-alert"
                && event.result.as_deref() == Some("pending")
                && event.fields.get("consecutive").map(String::as_str) == Some("1")
        }));

        clock.set(start + 300_000);
        runtime.push_err(ExecutionTarget::Remote(HostId::Vps), "cycle", error);
        let second = run_cycle(&state, &mut runtime, &clock).await.unwrap();
        assert_eq!(second.notifications_sent, 1);
        assert_eq!(
            state.snapshot().hosts.vps.consecutive_unobservable_failures,
            2
        );
        assert_eq!(
            runtime
                .notify_requests
                .iter()
                .filter(|request| request.issue_key == "unobservable:vps")
                .count(),
            1
        );

        clock.set(start + 600_000);
        runtime.push(
            ExecutionTarget::Remote(HostId::Vps),
            "cycle",
            healthy_cycle(),
        );
        let recovered = run_cycle(&state, &mut runtime, &clock).await.unwrap();
        assert_eq!(recovered.notifications_sent, 0);
        assert_eq!(
            state.snapshot().hosts.vps.consecutive_unobservable_failures,
            0
        );

        clock.set(start + 900_000);
        runtime.push_err(ExecutionTarget::Remote(HostId::Vps), "cycle", error);
        let reappeared = run_cycle(&state, &mut runtime, &clock).await.unwrap();
        assert_eq!(reappeared.notifications_sent, 0);
        assert_eq!(
            state.snapshot().hosts.vps.consecutive_unobservable_failures,
            1
        );
        assert_eq!(runtime.notify_requests.len(), 1);
        assert!(reappeared.events.iter().any(|event| {
            event.action == "host-unobservable-alert"
                && event.result.as_deref() == Some("pending")
                && event.fields.get("consecutive").map(String::as_str) == Some("1")
        }));
    }
}

#[tokio::test]
async fn relay_errored_first_cycle_is_log_only_and_second_cycle_requests_decision() {
    let start = 1_800_000_000_000;
    let clock = FakeClock::new(start);
    let mut initial = fresh_state(start);
    initial.hosts.mac.next_due_ms = start + 10_000_000;
    let state = FakeState::with_cooldown(initial);
    let mut runtime = FakeRuntime::new();

    queue_errored_relay(&mut runtime);
    let first = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(first.repairs_attempted, 0);
    assert_eq!(runtime.network_calls("system-one"), 0);
    assert_eq!(state.snapshot().hosts.vps.consecutive_relay_errored, 1);
    assert!(!state
        .snapshot()
        .repair_attempts
        .as_ref()
        .is_some_and(|attempts| attempts.contains_key(&repair_attempt_key(
            HostId::Vps,
            FixedRepairFault::RelayErrored
        ))));
    assert!(first.events.iter().any(|event| {
        event.action == "repair"
            && event.result.as_deref() == Some("awaiting-confirmation")
            && event.fields.get("consecutive").map(String::as_str) == Some("1")
    }));

    clock.set(start + 300_000);
    runtime.push_system_one(Ok(HttpReply {
        status: 200,
        body: serde_json::to_vec(&json!({"answers": {"repair_action": {
            "choice": "host_recover", "confidence": 0.9
        }}}))
        .unwrap(),
        headers: Default::default(),
        truncated: false,
    }));
    queue_errored_relay(&mut runtime);
    let second = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(second.repairs_attempted, 1);
    assert_eq!(runtime.network_calls("system-one"), 1);
    assert_eq!(state.snapshot().hosts.vps.consecutive_relay_errored, 2);
    assert!(state
        .snapshot()
        .repair_attempts
        .as_ref()
        .is_some_and(|attempts| attempts.contains_key(&repair_attempt_key(
            HostId::Vps,
            FixedRepairFault::RelayErrored
        ))));

    clock.set(start + 600_000);
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        healthy_cycle(),
    );
    run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(state.snapshot().hosts.vps.consecutive_relay_errored, 0);

    clock.set(start + 900_000);
    queue_errored_relay(&mut runtime);
    let reappeared = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(reappeared.repairs_attempted, 0);
    assert_eq!(runtime.network_calls("system-one"), 1);
    assert_eq!(state.snapshot().hosts.vps.consecutive_relay_errored, 1);
    assert!(reappeared.events.iter().any(|event| {
        event.action == "repair"
            && event.result.as_deref() == Some("awaiting-confirmation")
            && event.fields.get("consecutive").map(String::as_str) == Some("1")
    }));
}

struct RepairPersistence {
    disk: watchdog_native::state::FileStateStore,
    _directory: TempDir,
    save_count: AtomicUsize,
    fail_at: usize,
    failed_outcome: Mutex<Option<String>>,
}

impl RepairPersistence {
    fn new(now: i64, fail_at: usize) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let disk = watchdog_native::state::FileStateStore {
            paths: watchdog_paths(directory.path()),
        };
        let mut initial = fresh_state(now);
        initial.hosts.mac.next_due_ms = now + 10_000_000;
        initial.hosts.vps.consecutive_relay_errored = 1;
        disk.save(&initial).unwrap();
        Self {
            disk,
            _directory: directory,
            save_count: AtomicUsize::new(0),
            fail_at,
            failed_outcome: Mutex::new(None),
        }
    }
}

impl ControllerStatePort for RepairPersistence {
    type Error = io::Error;
    fn load(&self, now: i64) -> Result<WatchdogState, Self::Error> {
        self.disk.load(now).map_err(io::Error::other)
    }
    fn save(&self, state: &WatchdogState) -> Result<(), Self::Error> {
        let count = self.save_count.fetch_add(1, Ordering::SeqCst) + 1;
        if count == self.fail_at {
            *self.failed_outcome.lock().unwrap() = state
                .repair_attempts
                .as_ref()
                .and_then(|attempts| {
                    attempts.get(&repair_attempt_key(
                        HostId::Vps,
                        FixedRepairFault::RelayErrored,
                    ))
                })
                .map(|attempt| attempt.outcome.clone());
            return Err(io::Error::other("synthetic durable save failure"));
        }
        self.disk.save(state).map_err(io::Error::other)
    }
    fn acquire_cycle_lock(
        &self,
        now: i64,
    ) -> Result<watchdog_native::state::WatchdogLock, Self::Error> {
        self.disk.acquire_lock(now).map_err(io::Error::other)
    }
}

fn queue_errored_relay(runtime: &mut FakeRuntime) {
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        cycle_run(
            "ok",
            "errored",
            Vec::new(),
            Vec::new(),
            Some(gateway("ok")),
            None,
            None,
        ),
    );
}

#[tokio::test]
async fn repair_reservation_save_failure_prevents_model_and_helper_effects() {
    let now = 1_800_000_000_000;
    let state = RepairPersistence::new(now, 1);
    let mut runtime = FakeRuntime::new();
    queue_errored_relay(&mut runtime);
    let result = run_cycle(&state, &mut runtime, &FakeClock::new(now)).await;
    assert!(matches!(
        result,
        Err(watchdog_native::controller::ControllerError::Persistence)
    ));
    assert_eq!(runtime.network_calls("system-one"), 0);
    assert!(runtime.helper_calls("recover").is_empty());
    assert!(runtime.helper_calls("restart-daemon").is_empty());
    assert!(watchdog_native::state::repair_attempt_due(
        &state.disk.load(now).unwrap(),
        HostId::Vps,
        FixedRepairFault::RelayErrored,
        now
    ));
}

#[tokio::test]
async fn repair_reserved_on_disk_survives_cancelled_routing() {
    let now = 1_800_000_000_000;
    let state = RepairPersistence::new(now, usize::MAX);
    let mut runtime = FakeRuntime::new();
    runtime.repair_disk = Some(state.disk.paths.clone());
    runtime.pause_routing = true;
    queue_errored_relay(&mut runtime);
    let clock = FakeClock::new(now);
    let result = tokio::time::timeout(
        Duration::from_millis(30),
        run_cycle(&state, &mut runtime, &clock),
    )
    .await;
    assert!(result.is_err());
    let saved = state.disk.load(now).unwrap();
    let attempt = &saved.repair_attempts.as_ref().unwrap()
        [&repair_attempt_key(HostId::Vps, FixedRepairFault::RelayErrored)];
    assert_eq!(attempt.last_ms, now);
    assert_eq!(attempt.outcome, "requested");
    let mut next = FakeRuntime::new();
    queue_errored_relay(&mut next);
    run_cycle(&state, &mut next, &FakeClock::new(now + 300_000))
        .await
        .unwrap();
    assert_eq!(next.network_calls("system-one"), 0);
    assert!(next.helper_calls("recover").is_empty());
}

#[tokio::test]
async fn repair_reserved_cooldown_survives_failed_final_save_for_every_outcome() {
    let now = 1_800_000_000_000;
    for (outcome, confidence, helper_ok) in [
        ("applied", 0.95, true),
        ("failed", 0.95, false),
        ("deferred", 0.1, false),
    ] {
        let state = RepairPersistence::new(now, 2);
        let mut runtime = FakeRuntime::new();
        runtime.repair_disk = Some(state.disk.paths.clone());
        runtime.push_system_one(Ok(HttpReply { status: 200,
            body: serde_json::to_vec(&json!({"answers":{"repair_action":{"choice":"host_recover","confidence":confidence}}})).unwrap(),
            headers: Default::default(), truncated: false }));
        runtime.push(
            ExecutionTarget::Remote(HostId::Vps),
            "recover",
            envelope_run("recover", Some(helper_ok), json!({}), None),
        );
        queue_errored_relay(&mut runtime);
        let result = run_cycle(&state, &mut runtime, &FakeClock::new(now)).await;
        assert!(
            matches!(
                result,
                Err(watchdog_native::controller::ControllerError::Persistence)
            ),
            "{outcome}"
        );
        assert_eq!(
            state.failed_outcome.lock().unwrap().as_deref(),
            Some(outcome)
        );
        let saved = state.disk.load(now).unwrap();
        assert_eq!(
            saved.repair_attempts.as_ref().unwrap()
                [&repair_attempt_key(HostId::Vps, FixedRepairFault::RelayErrored)]
                .outcome,
            "requested"
        );
        let mut next = FakeRuntime::new();
        queue_errored_relay(&mut next);
        run_cycle(&state, &mut next, &FakeClock::new(now + 300_000))
            .await
            .unwrap();
        assert_eq!(next.network_calls("system-one"), 0, "{outcome}");
        assert!(next.helper_calls("recover").is_empty());
    }
}

#[tokio::test]
async fn m04_validation_uses_the_selected_donor_profile_and_generation_cache() {
    let now = 1_900_000_000_000;
    let mut initial = fresh_state(now);
    initial.hosts.mac.next_due_ms = now + 10_000_000;
    let state = FakeState::new(initial);
    let clock = FakeClock::new(now);
    let mut runtime = FakeRuntime::new();
    let same = "e".repeat(64);
    let unrelated = "f".repeat(64);
    for _ in 0..2 {
        runtime.push(
            ExecutionTarget::Remote(HostId::Vps),
            "cycle",
            cycle_run(
                "ok",
                "connected",
                vec![profile(
                    "primary",
                    true,
                    Some("chatgpt"),
                    Some(&same),
                    Some("1111111111111111"),
                    Some("2222222222222222"),
                    Some(&"3".repeat(64)),
                    Some(now + 86_400_000),
                    Some(now),
                    None,
                )],
                Vec::new(),
                Some(gateway("ok")),
                None,
                None,
            ),
        );
        runtime.push(ExecutionTarget::LocalPi,"inspect",envelope_run("inspect",Some(true),json!({"profiles":[profile("pavlovcik",true,Some("chatgpt"),Some(&same),Some("1111111111111111"),Some("2222222222222222"),Some(&"3".repeat(64)),Some(now+86_400_000),Some(now),None),profile("primary",true,Some("chatgpt"),Some(&unrelated),Some("4444444444444444"),Some("5555555555555555"),Some(&"6".repeat(64)),Some(now+86_400_000),Some(now),None)]}),None));
    }
    runtime.push(
        ExecutionTarget::LocalPi,
        "validate",
        envelope_run(
            "validate",
            Some(true),
            json!({"result":{"profile":"pavlovcik","class":"valid","httpStatus":200,"validatedSha256":same}}),
            None,
        ),
    );
    runtime.push(
        ExecutionTarget::LocalPi,
        "validate",
        envelope_run(
            "validate",
            Some(true),
            json!({"result":{"profile":"primary","class":"invalid","httpStatus":401,"validatedSha256":unrelated}}),
            None,
        ),
    );
    run_cycle(&state, &mut runtime, &clock).await.unwrap();
    clock.set(now + 300_000);
    run_cycle(&state, &mut runtime, &clock).await.unwrap();
    let calls = runtime.helper_calls("validate");
    assert_eq!(calls.len(), 2);
    assert_eq!(
        (calls[0].target, calls[0].profile),
        (ExecutionTarget::LocalPi, Some(ProfileId::Pavlovcik))
    );
    assert_eq!(
        (calls[1].target, calls[1].profile),
        (ExecutionTarget::LocalPi, Some(ProfileId::Primary))
    );
    let cache = state.cache.lock().unwrap();
    assert_eq!(
        cache[&same].class,
        watchdog_native::protocol::ValidationClass::Valid
    );
    assert_eq!(
        cache[&unrelated].class,
        watchdog_native::protocol::ValidationClass::Invalid
    );
}
