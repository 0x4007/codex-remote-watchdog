//! Offline recording peer for the pinned Rust controller. Its only inputs are
//! synthetic observations and private scratch sidecars.

use serde::Serialize;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;
use watchdog_native::controller::{run_cycle, CycleSummary};
use watchdog_native::credentials::sha256_hex;
use watchdog_native::host::{ExecutionTarget, HostId, ProfileId};
use watchdog_native::process::ProcessOutput;
use watchdog_native::rpc::RpcSession;
use watchdog_native::runtime::{
    Clock, FixedOperation, HelperRun, HttpReply, NetworkRequest, RuntimeError, RuntimePort,
    SafeHeader, VersionReadKind,
};
use watchdog_native::state::{fresh_state, watchdog_paths, FileStateStore, WatchdogState};
use watchdog_native::verb::HelperInvocation;

const REFERENCE: &str = env!("SHADOW_RUST_REVISION");
const START: i64 = 1_800_000_000_000;
const CADENCE: i64 = 300_000;
const DAY: i64 = 24 * 60 * 60_000;
const ACCOUNT: &str = "1010101010101010";
const USER: &str = "2020202020202020";
const VPS: ExecutionTarget = ExecutionTarget::Remote(HostId::Vps);
const MAC: ExecutionTarget = ExecutionTarget::Remote(HostId::Mac);
const PI: ExecutionTarget = ExecutionTarget::LocalPi;
const MAX_CYCLES: usize = 24;
const MAX_RECORD_BYTES: usize = 8 * 1024 * 1024;
const MAX_CYCLE_BYTES: usize = 1024 * 1024;
const MAX_SIDECAR_BYTES: u64 = 256 * 1024;
const MAX_CALLS: usize = 128;
const MAX_CLOCK_READS: usize = 256;
const MAX_EVENTS: usize = 256;

struct RecordingClock {
    wall_start: i64,
    monotonic_start: u64,
    wall: Mutex<Vec<i64>>,
    monotonic: Mutex<Vec<u64>>,
}

impl RecordingClock {
    fn new(offset_ms: i64) -> Self {
        Self {
            wall_start: START + offset_ms,
            monotonic_start: 10_000 + u64::try_from(offset_ms).unwrap(),
            wall: Mutex::new(Vec::new()),
            monotonic: Mutex::new(Vec::new()),
        }
    }
}

impl Clock for RecordingClock {
    fn wall_ms(&self) -> i64 {
        let mut reads = self.wall.lock().unwrap();
        assert!(reads.len() < MAX_CLOCK_READS);
        let value = self.wall_start + i64::try_from(reads.len()).unwrap();
        reads.push(value);
        value
    }

    fn monotonic_ms(&self) -> u64 {
        let mut reads = self.monotonic.lock().unwrap();
        assert!(reads.len() < MAX_CLOCK_READS);
        let value = self.monotonic_start + u64::try_from(reads.len()).unwrap();
        reads.push(value);
        value
    }
}

struct ProbeReplies {
    cycle: Value,
    active_gateway: Value,
}

impl ProbeReplies {
    fn new() -> Self {
        let wire: Value = serde_json::from_str(include_str!("wire.json")).unwrap();
        Self {
            cycle: wire["cycle"].clone(),
            active_gateway: wire["activeGateway"].clone(),
        }
    }

    fn vps(&self, gateway: Value, profiles: Vec<Value>) -> Result<ProcessOutput, RuntimeError> {
        let mut wire = self.cycle.clone();
        wire["gateway"] = gateway;
        wire["profiles"] = json!(profiles);
        Ok(helper_process(wire))
    }

    fn mac(&self, profiles: Vec<Value>) -> Result<ProcessOutput, RuntimeError> {
        let mut wire = self.cycle.clone();
        wire["profiles"] = json!(profiles);
        Ok(helper_process(wire))
    }
}

struct ValidationReply {
    target: ExecutionTarget,
    profile: ProfileId,
    sha: String,
    valid: bool,
}

impl ValidationReply {
    fn process(&self) -> ProcessOutput {
        process(
            json!({
                "op": "validate", "ok": true,
                "result": {
                    "profile": self.profile,
                    "validatedSha256": self.sha,
                    "class": if self.valid { "valid" } else { "invalid" },
                    "httpStatus": if self.valid { 200 } else { 401 },
                    "detail": null,
                },
            })
            .to_string()
            .into_bytes(),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ExpectedEffect {
    target: Option<ExecutionTarget>,
    verb: &'static str,
    profile: Option<ProfileId>,
}

struct Step {
    offset_ms: i64,
    busy: bool,
    vps: Result<ProcessOutput, RuntimeError>,
    mac: Result<ProcessOutput, RuntimeError>,
    pi_profiles: Vec<Value>,
    validations: Vec<ValidationReply>,
    effect: Option<ExpectedEffect>,
}

impl Step {
    fn healthy(offset_ms: i64, replies: &ProbeReplies) -> Self {
        Self {
            offset_ms,
            busy: false,
            vps: replies.vps(replies.active_gateway.clone(), Vec::new()),
            mac: replies.mac(Vec::new()),
            pi_profiles: Vec::new(),
            validations: Vec::new(),
            effect: None,
        }
    }
}

struct Recorder {
    step: Step,
    calls: Vec<Value>,
    effects: Vec<Value>,
}

impl Recorder {
    fn new(step: Step) -> Self {
        Self {
            step,
            calls: Vec::new(),
            effects: Vec::new(),
        }
    }

    fn record(&mut self, request: Value, result: Value) {
        assert!(self.calls.len() < MAX_CALLS);
        self.calls
            .push(json!({"request": request, "result": result}));
    }

    fn denied<T>(&mut self, request: Value, effect: ExpectedEffect) -> Result<T, RuntimeError> {
        assert_eq!(
            self.step.effect.take(),
            Some(effect),
            "unplanned effect in Rust capture"
        );
        self.effects.push(json!({
            "target": request["target"],
            "verb": request["verb"],
            "profile": request["profile"],
            "requestSha256": request["requestSha256"],
        }));
        self.record(request, error_reply(RuntimeError::Denied));
        Err(RuntimeError::Denied)
    }
}

impl RuntimePort for Recorder {
    async fn run_helper(
        &mut self,
        target: ExecutionTarget,
        invocation: HelperInvocation,
        stdin: Option<Vec<u8>>,
        deadline: Duration,
    ) -> Result<HelperRun, RuntimeError> {
        let verb = invocation.verb().as_str();
        let profile = match &invocation {
            HelperInvocation::Validate { profile }
            | HelperInvocation::RefreshProfile { profile }
            | HelperInvocation::Export { profile }
            | HelperInvocation::Import { profile, .. } => Some(*profile),
            _ => None,
        };
        let mut request = request_identity("helper", Some(target.as_str()), verb, profile);
        request["args"] = json!(invocation.remote_args());
        request["deadlineMs"] = json!(u64::try_from(deadline.as_millis()).unwrap());
        request["stdinSha256"] = json!(stdin.as_deref().map(sha256_hex));
        let request = stamp_request(request, None);
        let output = match (target, invocation) {
            (VPS, HelperInvocation::Cycle) => self.step.vps.clone(),
            (MAC, HelperInvocation::Cycle) => self.step.mac.clone(),
            (PI, HelperInvocation::Inspect) => Ok(helper_process(json!({
                "op": "inspect", "ok": true, "profiles": self.step.pi_profiles,
            }))),
            (target, HelperInvocation::Validate { profile }) => Ok(self
                .step
                .validations
                .iter()
                .find(|reply| reply.target == target && reply.profile == profile)
                .expect("unplanned validation in Rust capture")
                .process()),
            _ => {
                return self.denied(
                    request,
                    ExpectedEffect {
                        target: Some(target),
                        verb,
                        profile,
                    },
                )
            }
        };
        assert!(stdin.is_none(), "read-only helper passed input");
        self.record(
            request,
            match &output {
                Ok(output) => process_reply(output),
                Err(error) => error_reply(*error),
            },
        );
        output.map(HelperRun::from_process)
    }

    async fn network(&mut self, request: NetworkRequest) -> Result<HttpReply, RuntimeError> {
        match request {
            NetworkRequest::LatestStableRelease => {
                let request = stamp_request(
                    request_identity("network", None, "latest-stable-release", None),
                    None,
                );
                let reply = HttpReply {
                    status: 302,
                    body: br#"{"tag_name":"rust-v0.163.0","prerelease":false}"#.to_vec(),
                    headers: [
                        (
                            SafeHeader::Location,
                            "/releases/tag/rust-v0.163.0".to_owned(),
                        ),
                        (SafeHeader::ContentType, "application/json".to_owned()),
                    ]
                    .into(),
                    truncated: false,
                };
                self.record(request, http_reply(&reply));
                Ok(reply)
            }
            NetworkRequest::SystemOne { typed_request } => {
                let facts = typed_request.facts;
                let target = match facts.host.as_str() {
                    "vps" => VPS,
                    "mac" => MAC,
                    _ => panic!("invalid decision target"),
                };
                let request = stamp_request(
                    request_identity("network", Some(target.as_str()), "system-one", None),
                    Some(("facts", json!(facts))),
                );
                self.denied(
                    request,
                    ExpectedEffect {
                        target: Some(target),
                        verb: "system-one",
                        profile: None,
                    },
                )
            }
            NetworkRequest::Notify { request } => {
                let request = stamp_request(
                    request_identity("network", None, "notify", None),
                    Some(("request", json!(request))),
                );
                self.denied(
                    request,
                    ExpectedEffect {
                        target: None,
                        verb: "notify",
                        profile: None,
                    },
                )
            }
            _ => panic!("unsupported network method in Rust capture"),
        }
    }

    async fn rpc(&mut self, _profile: ProfileId) -> Result<RpcSession, RuntimeError> {
        panic!("unexpected RPC in Rust capture")
    }

    async fn socket_state(&mut self, _profile: ProfileId) -> Result<bool, RuntimeError> {
        panic!("unexpected socket query in Rust capture")
    }

    async fn fixed_operation(
        &mut self,
        operation: FixedOperation,
    ) -> Result<ProcessOutput, RuntimeError> {
        assert!(matches!(
            operation,
            FixedOperation::VersionRead {
                kind: VersionReadKind::Cli
            }
        ));
        let request = stamp_request(
            request_identity("fixed", Some("pi"), "cli-version", None),
            None,
        );
        let output = process(b"codex-cli 0.163.0\n".to_vec());
        self.record(request, process_reply(&output));
        Ok(output)
    }
}

fn request_identity(
    kind: &str,
    target: Option<&str>,
    verb: &str,
    profile: Option<ProfileId>,
) -> Value {
    json!({"kind": kind, "target": target, "verb": verb, "profile": profile})
}

fn stamp_request(mut request: Value, hidden: Option<(&str, Value)>) -> Value {
    // The pinned serde_json build stores object members in lexical key order.
    let mut digest_input = request.clone();
    if let Some((key, payload)) = hidden {
        digest_input[key] = payload;
    }
    request["requestSha256"] = json!(sha256_hex(digest_input.to_string().as_bytes()));
    request
}

fn process(stdout: Vec<u8>) -> ProcessOutput {
    ProcessOutput {
        code: Some(0),
        timed_out: false,
        stdout,
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: 1,
    }
}

fn helper_process(reply: Value) -> ProcessOutput {
    process(reply.to_string().into_bytes())
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| {
            [
                char::from(DIGITS[usize::from(byte >> 4)]),
                char::from(DIGITS[usize::from(byte & 15)]),
            ]
        })
        .collect()
}

fn process_reply(output: &ProcessOutput) -> Value {
    json!({"process": {
        "code": output.code,
        "timedOut": output.timed_out,
        "stdoutHex": hex(&output.stdout),
        "stderrHex": hex(&output.stderr),
        "stdoutTruncated": output.stdout_truncated,
        "stderrTruncated": output.stderr_truncated,
        "durationMs": output.duration_ms,
    }})
}

fn http_reply(reply: &HttpReply) -> Value {
    let headers: serde_json::Map<String, Value> = reply
        .headers
        .iter()
        .map(|(header, value)| {
            let key = match header {
                SafeHeader::Location => "location",
                SafeHeader::ContentType => "content-type",
            };
            (key.to_owned(), json!(value))
        })
        .collect();
    json!({"http": {
        "status": reply.status, "bodyHex": hex(&reply.body),
        "headers": headers, "truncated": reply.truncated,
    }})
}

fn error_reply(error: RuntimeError) -> Value {
    json!({"error": match error {
        RuntimeError::Unresolved => "unresolved",
        RuntimeError::Deadline => "deadline",
        RuntimeError::Denied => "denied",
        RuntimeError::MissingApiKey => "missing-api-key",
        RuntimeError::InvalidRequest => "invalid-request",
        RuntimeError::Transport => "transport",
        RuntimeError::Protocol => "protocol",
        RuntimeError::Truncated => "truncated",
        RuntimeError::Io => "io",
    }})
}

#[derive(Serialize)]
struct Sidecars {
    state: Value,
    ledger: Value,
    validation: Value,
}

impl Sidecars {
    fn from_state(state: WatchdogState) -> Self {
        Self {
            state: json!(state),
            ledger: Value::Null,
            validation: Value::Null,
        }
    }

    fn write(&self, store: &FileStateStore) {
        fs::create_dir_all(&store.paths.root).unwrap();
        Self::files(store)
            .into_iter()
            .zip([&self.state, &self.ledger, &self.validation])
            .filter(|(_, value)| !value.is_null())
            .for_each(|(path, value)| write_new(&path, value, MAX_SIDECAR_BYTES as usize));
    }

    fn snapshot(store: &FileStateStore) -> Self {
        let [state, ledger, validation] = Self::files(store).map(|path| read_sidecar(&path));
        Self {
            state,
            ledger,
            validation,
        }
    }

    fn files(store: &FileStateStore) -> [std::path::PathBuf; 3] {
        [
            store.paths.state_file.clone(),
            store.paths.root.join("notification-cooldowns.json"),
            store.paths.root.join("validation.json"),
        ]
    }
}

fn read_sidecar(path: &Path) -> Value {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Value::Null,
        Err(error) => panic!("sidecar open failed: {error}"),
    };
    assert!(file.metadata().unwrap().is_file());
    let mut bytes = Vec::new();
    file.take(MAX_SIDECAR_BYTES + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() as u64 <= MAX_SIDECAR_BYTES);
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(value.is_object());
    value
}

fn write_new(path: &Path, value: &Value, limit: usize) {
    let bytes = serde_json::to_vec_pretty(value).unwrap();
    assert!(bytes.len() < limit);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(&bytes).unwrap();
    file.write_all(b"\n").unwrap();
}

fn summary_json(summary: CycleSummary) -> Value {
    assert!(summary.events.len() <= MAX_EVENTS);
    json!({
        "startedMs": summary.started_ms,
        "finishedMs": summary.finished_ms,
        "hostsChecked": summary.hosts_checked,
        "overallStatus": summary.overall_status,
        "notificationsSent": summary.notifications_sent,
        "notificationsSuppressed": summary.notifications_suppressed,
        "repairsAttempted": summary.repairs_attempted,
        "repairsDeferred": summary.repairs_deferred,
        "sharesApplied": summary.shares_applied,
        "poolFailures": summary.pool_failures,
        "events": summary.events,
    })
}

async fn capture(initial: Sidecars, steps: Vec<Step>) -> Value {
    assert!((1..=MAX_CYCLES).contains(&steps.len()));
    assert!(steps
        .windows(2)
        .all(|pair| pair[0].offset_ms < pair[1].offset_ms));
    let scratch = tempfile::tempdir_in(".").unwrap();
    let store = FileStateStore {
        paths: watchdog_paths(scratch.path()),
    };
    initial.write(&store);
    let initial = Sidecars::snapshot(&store);
    let mut cycles = Vec::with_capacity(steps.len());
    for step in steps {
        let clock = RecordingClock::new(step.offset_ms);
        let hold = step
            .busy
            .then(|| store.acquire_lock(clock.wall_start).unwrap());
        assert!(hold.as_ref().is_none_or(|lock| !lock.is_busy()));
        let mut recorder = Recorder::new(step);
        let summary = run_cycle(&store, &mut recorder, &clock).await.unwrap();
        drop(hold);
        assert!(
            recorder.step.effect.is_none(),
            "planned effect was never requested"
        );
        let captured = json!({
            "wallMs": clock.wall.into_inner().unwrap(),
            "monotonicMs": clock.monotonic_start,
            "monotonicReads": clock.monotonic.into_inner().unwrap(),
            "lock": if recorder.step.busy { "busy" } else { "acquired" },
            "calls": recorder.calls,
            "rust": {
                "summary": summary_json(summary),
                "sidecars": Sidecars::snapshot(&store),
                "attemptedEffects": recorder.effects,
            }
        });
        assert!(captured.to_string().len() <= MAX_CYCLE_BYTES);
        cycles.push(captured);
    }
    json!({"format": "shadow-record", "version": 1, "rustRevision": REFERENCE,
           "initial": initial, "cycles": cycles})
}

fn ledger(keys: &[&str]) -> Value {
    let delivered_at: serde_json::Map<String, Value> = keys
        .iter()
        .map(|key| ((*key).to_owned(), json!(START - 60_000)))
        .collect();
    json!({"version": 1, "deliveredAt": delivered_at})
}

fn cycle(record: &Value, index: usize) -> &Value {
    &record["cycles"][index]
}

fn events(record: &Value, index: usize) -> &[Value] {
    cycle(record, index)["rust"]["summary"]["events"]
        .as_array()
        .unwrap()
}

fn has_event(record: &Value, index: usize, action: &str, result: &str) -> bool {
    events(record, index)
        .iter()
        .any(|event| event["action"] == action && event["result"] == result)
}

fn state_after(record: &Value, index: usize) -> &Value {
    &cycle(record, index)["rust"]["sidecars"]["state"]
}

fn effects(record: &Value, index: usize) -> &[Value] {
    cycle(record, index)["rust"]["attemptedEffects"]
        .as_array()
        .unwrap()
}

fn no_effects(record: &Value) {
    let cycles = record["cycles"].as_array().unwrap();
    assert!(cycles
        .iter()
        .all(|cycle| cycle["rust"]["attemptedEffects"] == json!([])));
}

async fn healthy_sequence(replies: &ProbeReplies) -> Value {
    let mut initial = Sidecars::from_state(fresh_state(START));
    initial.ledger = ledger(&["unobservable:vps"]);
    let read_only_sha = sha256_hex(b"synthetic read-only generation");
    let steps = (0..24)
        .map(|index| {
            let mut step = Step::healthy(index * CADENCE, replies);
            if (7..=9).contains(&index) {
                step.vps = Err(RuntimeError::Transport);
            }
            if index == 15 {
                step.mac = Ok(ProcessOutput {
                    code: None,
                    timed_out: true,
                    stdout: b"\x00synthetic stdout\xff".to_vec(),
                    stderr: b"synthetic stderr\n".to_vec(),
                    stdout_truncated: true,
                    stderr_truncated: false,
                    duration_ms: 45_001,
                });
            }
            if index == 18 {
                step.mac = Err(RuntimeError::Deadline);
            }
            step.pi_profiles = vec![json!({
                "profile": "pavlovcik", "exists": true, "sha256": read_only_sha,
                "hasRefreshToken": false, "authMode": "chatgptAuthTokens",
            })];
            step.validations.push(ValidationReply {
                target: PI,
                profile: ProfileId::Pavlovcik,
                sha: read_only_sha.clone(),
                valid: true,
            });
            step
        })
        .collect();
    let record = capture(initial, steps).await;
    no_effects(&record);
    assert_eq!(record["cycles"].as_array().unwrap().len(), 24);
    assert!(has_event(&record, 0, "release", "checked"));
    assert!(has_event(&record, 12, "release", "checked"));
    assert!(has_event(&record, 0, "validate", "asked"));
    assert!(has_event(&record, 1, "validate", "cached"));
    assert!(has_event(&record, 7, "host-unobservable-alert", "pending"));
    assert!(has_event(&record, 8, "host-unobservable-alert", "cooldown"));
    assert!(has_event(&record, 9, "host-unobservable-alert", "cooldown"));
    assert_eq!(state_after(&record, 10)["hosts"]["vps"]["lastStatus"], "ok");
    assert_eq!(
        state_after(&record, 15)["hosts"]["mac"]["lastStatus"],
        "helper_error"
    );
    assert_eq!(state_after(&record, 16)["hosts"]["mac"]["lastStatus"], "ok");
    assert_eq!(
        state_after(&record, 18)["hosts"]["mac"]["lastStatus"],
        "timeout"
    );
    assert_eq!(state_after(&record, 19)["hosts"]["mac"]["lastStatus"], "ok");
    assert!(cycle(&record, 23)["wallMs"].as_array().unwrap().len() > 1);
    record
}

struct Generation {
    sha: String,
    leaf: String,
}

impl Generation {
    fn new(alias: &str) -> Self {
        Self {
            sha: sha256_hex(format!("synthetic native generation {alias}").as_bytes()),
            leaf: sha256_hex(format!("synthetic access leaf {alias}").as_bytes()),
        }
    }

    fn binding(&self, target: ExecutionTarget) -> Value {
        json!({
            "ownerHost": target.as_str(), "ownerProfile": "primary",
            "sourceSha256": self.sha, "leafSha256": self.leaf,
            "accountIdHash": ACCOUNT, "userIdHash": USER,
        })
    }

    fn native(&self, last_refresh_ms: i64, expires_ms: i64) -> Value {
        json!({
            "profile": "primary", "exists": true, "sha256": self.sha,
            "leafSha256": self.leaf, "accountIdHash": ACCOUNT, "userIdHash": USER,
            "hasRefreshToken": true, "authMode": "chatgpt",
            "lastRefreshMs": last_refresh_ms, "accessExpiresMs": expires_ms,
        })
    }

    fn consumer(&self, owner: ExecutionTarget) -> Value {
        json!({
            "profile": "primary", "exists": true, "sha256": self.leaf,
            "leafSha256": self.leaf, "accountIdHash": ACCOUNT, "userIdHash": USER,
            "hasRefreshToken": false, "authMode": "chatgptAuthTokens",
            "accessExpiresMs": START + DAY, "accessOwner": self.binding(owner),
        })
    }

    fn validate(&self, target: ExecutionTarget, external: bool, valid: bool) -> ValidationReply {
        ValidationReply {
            target,
            profile: ProfileId::Primary,
            sha: if external {
                self.leaf.clone()
            } else {
                self.sha.clone()
            },
            valid,
        }
    }
}

fn handover_initial(successor: &Generation) -> (Sidecars, String) {
    let mut state = fresh_state(START);
    state.pins.insert("primary".to_owned(), ACCOUNT.to_owned());
    state
        .refresh_attempts
        .insert("vps:primary".to_owned(), START - 60_000);
    state
        .refresh_attempts
        .insert("mac:primary".to_owned(), START - 30_000);
    let issue = format!("vps:{ACCOUNT}");
    state
        .credential_alerts
        .insert(issue.clone(), START - 60_000);
    // A stale persisted consumer entry must yield to observed native ownership.
    state.access_owners = serde_json::from_value(json!({
        "vps:primary": successor.binding(MAC),
    }))
    .unwrap();
    (Sidecars::from_state(state), issue)
}

async fn owner_handover(replies: &ProbeReplies) -> Value {
    let old = Generation::new("former owner");
    let successor = Generation::new("successor");
    let (initial, issue) = handover_initial(&successor);

    // Each cycle supplies only one primary observation, since this Rust
    // revision emits credential events in HashMap iteration order.
    let mut failed = Step::healthy(0, replies);
    failed.vps = replies.vps(
        replies.active_gateway.clone(),
        vec![old.native(START - 3 * DAY, START - 1)],
    );
    failed.validations.push(old.validate(VPS, false, false));
    let mut donor = Step::healthy(CADENCE, replies);
    donor.mac = replies.mac(vec![successor.native(START - 60_000, START + DAY)]);
    donor.validations.push(successor.validate(MAC, false, true));
    let mut verified = Step::healthy(2 * CADENCE, replies);
    verified.vps = replies.vps(
        replies.active_gateway.clone(),
        vec![successor.consumer(MAC)],
    );
    verified
        .validations
        .push(successor.validate(VPS, true, true));
    let mut readback = Step::healthy(3 * CADENCE, replies);
    readback.vps = verified.vps.clone();
    let mut donor_cooldown = Step::healthy(4 * CADENCE, replies);
    donor_cooldown.mac = donor.mac.clone();
    let record = capture(
        initial,
        vec![failed, donor, verified, readback, donor_cooldown],
    )
    .await;
    no_effects(&record);
    assert!(events(&record, 0)
        .iter()
        .any(|event| event["action"] == "needs_login" && event["host"] == "vps"));
    assert!(has_event(&record, 0, "credential-alert", "cooldown"));
    assert!(state_after(&record, 0)["accessOwners"]
        .get("vps:primary")
        .is_none());
    assert!(has_event(&record, 1, "validate", "asked"));
    assert!(has_event(&record, 2, "validate", "asked"));
    assert_eq!(
        state_after(&record, 2)["accessOwners"]["vps:primary"],
        successor.binding(MAC)
    );
    assert!(state_after(&record, 2)["credentialAlerts"]
        .get(&issue)
        .is_none());
    assert_eq!(
        cycle(&record, 2)["rust"]["sidecars"]["ledger"]["deliveredAt"]
            [format!("credential:{issue}")],
        START - 60_000
    );
    assert!(has_event(&record, 3, "validate", "cached"));
    assert!(has_event(&record, 4, "validate", "cached"));
    assert_eq!(
        state_after(&record, 4)["refreshAttempts"],
        record["initial"]["state"]["refreshAttempts"]
    );
    record
}

async fn handover_tripwire(replies: &ProbeReplies) -> Value {
    let old = Generation::new("former owner");
    let successor = Generation::new("successor");
    let mut step = Step::healthy(0, replies);
    step.vps = replies.vps(
        replies.active_gateway.clone(),
        vec![old.native(START - 3 * DAY, START - 1)],
    );
    step.mac = replies.mac(vec![successor.native(START - 60_000, START + DAY)]);
    step.validations.extend([
        old.validate(VPS, false, false),
        successor.validate(MAC, false, true),
    ]);
    step.effect = Some(ExpectedEffect {
        target: Some(MAC),
        verb: "export",
        profile: Some(ProfileId::Primary),
    });
    let record = capture(handover_initial(&successor).0, vec![step]).await;
    assert!(has_event(&record, 0, "shared-access", "deferred"));
    assert_eq!(effects(&record, 0).len(), 1);
    record
}

fn gateway_down(active: bool) -> Value {
    json!({
        "status": "unavailable", "applicable": true, "reachable": false,
        "listener": if active { "ok" } else { "absent" },
        "health": if active { Some(503) } else { None },
        "unitState": if active { "active" } else { "inactive" },
        "recoveryEligible": false,
    })
}

async fn gateway_maintenance(replies: &ProbeReplies) -> Value {
    let mut state = fresh_state(START);
    state.hosts.vps.gateway_outage_since_ms = Some(START - 2 * CADENCE);
    state.hosts.vps.gateway_outage_alerted = Some(false);
    state.hosts.vps.gateway_unhealthy_cycles = 2;
    state.hosts.vps.gateway_ensure_attempt_ms = Some(START - CADENCE);
    state.hosts.vps.gateway_restart_attempt_ms = Some(START - 6 * CADENCE);
    state.hosts.vps.gateway_ensure_pending = Some("started".to_owned());
    state.hosts.vps.gateway_ensure_detail = Some("synthetic prior start".to_owned());
    state.hosts.vps.gateway_unit_state = Some("inactive".to_owned());
    let mut initial = Sidecars::from_state(state);
    initial.ledger = ledger(&["fault:vps:gateway-ensure", "fault:vps:gateway"]);
    let mut listener = replies.active_gateway.clone();
    listener.as_object_mut().unwrap().remove("health");
    let mut verified_inactive = replies.active_gateway.clone();
    verified_inactive["unitState"] = json!("inactive");
    let observations = [
        listener,
        replies.active_gateway.clone(),
        verified_inactive,
        gateway_down(false),
        gateway_down(false),
        replies.active_gateway.clone(),
        gateway_down(true),
        gateway_down(true),
        gateway_down(true),
        replies.active_gateway.clone(),
    ];
    let steps = observations
        .into_iter()
        .enumerate()
        .map(|(index, observation)| {
            let mut step = Step::healthy(i64::try_from(index).unwrap() * CADENCE, replies);
            step.vps = replies.vps(observation, Vec::new());
            step
        })
        .collect();
    let record = capture(initial, steps).await;
    no_effects(&record);
    let vps_at = |index| &state_after(&record, index)["hosts"]["vps"];
    assert!(has_event(
        &record,
        0,
        "gateway-ensure-alert",
        "health-unknown"
    ));
    assert_eq!(vps_at(0)["gatewayEnsurePending"], "started");
    assert!(has_event(&record, 1, "gateway-ensure-alert", "cooldown"));
    assert!(vps_at(1).get("gatewayEnsurePending").is_none());
    assert!(has_event(&record, 2, "gateway-ensure", "inactive"));
    assert!(has_event(&record, 3, "gateway-outage", "grace"));
    assert!(has_event(&record, 4, "gateway-outage-alert", "cooldown"));
    assert_eq!(vps_at(4)["gatewayUnhealthyCycles"], 2);
    assert_eq!(vps_at(4)["gatewayEnsureAttemptMs"], START - CADENCE);
    assert!(has_event(&record, 5, "gateway-outage", "recovered"));
    assert_eq!(vps_at(8)["gatewayUnhealthyCycles"], 3);
    assert_eq!(vps_at(8)["gatewayRestartAttemptMs"], START - 6 * CADENCE);
    assert!(has_event(&record, 9, "gateway-outage", "recovered"));
    record
}

async fn gateway_tripwire(replies: &ProbeReplies, active: bool) -> Value {
    let mut state = fresh_state(START);
    state.hosts.vps.gateway_outage_since_ms = Some(START - 2 * CADENCE);
    state.hosts.vps.gateway_outage_alerted = Some(true);
    state.hosts.vps.gateway_unhealthy_cycles = if active { 2 } else { 1 };
    state.hosts.vps.gateway_unit_state =
        Some(if active { "active" } else { "inactive" }.to_owned());
    let mut initial = Sidecars::from_state(state);
    initial.ledger = ledger(&["fault:vps:gateway-restart"]);
    let mut step = Step::healthy(0, replies);
    step.vps = replies.vps(gateway_down(active), Vec::new());
    let verb = if active {
        "gateway-restart"
    } else {
        "gateway-ensure"
    };
    step.effect = Some(ExpectedEffect {
        target: Some(VPS),
        verb,
        profile: None,
    });
    let record = capture(initial, vec![step]).await;
    let reservation = if active {
        "gatewayRestartAttemptMs"
    } else {
        "gatewayEnsureAttemptMs"
    };
    assert!(
        state_after(&record, 0)["hosts"]["vps"][reservation]
            .as_i64()
            .unwrap()
            >= START
    );
    assert!(has_event(&record, 0, verb, "helper-error"));
    assert_eq!(effects(&record, 0).len(), 1);
    record
}

async fn notify_tripwire(replies: &ProbeReplies) -> Value {
    let mut state = fresh_state(START);
    state.hosts.vps.last_check_ms = Some(START - CADENCE);
    state.hosts.vps.last_status = "unreachable".to_owned();
    state.hosts.vps.consecutive_unobservable_failures = 1;
    state.hosts.vps.consecutive_failures = 1;
    let mut step = Step::healthy(0, replies);
    step.vps = Err(RuntimeError::Transport);
    step.effect = Some(ExpectedEffect {
        target: None,
        verb: "notify",
        profile: None,
    });
    let record = capture(Sidecars::from_state(state), vec![step]).await;
    assert_eq!(
        state_after(&record, 0)["hosts"]["vps"]["consecutiveUnobservableFailures"],
        2
    );
    assert!(has_event(&record, 0, "host-unobservable-alert", "failed"));
    assert_eq!(effects(&record, 0).len(), 1);
    record
}

async fn decision_tripwire(replies: &ProbeReplies) -> Value {
    let mut state = fresh_state(START);
    state.hosts.vps.last_check_ms = Some(START - CADENCE);
    state.hosts.vps.last_status = "ok".to_owned();
    state.hosts.vps.relay = Some("errored".to_owned());
    state.hosts.vps.consecutive_relay_errored = 1;
    let mut step = Step::healthy(0, replies);
    let mut cycle = replies.cycle.clone();
    cycle["gateway"] = replies.active_gateway.clone();
    cycle["report"]["remoteControl"]["status"] = json!("errored");
    step.vps = Ok(helper_process(cycle));
    step.effect = Some(ExpectedEffect {
        target: Some(VPS),
        verb: "system-one",
        profile: None,
    });
    let record = capture(Sidecars::from_state(state), vec![step]).await;
    let attempt = &state_after(&record, 0)["repairAttempts"]["vps:relay-errored"];
    assert_eq!(attempt["outcome"], "deferred");
    assert_eq!(attempt["consecutiveDecisionFailures"], 1);
    assert!(has_event(&record, 0, "gateway-decision-alert", "pending"));
    assert_eq!(effects(&record, 0).len(), 1);
    record
}

async fn clock_and_lock(replies: &ProbeReplies) -> Value {
    let steps = [0, 60_000, 120_000]
        .into_iter()
        .map(|offset| {
            let mut step = Step::healthy(offset, replies);
            step.busy = offset == 60_000;
            step
        })
        .collect();
    let record = capture(Sidecars::from_state(fresh_state(START)), steps).await;
    no_effects(&record);
    assert!(has_event(&record, 1, "cycle", "lock-held"));
    assert!(has_event(&record, 2, "cycle", "no-due-host"));
    record
}

async fn record_fixtures() {
    let replies = ProbeReplies::new();
    let lock = clock_and_lock(&replies).await;
    let mut negative = lock.clone();
    let next_due_ms =
        &mut negative["cycles"][0]["rust"]["sidecars"]["state"]["hosts"]["vps"]["nextDueMs"];
    *next_due_ms = json!(next_due_ms.as_i64().unwrap() + 1);
    for (name, record) in [
        ("healthy-24.json", healthy_sequence(&replies).await),
        ("owner-handover.json", owner_handover(&replies).await),
        (
            "handover-export-tripwire.json",
            handover_tripwire(&replies).await,
        ),
        (
            "gateway-maintenance.json",
            gateway_maintenance(&replies).await,
        ),
        (
            "gateway-ensure-tripwire.json",
            gateway_tripwire(&replies, false).await,
        ),
        (
            "gateway-restart-tripwire.json",
            gateway_tripwire(&replies, true).await,
        ),
        ("notify-tripwire.json", notify_tripwire(&replies).await),
        ("decision-tripwire.json", decision_tripwire(&replies).await),
        ("clock-and-lock.json", lock),
        ("negative-control.json", negative),
    ] {
        write_new(Path::new(name), &record, MAX_RECORD_BYTES);
    }
}

#[test]
#[ignore = "standalone fixture recorder"]
fn record_shadow_fixtures() {
    // Deliberately leave the Tokio I/O and time drivers disabled.
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(record_fixtures());
}
