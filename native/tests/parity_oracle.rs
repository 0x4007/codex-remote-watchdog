//! Standalone fixture adapter for the production Rust cycle entry point.

use serde::de::{value::MapAccessDeserializer, DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Map, Value};
use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::marker::PhantomData;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;
use watchdog_native::controller::{run_cycle, CycleSummary};
use watchdog_native::host::{ExecutionTarget, HostId, ProfileId};
use watchdog_native::process::ProcessOutput;
use watchdog_native::rpc::RpcSession;
use watchdog_native::runtime::{
    Clock, FixedOperation, HelperRun, HttpReply, NetworkRequest, RuntimeError, RuntimePort,
    SafeHeader, VersionReadKind,
};
use watchdog_native::state::{watchdog_paths, FileStateStore};
use watchdog_native::verb::HelperInvocation;

const MAX_FIXTURE_BYTES: u64 = 8 * 1024;
const MAX_STATE_BYTES: u64 = 32 * 1024;
const MAX_TRACE_BYTES: usize = 1024 * 1024;
const MAX_CYCLES: usize = 12;
const MAX_CALLS: usize = 32;

// Restrict Serde's struct decoding to objects and keep its duplicate-field checks.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a fixture object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sequence {
    version: u32,
    cycles: Vec<Object<Step>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Step {
    at_ms: i64,
    observations: Object<Observations>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Observations {
    #[serde(default, deserialize_with = "present")]
    release: Option<Stable>,
    #[serde(default, deserialize_with = "present")]
    vps_cycle: Option<HostObservation>,
    #[serde(default, deserialize_with = "present")]
    mac_cycle: Option<HostObservation>,
    #[serde(default, deserialize_with = "present")]
    cli_version: Option<Stable>,
    #[serde(default, deserialize_with = "present")]
    pi_inspect: Option<Inspect>,
    #[serde(default, deserialize_with = "present")]
    notify: Option<Notify>,
}

impl Observations {
    fn is_empty(&self) -> bool {
        self.release.is_none()
            && self.vps_cycle.is_none()
            && self.mac_cycle.is_none()
            && self.cli_version.is_none()
            && self.pi_inspect.is_none()
            && self.notify.is_none()
    }
}

// An omitted key represents a missing observation. An explicit null is invalid.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum HostObservation {
    Healthy,
    GatewayActive,
    Unreachable,
    Timeout,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Stable {
    Stable,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Inspect {
    Empty,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Notify {
    Accepted,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Wire {
    cycle: Map<String, Value>,
    active_gateway: Map<String, Value>,
}

struct Replies {
    healthy: Vec<u8>,
    gateway_active: Vec<u8>,
}

impl Replies {
    fn from_wire(wire: Wire) -> Result<Self, serde_json::Error> {
        let mut cycle = wire.cycle;
        let healthy = serde_json::to_vec(&cycle)?;
        cycle.insert("gateway".to_owned(), Value::Object(wire.active_gateway));
        Ok(Self {
            healthy,
            gateway_active: serde_json::to_vec(&cycle)?,
        })
    }
}

struct FixtureClock(i64);

impl Clock for FixtureClock {
    fn wall_ms(&self) -> i64 {
        self.0
    }

    fn monotonic_ms(&self) -> u64 {
        self.0 as u64
    }
}

struct Recorder<'a> {
    replies: &'a Replies,
    observations: Observations,
    calls: Vec<Value>,
    missing: bool,
    unsupported: bool,
}

impl<'a> Recorder<'a> {
    fn new(replies: &'a Replies, observations: Observations) -> Self {
        Self {
            replies,
            observations,
            calls: Vec::new(),
            missing: false,
            unsupported: false,
        }
    }

    fn complete(&self) -> bool {
        !self.missing && !self.unsupported && self.observations.is_empty()
    }

    fn record(&mut self, call: Value) {
        if self.calls.len() == MAX_CALLS {
            self.unsupported = true;
        } else {
            self.calls.push(call);
        }
    }

    fn observed<T>(&mut self, call: Value, observation: Option<T>) -> Result<T, RuntimeError> {
        self.record(call);
        if self.unsupported {
            return Err(RuntimeError::Denied);
        }
        if observation.is_none() {
            self.missing = true;
        }
        observation.ok_or(RuntimeError::Denied)
    }

    fn unsupported<T>(&mut self, call: Value) -> Result<T, RuntimeError> {
        self.record(call);
        self.unsupported = true;
        Err(RuntimeError::Denied)
    }
}

impl RuntimePort for Recorder<'_> {
    async fn run_helper(
        &mut self,
        target: ExecutionTarget,
        invocation: HelperInvocation,
        stdin: Option<Vec<u8>>,
        deadline: Duration,
    ) -> Result<HelperRun, RuntimeError> {
        let deadline_ms = deadline.as_millis();
        let stdout = match (target, &invocation, stdin.is_none()) {
            (ExecutionTarget::Remote(host), HelperInvocation::Cycle, true) => {
                let (op, observation) = match host {
                    HostId::Vps => ("vps-cycle", self.observations.vps_cycle.take()),
                    HostId::Mac => ("mac-cycle", self.observations.mac_cycle.take()),
                };
                match self.observed(json!({"op": op, "deadlineMs": deadline_ms}), observation)? {
                    HostObservation::Healthy => &self.replies.healthy,
                    HostObservation::GatewayActive => &self.replies.gateway_active,
                    HostObservation::Unreachable => return Err(RuntimeError::Transport),
                    HostObservation::Timeout => return Err(RuntimeError::Deadline),
                }
                .clone()
            }
            (ExecutionTarget::LocalPi, HelperInvocation::Inspect, true) => {
                let observation = self.observations.pi_inspect.take();
                let Inspect::Empty = self.observed(
                    json!({"op": "pi-inspect", "deadlineMs": deadline_ms}),
                    observation,
                )?;
                br#"{"op":"inspect","ok":true,"profiles":[]}"#.to_vec()
            }
            _ => {
                return self.unsupported(json!({
                    "op": "unsupported-helper",
                    "target": target.as_str(),
                    "verb": invocation.verb().as_str(),
                    "deadlineMs": deadline_ms,
                    "hasInput": stdin.is_some()
                }));
            }
        };
        Ok(HelperRun {
            process: process_output(stdout),
            envelope: None,
        })
    }

    async fn network(&mut self, request: NetworkRequest) -> Result<HttpReply, RuntimeError> {
        match request {
            NetworkRequest::LatestStableRelease => {
                let observation = self.observations.release.take();
                let Stable::Stable = self.observed(json!({"op": "release"}), observation)?;
                Ok(HttpReply {
                    status: 302,
                    body: br#"{"tag_name":"rust-v0.163.0","name":"0.163.0","prerelease":false,"draft":false}"#.to_vec(),
                    headers: [(
                        SafeHeader::Location,
                        "https://github.com/openai/codex/releases/tag/0.163.0".to_owned(),
                    )]
                    .into(),
                    truncated: false,
                })
            }
            NetworkRequest::Notify { request } => {
                let observation = self.observations.notify.take();
                let Notify::Accepted = self.observed(
                    json!({
                        "op": "notify",
                        "issueKey": request.issue_key,
                        "title": request.title,
                        "message": request.message,
                        "priority": request.priority,
                        "tags": request.tags,
                    }),
                    observation,
                )?;
                Ok(HttpReply {
                    status: 200,
                    body: Vec::new(),
                    headers: Default::default(),
                    truncated: false,
                })
            }
            NetworkRequest::SystemOne { .. } => self.unsupported(json!({"op": "system-one"})),
            NetworkRequest::GatewayRead { .. } => self.unsupported(json!({"op": "gateway-read"})),
            NetworkRequest::Usage { .. } => self.unsupported(json!({"op": "usage"})),
            NetworkRequest::UsageCandidate { .. } => {
                self.unsupported(json!({"op": "usage-candidate"}))
            }
        }
    }

    async fn rpc(&mut self, profile: ProfileId) -> Result<RpcSession, RuntimeError> {
        self.unsupported(json!({"op": "rpc", "profile": profile}))
    }

    async fn socket_state(&mut self, profile: ProfileId) -> Result<bool, RuntimeError> {
        self.unsupported(json!({"op": "socket-state", "profile": profile}))
    }

    async fn fixed_operation(
        &mut self,
        operation: FixedOperation,
    ) -> Result<ProcessOutput, RuntimeError> {
        if !matches!(
            operation,
            FixedOperation::VersionRead {
                kind: VersionReadKind::Cli
            }
        ) {
            return self.unsupported(json!({"op": "unsupported-fixed-operation"}));
        }
        let observation = self.observations.cli_version.take();
        let Stable::Stable = self.observed(json!({"op": "cli-version"}), observation)?;
        Ok(process_output(b"codex-cli 0.163.0\n".to_vec()))
    }
}

fn process_output(stdout: Vec<u8>) -> ProcessOutput {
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

fn read_json<T: DeserializeOwned>(path: &Path, limit: u64) -> io::Result<T> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    serde_json::from_slice(&bytes).map_err(|_| io::ErrorKind::InvalidData.into())
}

fn read_optional_state(path: &Path) -> Result<Value, &'static str> {
    match read_json(path, MAX_STATE_BYTES) {
        Ok(object) => Ok(Value::Object(object)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Value::Null),
        Err(_) => Err("state-read"),
    }
}

fn summary_json(summary: CycleSummary) -> Value {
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
        "events": summary.events
    })
}

async fn replay() -> Result<(), &'static str> {
    let Object(sequence): Object<Sequence> =
        read_json(Path::new("sequence.json"), MAX_FIXTURE_BYTES).map_err(|_| "fixture-invalid")?;
    if sequence.version != 1
        || !(1..=MAX_CYCLES).contains(&sequence.cycles.len())
        || sequence
            .cycles
            .iter()
            .any(|Object(step)| !(1_800_000_000_000..=1_800_100_000_000).contains(&step.at_ms))
        || sequence
            .cycles
            .windows(2)
            .any(|pair| pair[0].0.at_ms >= pair[1].0.at_ms)
    {
        return Err("fixture-invalid");
    }
    let Object(wire): Object<Wire> =
        read_json(Path::new("wire.json"), MAX_FIXTURE_BYTES).map_err(|_| "wire-invalid")?;
    if !wire.cycle.contains_key("gateway") {
        return Err("wire-invalid");
    }
    let replies = Replies::from_wire(wire).map_err(|_| "wire-invalid")?;

    let scratch = tempfile::tempdir_in(".").map_err(|_| "state-root")?;
    let store = FileStateStore {
        paths: watchdog_paths(scratch.path()),
    };
    let mut cycles = Vec::new();
    let mut unsupported = false;
    for Object(step) in sequence.cycles {
        let mut runtime = Recorder::new(&replies, step.observations.0);
        let result = run_cycle(&store, &mut runtime, &FixtureClock(step.at_ms)).await;
        unsupported = runtime.unsupported;
        let summary = result.map_err(|_| {
            if unsupported {
                "unsupported-effect"
            } else {
                "cycle-error"
            }
        })?;
        let complete = runtime.complete();
        let state: Map<String, Value> =
            read_json(&store.paths.state_file, MAX_STATE_BYTES).map_err(|_| "state-read")?;
        cycles.push(json!({
            "complete": complete,
            "calls": runtime.calls,
            "summary": summary_json(summary),
            "state": state,
            "ledger": read_optional_state(&store.paths.root.join("notification-cooldowns.json"))?,
            "validation": read_optional_state(&store.paths.root.join("validation.json"))?
        }));
        if !complete {
            break;
        }
    }

    let bytes = serde_json::to_vec(&json!({"version": 1, "cycles": cycles}))
        .map_err(|_| "trace-invalid")?;
    if bytes.len() > MAX_TRACE_BYTES {
        return Err("trace-limit");
    }
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open("trace.json")
        .and_then(|mut file| file.write_all(&bytes))
        .map_err(|_| "trace-write")?;
    if unsupported {
        return Err("unsupported-effect");
    }
    Ok(())
}

#[test]
#[ignore = "standalone parity runner"]
fn replay_cycle_sequence() -> Result<(), &'static str> {
    // The fixture futures need an executor only. Leave Tokio I/O and time disabled.
    tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|_| "runtime-failed")?
        .block_on(replay())
}
