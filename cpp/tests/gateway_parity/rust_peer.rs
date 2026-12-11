//! Test adapter for the pinned Rust controller and helper. Only the ports are fake.

use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;
use watchdog_native::controller::{run_cycle, CycleSummary};
use watchdog_native::helper::{host_gateway_evaluation, run_scope, HelperRequest, HelperScope};
use watchdog_native::host::{ExecutionTarget, HostId, ProfileId};
use watchdog_native::process::ProcessOutput;
use watchdog_native::rpc::RpcSession;
use watchdog_native::runtime::{
    Clock, FixedOperation, GatewayReadKind, HelperRun, HttpReply, NetworkRequest, RuntimeError,
    RuntimePort, VersionReadKind,
};
use watchdog_native::state::{watchdog_paths, FileStateStore, HostState};
use watchdog_native::verb::{verb_needs, HelperInvocation};

struct FixtureClock(i64);

impl Clock for FixtureClock {
    fn wall_ms(&self) -> i64 {
        self.0
    }

    fn monotonic_ms(&self) -> u64 {
        0
    }
}

fn output(code: i32, stdout: Vec<u8>) -> ProcessOutput {
    ProcessOutput {
        code: Some(code),
        stdout,
        stderr: Vec::new(),
        timed_out: false,
        stdout_truncated: false,
        stderr_truncated: false,
        duration_ms: 0,
    }
}

fn run_from(json: &Value) -> HelperRun {
    HelperRun::from_process(output(0, serde_json::to_vec(json).unwrap()))
}

fn reservation(host: &HostState) -> Value {
    json!({
        "start": host.gateway_ensure_attempt_ms,
        "restart": host.gateway_restart_attempt_ms,
        "pending": host.gateway_ensure_pending,
        "detail": host.gateway_ensure_detail,
        "cycles": host.gateway_unhealthy_cycles,
        "unit": host.gateway_unit_state,
        "since": host.gateway_outage_since_ms,
        "alerted": host.gateway_outage_alerted,
    })
}

fn project_gateway(evaluation: &Value) -> Value {
    json!({
        "status": evaluation["status"],
        "listener": evaluation["listener"],
        "health": evaluation["health"],
        "unitState": evaluation["unitState"],
    })
}

fn decisions(summary: &CycleSummary) -> Vec<Value> {
    summary
        .events
        .iter()
        .filter(|event| {
            event.action.starts_with("gateway-ensure")
                || event.action.starts_with("gateway-restart")
                || event.action.starts_with("gateway-outage")
        })
        .map(|event| serde_json::to_value(event).unwrap())
        .collect()
}

struct FakeTransport<'a> {
    fixtures: &'a Value,
    cycle: &'a Value,
    store: &'a FileStateStore,
    home: &'a Path,
    clock: &'a FixtureClock,
    alerts: Vec<Value>,
    effects: Vec<String>,
    observation: Value,
    host: &'static str,
    queue_name: String,
    next: usize,
}

impl FakeTransport<'_> {
    fn arm(&mut self, host: &'static str, queue_name: String) {
        assert!(
            self.cycle[&queue_name].is_array(),
            "unexpected helper execution"
        );
        self.host = host;
        self.queue_name = queue_name;
        self.next = 0;
    }

    fn disarm(&mut self) {
        assert_eq!(
            self.next,
            self.cycle[&self.queue_name].as_array().unwrap().len(),
            "missing typed fixed operation",
        );
        self.queue_name.clear();
    }
}

impl RuntimePort for FakeTransport<'_> {
    async fn run_helper(
        &mut self,
        target: ExecutionTarget,
        invocation: HelperInvocation,
        stdin: Option<Vec<u8>>,
        _deadline: Duration,
    ) -> Result<HelperRun, RuntimeError> {
        assert!(stdin.is_none(), "unexpected helper stdin");
        let host = match target {
            ExecutionTarget::Remote(host) => host,
            ExecutionTarget::LocalPi if invocation == HelperInvocation::Inspect => {
                return Ok(run_from(
                    &json!({"op": "inspect", "ok": true, "profiles": []}),
                ));
            }
            ExecutionTarget::LocalPi => panic!("unexpected local invocation"),
        };
        let scope = HelperScope::fixture(
            target,
            self.home,
            invocation.clone(),
            verb_needs(invocation.verb()).iter().copied(),
        );
        let name = host.as_str();
        if invocation == HelperInvocation::Cycle {
            let mut envelope = self.cycle["cycleEnvelope"].clone();
            envelope["host"] = json!(name);
            let mut gateway = self.cycle["gateway"][name].clone();
            if host == HostId::Vps && !self.cycle["vpsObservation"].is_null() {
                self.arm(name, "vpsObservation".to_owned());
                gateway =
                    serde_json::to_value(host_gateway_evaluation(&scope, self).await).unwrap();
                self.observation = project_gateway(&gateway);
                assert_eq!(
                    self.observation,
                    project_gateway(&self.cycle["gateway"][name])
                );
                self.disarm();
            }
            envelope["gateway"] = gateway;
            return Ok(run_from(&envelope));
        }

        let persisted = self.store.load(self.clock.0).unwrap();
        let state = match host {
            HostId::Vps => persisted.hosts.vps,
            HostId::Mac => persisted.hosts.mac,
        };
        let timestamp = match invocation {
            HelperInvocation::GatewayEnsure => state.gateway_ensure_attempt_ms,
            HelperInvocation::GatewayRestart => state.gateway_restart_attempt_ms,
            _ => panic!("unexpected helper invocation: {invocation:?}"),
        };
        assert_eq!(
            timestamp,
            Some(self.clock.0),
            "helper ran before the durable reservation"
        );
        self.arm(name, format!("{name}Fixed"));
        let request = HelperRequest::new(invocation, None).unwrap();
        let envelope = Box::pin(run_scope(&scope, request, self, self.clock))
            .await
            .unwrap();
        self.disarm();
        Ok(run_from(&serde_json::to_value(envelope).unwrap()))
    }

    async fn network(&mut self, request: NetworkRequest) -> Result<HttpReply, RuntimeError> {
        let status = match request {
            NetworkRequest::GatewayRead {
                kind: GatewayReadKind::AuthStatus,
            } if self.queue_name == "vpsObservation" => 401,
            NetworkRequest::GatewayRead {
                kind: GatewayReadKind::Health,
            } if self.queue_name == "vpsObservation" => 200,
            NetworkRequest::Notify { request } => {
                self.alerts.push(serde_json::to_value(request).unwrap());
                200
            }
            NetworkRequest::LatestStableRelease => return Err(RuntimeError::Denied),
            _ => panic!("unexpected network request"),
        };
        Ok(HttpReply {
            status,
            body: Vec::new(),
            headers: Default::default(),
            truncated: false,
        })
    }

    async fn rpc(&mut self, _profile: ProfileId) -> Result<RpcSession, RuntimeError> {
        panic!("unexpected RPC request");
    }

    async fn fixed_operation(
        &mut self,
        operation: FixedOperation,
    ) -> Result<ProcessOutput, RuntimeError> {
        let label = match operation {
            FixedOperation::VersionRead {
                kind: VersionReadKind::Cli,
            } if self.queue_name.is_empty() => {
                return Err(RuntimeError::Denied);
            }
            FixedOperation::GatewayUnitRead => "unit",
            FixedOperation::GatewayJobRead => "job",
            FixedOperation::GatewayListenerRead => "listener",
            FixedOperation::GatewayEnsureStart => "start",
            FixedOperation::GatewayRestart => "restart",
            _ => panic!("unexpected typed fixed operation"),
        };
        let operation = &self.cycle[&self.queue_name][self.next];
        self.next += 1;
        assert_eq!(operation[0], label, "typed fixed operation out of order");
        if matches!(label, "start" | "restart") {
            self.effects.push(format!("{}:{label}", self.host));
        }
        let result = &self.fixtures[operation[1].as_str().unwrap()];
        Ok(output(
            result[0].as_i64().unwrap().try_into().unwrap(),
            result[1].as_str().unwrap().as_bytes().to_vec(),
        ))
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let script: Value = serde_json::from_str(&input)?;
    let home = std::env::current_dir()?.join("fixture-home");
    fs::create_dir(&home)?;
    let home = home.as_path();
    let start = script["startMs"].as_i64().unwrap();
    let store = FileStateStore {
        paths: watchdog_paths(home),
    };
    fs::create_dir_all(&store.paths.root)?;
    fs::write(
        &store.paths.state_file,
        serde_json::to_vec(&script["legacy"])?,
    )?;
    let legacy = store.load(start)?;
    store.save(&legacy)?;
    assert_eq!(
        store.load(start)?,
        legacy,
        "schema-1 state did not round-trip"
    );
    assert_eq!(legacy.version, 1);
    assert_eq!(legacy.hosts.vps.extra["fixtureLegacyField"], true);
    assert_eq!(legacy.hosts.vps.gateway_unhealthy_cycles, 0);
    assert_eq!(legacy.hosts.vps.gateway_ensure_attempt_ms, None);

    let mut traces = Vec::new();
    for cycle in script["cycles"].as_array().unwrap() {
        let clock = FixtureClock(start + 1000 * cycle["seconds"].as_i64().unwrap());
        let mut transport = FakeTransport {
            fixtures: &script["states"],
            cycle,
            store: &store,
            home,
            clock: &clock,
            alerts: Vec::new(),
            effects: Vec::new(),
            observation: Value::Null,
            host: "",
            queue_name: String::new(),
            next: 0,
        };
        let summary = run_cycle(&store, &mut transport, &clock).await?;
        assert_eq!(
            summary.hosts_checked.len(),
            2,
            "controller did not check both hosts"
        );
        let persisted = store.load(clock.0)?;
        traces.push(json!({
            "name": cycle["name"],
            "decisions": decisions(&summary),
            "effects": transport.effects,
            "alerts": transport.alerts,
            "suppressed": summary.notifications_suppressed,
            "vpsObservation": transport.observation,
            "vps": reservation(&persisted.hosts.vps),
            "mac": reservation(&persisted.hosts.mac),
        }));
    }
    println!("{}", json!({"legacyRoundTrip": true, "cycles": traces}));
    Ok(())
}
