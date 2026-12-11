//! Private worker/supervisor wire vocabulary.

use crate::host::{ExecutionTarget, HostId};
use crate::notifications::NotifyPriority;
use crate::process::ProcessOutput;
use crate::router::RepairStateFacts;
use crate::runtime::{HttpReply, RuntimeError, SafeHeader, MAX_NETWORK_BODY_BYTES};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum TargetWire {
    Vps,
    Mac,
    Pi,
}

impl From<ExecutionTarget> for TargetWire {
    fn from(target: ExecutionTarget) -> Self {
        match target {
            ExecutionTarget::Remote(HostId::Vps) => Self::Vps,
            ExecutionTarget::Remote(HostId::Mac) => Self::Mac,
            ExecutionTarget::LocalPi => Self::Pi,
        }
    }
}

impl From<TargetWire> for ExecutionTarget {
    fn from(target: TargetWire) -> Self {
        match target {
            TargetWire::Vps => Self::Remote(HostId::Vps),
            TargetWire::Mac => Self::Remote(HostId::Mac),
            TargetWire::Pi => Self::LocalPi,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FactsWire {
    host: String,
    reason: String,
    relay_status: Option<String>,
    daemon_credential_stale: Option<bool>,
    app_server_version: Option<String>,
    codex_version: Option<String>,
    daemon_log_tail: Option<String>,
    pool_state: Option<String>,
    recovery_attempts: u64,
}

impl From<&RepairStateFacts> for FactsWire {
    fn from(facts: &RepairStateFacts) -> Self {
        Self {
            host: facts.host.clone(),
            reason: facts.reason.clone(),
            relay_status: facts.relay_status.clone(),
            daemon_credential_stale: facts.daemon_credential_stale,
            app_server_version: facts.app_server_version.clone(),
            codex_version: facts.codex_version.clone(),
            daemon_log_tail: facts.daemon_log_tail.clone(),
            pool_state: facts.pool_state.clone(),
            recovery_attempts: facts.recovery_attempts,
        }
    }
}

impl From<FactsWire> for RepairStateFacts {
    fn from(facts: FactsWire) -> Self {
        Self {
            host: facts.host,
            reason: facts.reason,
            relay_status: facts.relay_status,
            daemon_credential_stale: facts.daemon_credential_stale,
            app_server_version: facts.app_server_version,
            codex_version: facts.codex_version,
            daemon_log_tail: facts.daemon_log_tail,
            pool_state: facts.pool_state,
            recovery_attempts: facts.recovery_attempts,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum BrokerRequest {
    Bootstrap {
        nonce: String,
    },
    RunHelper {
        target: TargetWire,
        args: Vec<String>,
        stdin: Option<Vec<u8>>,
        deadline_ms: u64,
    },
    NetworkUsage {
        profile: String,
        access_token: String,
        expected_sha256: String,
    },
    NetworkUsageCandidate {
        profile: String,
        envelope: crate::credentials::AccessEnvelope,
    },
    NetworkRelease,
    NetworkSystemOne {
        facts: FactsWire,
    },
    NetworkNotify {
        issue_key: String,
        title: String,
        message: String,
        priority: NotifyPriority,
        tags: Vec<String>,
    },
    NetworkGatewayRead {
        kind: String,
    },
    Rpc {
        profile: String,
    },
    SocketState {
        profile: String,
    },
    FixedVersion {
        managed: bool,
    },
    FixedNativeOwner {
        start: bool,
        profile: String,
    },
    FixedNativeRemote {
        mode: String,
        profile: String,
    },
    FixedCodexUpdate,
    FixedDaemonLauncher {
        action: String,
    },
    FixedGatewayListenerRead,
    FixedGatewayJobRead,
    FixedGatewayUnitRead,
    FixedGatewayEnsureStart,
    FixedGatewayRestart,
    FixedBoundSocketRead {
        daemon_pid: u32,
    },
    FixedPublishBoundSocket {
        daemon_pid: u32,
        socket: String,
    },
    FixedClearStalePrimarySocket,
    FixedMacGatewayDefinitionReload,
    FixedExternalOnlyGatewayPoolRepair {
        profile: String,
        timeout_ms: u64,
    },
}

#[derive(Serialize)]
pub(super) struct BrokerEnvelope {
    pub(super) id: u64,
    #[serde(flatten)]
    pub(super) request: BrokerRequest,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum BrokerResponse {
    Bootstrap {
        git_sha: String,
        policy_sha256: String,
        target: String,
        execution_target: String,
        role: String,
        args: Vec<String>,
    },
    Process {
        output: ProcessWire,
    },
    Http {
        reply: HttpWire,
        headers: Vec<(String, String)>,
    },
    Rpc {
        role: String,
    },
    SocketState {
        present: bool,
    },
    Error {
        code: String,
    },
}

#[derive(Serialize)]
pub(super) struct BrokerReply {
    pub(super) id: u64,
    #[serde(flatten)]
    pub(super) response: BrokerResponse,
}

impl<'de> Deserialize<'de> for BrokerEnvelope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;
        let value = serde_json::Value::deserialize(deserializer)?;
        let serde_json::Value::Object(mut map) = value else {
            return Err(D::Error::custom("envelope must be an object"));
        };
        let id = map
            .remove("id")
            .and_then(|value| value.as_u64())
            .ok_or_else(|| D::Error::custom("missing id"))?;
        let op = map
            .remove("op")
            .and_then(|value| value.as_str().map(str::to_owned))
            .ok_or_else(|| D::Error::custom("missing op"))?;
        let allowed = request_fields(&op).ok_or_else(|| D::Error::custom("unknown op"))?;
        if map.keys().any(|key| !allowed.contains(&key.as_str())) {
            return Err(D::Error::custom("unknown request field"));
        }
        map.insert("op".to_owned(), serde_json::Value::String(op));
        let request: BrokerRequest =
            serde_json::from_value(serde_json::Value::Object(map)).map_err(D::Error::custom)?;
        Ok(Self { id, request })
    }
}

impl<'de> Deserialize<'de> for BrokerReply {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;
        let value = serde_json::Value::deserialize(deserializer)?;
        let serde_json::Value::Object(mut map) = value else {
            return Err(D::Error::custom("reply must be an object"));
        };
        let id = map
            .remove("id")
            .and_then(|value| value.as_u64())
            .ok_or_else(|| D::Error::custom("missing id"))?;
        let status = map
            .remove("status")
            .and_then(|value| value.as_str().map(str::to_owned))
            .ok_or_else(|| D::Error::custom("missing status"))?;
        let allowed = response_fields(&status).ok_or_else(|| D::Error::custom("unknown status"))?;
        if map.keys().any(|key| !allowed.contains(&key.as_str())) {
            return Err(D::Error::custom("unknown response field"));
        }
        map.insert("status".to_owned(), serde_json::Value::String(status));
        let response: BrokerResponse =
            serde_json::from_value(serde_json::Value::Object(map)).map_err(D::Error::custom)?;
        Ok(Self { id, response })
    }
}

fn request_fields(op: &str) -> Option<&'static [&'static str]> {
    Some(match op {
        "bootstrap" => &["nonce"],
        "run-helper" => &["target", "args", "stdin", "deadline_ms"],
        "network-usage" => &["profile", "access_token", "expected_sha256"],
        "network-usage-candidate" => &["profile", "envelope"],
        "network-release" => &[],
        "network-system-one" => &["facts"],
        "network-notify" => &["issue_key", "title", "message", "priority", "tags"],
        "network-gateway-read" => &["kind"],
        "rpc" => &["profile"],
        "socket-state" => &["profile"],
        "fixed-version" => &["managed"],
        "fixed-native-owner" => &["start", "profile"],
        "fixed-native-remote" => &["mode", "profile"],
        "fixed-codex-update" => &[],
        "fixed-daemon-launcher" => &["action"],
        "fixed-gateway-listener-read" => &[],
        "fixed-gateway-job-read" => &[],
        "fixed-gateway-unit-read" => &[],
        "fixed-gateway-ensure-start" => &[],
        "fixed-gateway-restart" => &[],
        "fixed-bound-socket-read" => &["daemon_pid"],
        "fixed-publish-bound-socket" => &["daemon_pid", "socket"],
        "fixed-clear-stale-primary-socket" => &[],
        "fixed-mac-gateway-definition-reload" => &[],
        "fixed-external-only-gateway-pool-repair" => &["profile", "timeout_ms"],
        _ => return None,
    })
}

fn response_fields(status: &str) -> Option<&'static [&'static str]> {
    Some(match status {
        "bootstrap" => &[
            "git_sha",
            "policy_sha256",
            "target",
            "execution_target",
            "role",
            "args",
        ],
        "process" => &["output"],
        "http" => &["reply", "headers"],
        "rpc" => &["role"],
        "socket-state" => &["present"],
        "error" => &["code"],
        _ => return None,
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProcessWire {
    pub(super) code: Option<i32>,
    timed_out: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    duration_ms: u64,
}

impl From<ProcessOutput> for ProcessWire {
    fn from(output: ProcessOutput) -> Self {
        Self {
            code: output.code,
            timed_out: output.timed_out,
            stdout: output.stdout,
            stderr: output.stderr,
            stdout_truncated: output.stdout_truncated,
            stderr_truncated: output.stderr_truncated,
            duration_ms: output.duration_ms,
        }
    }
}

impl From<ProcessWire> for ProcessOutput {
    fn from(output: ProcessWire) -> Self {
        Self {
            code: output.code,
            timed_out: output.timed_out,
            stdout: output.stdout,
            stderr: output.stderr,
            stdout_truncated: output.stdout_truncated,
            stderr_truncated: output.stderr_truncated,
            duration_ms: output.duration_ms,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HttpWire {
    status: u16,
    body: Vec<u8>,
    truncated: bool,
}

impl From<HttpReply> for (HttpWire, Vec<(String, String)>) {
    fn from(reply: HttpReply) -> Self {
        let headers = reply
            .headers
            .into_iter()
            .map(|(key, value)| {
                (
                    match key {
                        SafeHeader::Location => "location",
                        SafeHeader::ContentType => "content-type",
                    }
                    .to_owned(),
                    value,
                )
            })
            .collect();
        (
            HttpWire {
                status: reply.status,
                body: reply.body,
                truncated: reply.truncated,
            },
            headers,
        )
    }
}

impl TryFrom<(HttpWire, Vec<(String, String)>)> for HttpReply {
    type Error = RuntimeError;

    fn try_from((reply, headers): (HttpWire, Vec<(String, String)>)) -> Result<Self, Self::Error> {
        reply.into_reply(headers, MAX_NETWORK_BODY_BYTES)
    }
}

impl HttpWire {
    pub(super) fn into_reply(
        self,
        headers: Vec<(String, String)>,
        body_limit: usize,
    ) -> Result<HttpReply, RuntimeError> {
        if self.body.len() > body_limit {
            return Err(RuntimeError::Truncated);
        }
        let mut safe = BTreeMap::new();
        for (key, value) in headers {
            let key = match key.as_str() {
                "location" => SafeHeader::Location,
                "content-type" => SafeHeader::ContentType,
                _ => return Err(RuntimeError::Protocol),
            };
            safe.insert(key, value);
        }
        Ok(HttpReply {
            status: self.status,
            body: self.body,
            headers: safe,
            truncated: self.truncated,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_state_wire_is_exact() {
        let request: BrokerEnvelope =
            serde_json::from_str(r#"{"id":1,"op":"socket-state","profile":"primary"}"#).unwrap();
        assert!(
            matches!(request.request, BrokerRequest::SocketState { profile } if profile == "primary")
        );

        assert!(serde_json::from_str::<BrokerEnvelope>(
            r#"{"id":1,"op":"socket-state","profile":"primary","path":"/tmp/x"}"#
        )
        .is_err());
        assert!(serde_json::from_str::<BrokerReply>(
            r#"{"id":1,"status":"socket-state","present":true,"socket":1}"#
        )
        .is_err());
        let reply: BrokerReply =
            serde_json::from_str(r#"{"id":1,"status":"socket-state","present":false}"#).unwrap();
        assert!(matches!(
            reply.response,
            BrokerResponse::SocketState { present: false }
        ));
    }

    fn maximum_http_reply(header_padding: usize) -> BrokerReply {
        use crate::runtime::MAX_ADMIN_CAPACITY_BODY_BYTES;
        let mut headers =
            BTreeMap::from([(SafeHeader::ContentType, "application/json".to_owned())]);
        if header_padding != 0 {
            headers.insert(SafeHeader::Location, "h".repeat(header_padding));
        }
        let (reply, headers) = HttpReply {
            status: u16::MAX,
            body: vec![255; MAX_ADMIN_CAPACITY_BODY_BYTES],
            headers,
            truncated: false,
        }
        .into();
        BrokerReply {
            id: u64::MAX,
            response: BrokerResponse::Http { reply, headers },
        }
    }

    #[test]
    fn maximum_capacity_http_serialization_fits_and_roundtrips_without_raising_frame_limit() {
        use crate::platform::ipc::{FdChannel, MAX_SUPERVISOR_REPLY_FRAME_BYTES};
        use crate::runtime::MAX_ADMIN_CAPACITY_BODY_BYTES;
        let reply = maximum_http_reply(0);
        let encoded = serde_json::to_vec(&reply).unwrap();
        assert_eq!(encoded.len(), 8_388_751);
        assert!(encoded.len() < MAX_SUPERVISOR_REPLY_FRAME_BYTES);
        eprintln!(
            "capacity_wire actual_bytes={} existing_frame_limit={} headroom={}",
            encoded.len(),
            MAX_SUPERVISOR_REPLY_FRAME_BYTES,
            MAX_SUPERVISOR_REPLY_FRAME_BYTES - encoded.len()
        );
        let (mut supervisor, mut worker) = FdChannel::broker_pair().unwrap();
        supervisor
            .set_deadline(std::time::Duration::from_secs(10))
            .unwrap();
        worker
            .set_deadline(std::time::Duration::from_secs(10))
            .unwrap();
        let reader = std::thread::spawn(move || worker.recv::<BrokerReply>().unwrap().value);
        supervisor.send(&reply).unwrap();
        let decoded = reader.join().unwrap();
        assert_eq!(decoded.id, u64::MAX);
        let BrokerResponse::Http { reply, headers } = decoded.response else {
            panic!("HTTP reply expected")
        };
        let decoded = reply
            .into_reply(headers, MAX_ADMIN_CAPACITY_BODY_BYTES)
            .unwrap();
        assert!(
            decoded.body.len() == MAX_ADMIN_CAPACITY_BODY_BYTES
                && decoded.body.iter().all(|byte| *byte == 255),
            "maximum capacity body bytes changed; received_len={}",
            decoded.body.len()
        );
        assert!(!decoded.truncated);
    }

    #[test]
    fn capacity_headers_cannot_exceed_the_existing_encoded_frame_guard() {
        use crate::platform::ipc::{FdChannel, IpcError, MAX_SUPERVISOR_REPLY_FRAME_BYTES};
        let reply = maximum_http_reply(64 * 1024);
        let encoded = serde_json::to_vec(&reply).unwrap();
        assert!(encoded.len() > MAX_SUPERVISOR_REPLY_FRAME_BYTES);
        let (mut supervisor, _worker) = FdChannel::broker_pair().unwrap();
        assert!(matches!(
            supervisor.send(&reply),
            Err(IpcError::FrameTooLarge)
        ));
        eprintln!(
            "capacity_wire oversized_headers_rejected=true encoded_bytes={}",
            encoded.len()
        );
    }

    #[test]
    fn fixed_gateway_service_requests_roundtrip() {
        for request in [
            BrokerRequest::FixedGatewayJobRead,
            BrokerRequest::FixedGatewayUnitRead,
            BrokerRequest::FixedGatewayEnsureStart,
            BrokerRequest::FixedGatewayRestart,
        ] {
            let envelope = BrokerEnvelope { id: 1, request };
            let bytes = serde_json::to_vec(&envelope).unwrap();
            let decoded: BrokerEnvelope = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(decoded.id, 1);
        }
    }

    #[test]
    fn http_reply_metadata_cannot_select_a_capacity_allowance() {
        for field in ["kind", "body_limit", "max_body_bytes"] {
            let mut reply = serde_json::json!({"id":1,"status":"http","reply":{"status":200,"body":[],"truncated":false},"headers":[]});
            reply["reply"][field] = serde_json::json!("admin-capacity");
            assert!(serde_json::from_value::<BrokerReply>(reply).is_err());
        }
        let (reply, headers) = HttpReply {
            status: 200,
            body: vec![0; MAX_NETWORK_BODY_BYTES + 1],
            headers: BTreeMap::new(),
            truncated: false,
        }
        .into();
        let ordinary: Result<HttpReply, RuntimeError> = (reply, headers).try_into();
        assert_eq!(ordinary, Err(RuntimeError::Truncated));
    }
}
