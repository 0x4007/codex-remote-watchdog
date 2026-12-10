//! Wire-compatible shared protocol types.
//!
//! Field names, enum tokens, nullable values, and optional newer fields follow
//! the deployed helper/controller JSON. Unknown fields are retained through the
//! `extra` maps so a newer host report survives an older consumer.

use crate::host::ProfileId;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Ok,
    DaemonDown,
    CodexMissing,
    FramingError,
    RpcError,
    HelperError,
    Unreachable,
    Timeout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonCredentialReport {
    pub daemon_started_ms: Option<i64>,
    pub credential_mtime_ms: Option<i64>,
    pub stale: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteControlFacts {
    pub status: String,
    pub environment_id: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountFacts {
    pub plan_type: Option<String>,
    pub account_id_hash: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateLimitFacts {
    pub limit_id: Option<String>,
    pub primary_used_percent: Option<f64>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadFacts {
    pub total: u64,
    pub active: u64,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogStatus {
    Ok,
    NotApplicable,
    Unknown,
    CatalogMissingModel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogReport {
    pub status: CatalogStatus,
    pub active_provider: Option<String>,
    pub configured_model: Option<String>,
    pub configured_model_present: Option<bool>,
    pub model_count: Option<u64>,
    pub provider_catalog_url_set: Option<bool>,
    pub provider_catalog_url_is_gateway: Option<bool>,
    pub api_key_model_discovery: Option<bool>,
    pub detail: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeReport {
    pub status: ProbeStatus,
    pub socket_present: bool,
    pub codex_path: Option<String>,
    pub codex_version: Option<String>,
    pub app_server_version: Option<String>,
    #[serde(
        default,
        deserialize_with = "present_option::deserialize",
        skip_serializing_if = "Option::is_none"
    )]
    pub managed_codex_version: Option<Option<String>>,
    pub initialize_ms: Option<i64>,
    pub remote_control: Option<RemoteControlFacts>,
    pub account: Option<AccountFacts>,
    pub rate_limits: Option<RateLimitFacts>,
    pub threads: Option<ThreadFacts>,
    #[serde(
        default,
        deserialize_with = "present_option::deserialize",
        skip_serializing_if = "Option::is_none"
    )]
    pub daemon_credential: Option<Option<DaemonCredentialReport>>,
    #[serde(
        default,
        deserialize_with = "present_option::deserialize",
        skip_serializing_if = "Option::is_none"
    )]
    pub catalog: Option<Option<CatalogReport>>,
    pub detail: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl ProbeReport {
    /// A probe succeeds only with a real read-only RPC round trip and relay facts.
    pub fn is_success(&self) -> bool {
        self.status == ProbeStatus::Ok && self.remote_control.is_some()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProbeInput {
    pub ssh_exit_code: Option<i32>,
    pub timed_out: bool,
    pub report: Option<ProbeReport>,
}

pub fn classify_probe(input: &ProbeInput) -> ProbeStatus {
    if input.timed_out {
        return ProbeStatus::Timeout;
    }
    if input.ssh_exit_code == Some(255) {
        return ProbeStatus::Unreachable;
    }
    input
        .report
        .as_ref()
        .map(|report| report.status)
        .unwrap_or(ProbeStatus::HelperError)
}

pub fn is_graceful_skip(status: ProbeStatus) -> bool {
    matches!(
        status,
        ProbeStatus::Unreachable
            | ProbeStatus::Timeout
            | ProbeStatus::DaemonDown
            | ProbeStatus::CodexMissing
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ValidationClass {
    Valid,
    Invalid,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageValidation {
    pub profile: ProfileId,
    pub class: ValidationClass,
    pub http_status: Option<u16>,
    pub detail: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodexVersionStatus {
    pub cli_version: Option<String>,
    pub app_server_version: Option<String>,
    pub skew: Option<bool>,
    pub restart: bool,
    pub informational: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

pub fn codex_version_status(
    cli_version: Option<&str>,
    app_server_version: Option<&str>,
) -> CodexVersionStatus {
    match (cli_version, app_server_version) {
        (Some(cli), Some(app)) => CodexVersionStatus {
            cli_version: Some(cli.to_owned()),
            app_server_version: Some(app.to_owned()),
            skew: Some(cli != app),
            restart: false,
            informational: (cli != app).then(|| {
                format!(
                    "codex CLI {cli} and app-server {app} differ; informational only, the managed Codex update path follows its independently selected daemon package"
                )
            }),
            extra: Map::new(),
        },
        (cli, app) => CodexVersionStatus {
            cli_version: cli.map(str::to_owned),
            app_server_version: app.map(str::to_owned),
            skew: None,
            restart: false,
            informational: None,
            extra: Map::new(),
        },
    }
}

/// Generic helper response envelope. Operation-specific fields remain in
/// `fields`, preserving forward-compatible nulls and counters.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelperEnvelope {
    pub op: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(flatten)]
    pub fields: Map<String, Value>,
}

impl std::fmt::Debug for HelperEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let operation = self.op.as_deref().filter(|op| recognized_helper_op(op));
        f.debug_struct("HelperEnvelope")
            .field("operation", &operation.unwrap_or("<unrecognized>"))
            .field("ok", &self.ok)
            .field("detail_present", &self.detail.is_some())
            .field("field_count", &self.fields.len())
            .finish()
    }
}

fn recognized_helper_op(op: &str) -> bool {
    matches!(
        op,
        "inspect"
            | "probe"
            | "cycle"
            | "validate"
            | "validate-all"
            | "refresh-profile"
            | "adopt"
            | "export"
            | "import"
            | "recover"
            | "restart-daemon"
            | "logs"
            | "update"
            | "config-ensure"
            | "gateway-reload"
            | "gateway-pool"
            | "gateway-pool-repair"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CredentialPolicy {
    #[serde(rename = "host-local")]
    HostLocal,
}

impl CredentialPolicy {
    pub const fn token(self) -> &'static str {
        match self {
            Self::HostLocal => "host-local",
        }
    }
}

/// Distinguishes an absent field from an explicit JSON null for tri-state
/// optional values. Serde's ordinary `Option` visitor collapses null to the
/// outer `None`; this wrapper always marks a present field with `Some`.
mod present_option {
    use serde::{Deserialize, Deserializer};

    pub fn deserialize<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        Option::<T>::deserialize(deserializer).map(Some)
    }
}
