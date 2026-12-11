//! Gateway facts and the future passive probe port.
//!
//! Values are wire-compatible with the deployed helper. No probe or repair is
//! implemented in phase A.

use crate::host::HostId;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::future::Future;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayStatus {
    Ok,
    NotApplicable,
    Unknown,
    Unavailable,
    LoopbackOnly,
    AuthMismatch,
    StaleDefinition,
    UnsafePlist,
    JobUnknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayListenerState {
    Ok,
    LoopbackOnly,
    Absent,
    Unreachable,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayAuthExpectation {
    LocalNoAuth,
    AuthRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayAuthState {
    Ok,
    Mismatch,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayAuthFacts {
    pub expected: GatewayAuthExpectation,
    pub state: GatewayAuthState,
    pub status: Option<u16>,
    pub detail: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayEvaluation {
    pub status: GatewayStatus,
    pub applicable: Option<bool>,
    pub reachable: Option<bool>,
    pub listener: GatewayListenerState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_state: Option<String>,
    #[serde(default)]
    pub auth: Option<GatewayAuthFacts>,
    pub plist_trusted: Option<bool>,
    pub job_failed_or_not_running: Option<bool>,
    pub stale_definition: Option<bool>,
    pub recovery_eligible: bool,
    pub fingerprint: Option<String>,
    pub detail: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Future passive implementation. It must not submit inference or restart a
/// gateway as a probe.
pub trait GatewayProbe {
    type Error: std::error::Error + Send + Sync + 'static;

    fn probe(
        &mut self,
        host: HostId,
    ) -> impl Future<Output = Result<GatewayEvaluation, Self::Error>> + Send;
}

mod health;
mod listener;

pub use health::{
    diagnose_gateway_auth, parse_gateway_account_health, parse_gateway_pool_facts,
    read_gateway_account_health, read_gateway_pool_facts, shared_pool_lineage,
    unknown_gateway_account_health, GatewayAccountHealth, GatewayAccountHealthSlot,
    GatewayAccountHealthState, GatewayAccountSlotState, GatewayAuthDiagnosisState,
    GatewayAuthDiagnostic, GatewayNativeAuth, GatewayPoolFacts, GatewayPoolRepairFacts,
    GatewayPoolSlotFacts, GatewayPoolState, PoolLineageMatch, GATEWAY_CAPACITY_READ_FRESH_MS,
};
pub use listener::{
    active_provider_is_local_gateway, arguments_equal, bound_socket_for_pid,
    bound_socket_from_lsof, classify_gateway_auth, classify_gateway_listener, evaluate_gateway,
    evaluate_vps_gateway, gateway_fingerprint, inspect_trusted_plist, job_failed_or_not_running,
    not_applicable_gateway, parse_launchctl_print, parse_listener_bind_scope,
    parse_plist_program_arguments, socket_repair_target, GatewayBindScope, GatewayInput,
    GatewayJobFacts, GatewayListenerFacts, PlistTrust, SocketRepairDecision, GATEWAY_JOB_UID,
    GATEWAY_PLIST_PATH,
};
