//! Closed, privacy-safe diagnostics for gateway account-health reads.

use crate::gateway::{GatewayAccountHealth, GatewayAccountHealthState, GatewayPoolFacts};
use crate::runtime::{GatewayReadKind, NetworkRequest, RuntimeError, RuntimePort};
use serde::Serialize;
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum GatewayRuntimeErrorClass {
    Unresolved,
    Deadline,
    Denied,
    MissingApiKey,
    InvalidRequest,
    Transport,
    Protocol,
    Truncated,
    Io,
}

impl From<RuntimeError> for GatewayRuntimeErrorClass {
    fn from(error: RuntimeError) -> Self {
        match error {
            RuntimeError::Unresolved => Self::Unresolved,
            RuntimeError::Deadline => Self::Deadline,
            RuntimeError::Denied => Self::Denied,
            RuntimeError::MissingApiKey => Self::MissingApiKey,
            RuntimeError::InvalidRequest => Self::InvalidRequest,
            RuntimeError::Transport => Self::Transport,
            RuntimeError::Protocol => Self::Protocol,
            RuntimeError::Truncated => Self::Truncated,
            RuntimeError::Io => Self::Io,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum GatewayJsonClass {
    NotAttempted,
    Invalid,
    Valid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum GatewayReadOutcome {
    NotAttempted,
    Runtime {
        error: GatewayRuntimeErrorClass,
    },
    Http {
        status: u16,
        truncated: bool,
        json: GatewayJsonClass,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum AuthHealthCause {
    NotAttempted,
    ReadInconclusive,
    MetadataShape,
    CapacityNotFresh,
    SlotMetadataInconsistent,
    SlotsNotFullyVerified,
    AuthFailed,
    Ok,
    Unrecognized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GatewayPoolDiagnostics {
    pub(super) capacity_read: GatewayReadOutcome,
    pub(super) identity_read: GatewayReadOutcome,
    pub(super) auth_health_cause: AuthHealthCause,
}

impl GatewayPoolDiagnostics {
    pub(crate) fn not_attempted() -> Self {
        Self {
            capacity_read: GatewayReadOutcome::NotAttempted,
            identity_read: GatewayReadOutcome::NotAttempted,
            auth_health_cause: AuthHealthCause::NotAttempted,
        }
    }

    pub(crate) fn append_to(&self, fields: &mut Map<String, Value>) {
        fields.insert(
            "authHealthCause".to_owned(),
            serde_json::to_value(self.auth_health_cause).unwrap_or(Value::Null),
        );
        fields.insert(
            "capacityRead".to_owned(),
            serde_json::to_value(self.capacity_read).unwrap_or(Value::Null),
        );
        fields.insert(
            "identityRead".to_owned(),
            serde_json::to_value(self.identity_read).unwrap_or(Value::Null),
        );
    }
}

pub(crate) struct GatewayPoolResult {
    pub(crate) facts: GatewayPoolFacts,
    pub(crate) diagnostics: GatewayPoolDiagnostics,
}

impl GatewayPoolResult {
    pub(crate) fn not_attempted(facts: GatewayPoolFacts) -> Self {
        Self {
            facts,
            diagnostics: GatewayPoolDiagnostics::not_attempted(),
        }
    }

    pub(crate) fn append_to(&self, fields: &mut Map<String, Value>) {
        self.diagnostics.append_to(fields);
    }
}

pub(super) async fn read_gateway_payload<R: RuntimePort>(
    runtime: &mut R,
    kind: GatewayReadKind,
) -> (Option<Value>, GatewayReadOutcome) {
    match runtime.network(NetworkRequest::GatewayRead { kind }).await {
        Ok(reply) if reply.status == 200 && !reply.truncated => {
            match serde_json::from_slice::<Value>(&reply.body) {
                Ok(value) => (
                    Some(value),
                    GatewayReadOutcome::Http {
                        status: reply.status,
                        truncated: false,
                        json: GatewayJsonClass::Valid,
                    },
                ),
                Err(_) => (
                    None,
                    GatewayReadOutcome::Http {
                        status: reply.status,
                        truncated: false,
                        json: GatewayJsonClass::Invalid,
                    },
                ),
            }
        }
        Ok(reply) => (
            None,
            GatewayReadOutcome::Http {
                status: reply.status,
                truncated: reply.truncated,
                json: GatewayJsonClass::NotAttempted,
            },
        ),
        Err(error) => (
            None,
            GatewayReadOutcome::Runtime {
                error: error.into(),
            },
        ),
    }
}

pub(super) fn auth_health_cause(health: &GatewayAccountHealth) -> AuthHealthCause {
    match health.state {
        GatewayAccountHealthState::Ok => AuthHealthCause::Ok,
        GatewayAccountHealthState::AuthFailed => AuthHealthCause::AuthFailed,
        GatewayAccountHealthState::Unknown => match health.detail.as_deref() {
            Some("gateway account health read was inconclusive") => {
                AuthHealthCause::ReadInconclusive
            }
            Some("gateway account health metadata was unavailable")
            | Some("gateway account health was not reported")
            | Some("gateway account health report was malformed") => AuthHealthCause::MetadataShape,
            Some("gateway account capacity snapshot was not fresh") => {
                AuthHealthCause::CapacityNotFresh
            }
            Some("gateway account slot metadata was inconsistent") => {
                AuthHealthCause::SlotMetadataInconsistent
            }
            Some("gateway account usage was not fully verified") => {
                AuthHealthCause::SlotsNotFullyVerified
            }
            _ => AuthHealthCause::Unrecognized,
        },
    }
}
