//! Closed projection of account-health causes and existing read outcomes.

use super::RuntimeErrorClass;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum AuthHealthCause {
    Absent,
    Malformed,
    Unrecognized,
    NotAttempted,
    ReadInconclusive,
    MetadataShape,
    CapacityNotFresh,
    SlotMetadataInconsistent,
    SlotsNotFullyVerified,
    AuthFailed,
    Ok,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ReadJsonClass {
    NotAttempted,
    Invalid,
    Valid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum ReadOutcome {
    Absent,
    Malformed,
    NotAttempted,
    Runtime {
        error: RuntimeErrorClass,
    },
    Http {
        status: u16,
        truncated: bool,
        json: ReadJsonClass,
    },
}

pub(super) fn auth_health_cause(value: Option<&Value>) -> AuthHealthCause {
    let Some(value) = value else {
        return AuthHealthCause::Absent;
    };
    let Some(value) = value.as_str() else {
        return AuthHealthCause::Malformed;
    };
    match value {
        "not_attempted" => AuthHealthCause::NotAttempted,
        "read_inconclusive" => AuthHealthCause::ReadInconclusive,
        "metadata_shape" => AuthHealthCause::MetadataShape,
        "capacity_not_fresh" => AuthHealthCause::CapacityNotFresh,
        "slot_metadata_inconsistent" => AuthHealthCause::SlotMetadataInconsistent,
        "slots_not_fully_verified" => AuthHealthCause::SlotsNotFullyVerified,
        "auth_failed" => AuthHealthCause::AuthFailed,
        "ok" => AuthHealthCause::Ok,
        _ => AuthHealthCause::Unrecognized,
    }
}

pub(super) fn read_outcome(value: Option<&Value>) -> ReadOutcome {
    let Some(value) = value else {
        return ReadOutcome::Absent;
    };
    let Some(value) = value.as_object() else {
        return ReadOutcome::Malformed;
    };
    let Some(kind) = value.get("kind").and_then(Value::as_str) else {
        return ReadOutcome::Malformed;
    };
    match kind {
        "not_attempted" => ReadOutcome::NotAttempted,
        "runtime" => value
            .get("error")
            .and_then(Value::as_str)
            .and_then(runtime_error_from_name)
            .map(|error| ReadOutcome::Runtime { error })
            .unwrap_or(ReadOutcome::Malformed),
        "http" => {
            let Some(status) = value
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|status| u16::try_from(status).ok())
            else {
                return ReadOutcome::Malformed;
            };
            let Some(truncated) = value.get("truncated").and_then(Value::as_bool) else {
                return ReadOutcome::Malformed;
            };
            let Some(json) = value
                .get("json")
                .and_then(Value::as_str)
                .and_then(read_json_from_name)
            else {
                return ReadOutcome::Malformed;
            };
            ReadOutcome::Http {
                status,
                truncated,
                json,
            }
        }
        _ => ReadOutcome::Malformed,
    }
}

fn runtime_error_from_name(value: &str) -> Option<RuntimeErrorClass> {
    Some(match value {
        "unresolved" => RuntimeErrorClass::Unresolved,
        "deadline" => RuntimeErrorClass::Deadline,
        "denied" => RuntimeErrorClass::Denied,
        "missing_api_key" => RuntimeErrorClass::MissingApiKey,
        "invalid_request" => RuntimeErrorClass::InvalidRequest,
        "transport" => RuntimeErrorClass::Transport,
        "protocol" => RuntimeErrorClass::Protocol,
        "truncated" => RuntimeErrorClass::Truncated,
        "io" => RuntimeErrorClass::Io,
        _ => return None,
    })
}

fn read_json_from_name(value: &str) -> Option<ReadJsonClass> {
    Some(match value {
        "not_attempted" => ReadJsonClass::NotAttempted,
        "invalid" => ReadJsonClass::Invalid,
        "valid" => ReadJsonClass::Valid,
        _ => return None,
    })
}
