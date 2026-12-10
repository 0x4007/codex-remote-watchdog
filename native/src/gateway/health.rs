//! Passive gateway auth-pool and account-cohort facts.
//!
//! Expiry, usage authorization, native-owner binding, and listener health stay
//! separate. Unknown or stale metadata is never promoted into a fault.

use crate::host::ProfileId;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const GATEWAY_CAPACITY_READ_FRESH_MS: i64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayPoolState {
    Ok,
    DeadSlot,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayPoolSlotFacts {
    pub slot: Option<u64>,
    pub expired: Option<bool>,
    pub refresh_recommended: Option<bool>,
    pub refresh_sha256: Option<String>,
    pub native_owner_codex_home: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayPoolFacts {
    pub state: GatewayPoolState,
    pub source: Option<String>,
    pub account_count: Option<u64>,
    pub dead_slots: Vec<u64>,
    pub slots: Vec<GatewayPoolSlotFacts>,
    pub empty: bool,
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_health: Option<GatewayAccountHealth>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayAccountSlotState {
    Available,
    Unauthorized,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayAccountHealthSlot {
    pub slot: u64,
    pub account_id_hash: Option<String>,
    pub state: GatewayAccountSlotState,
    pub native_owner_known: bool,
    pub native_owner_codex_home: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayAccountHealthState {
    Ok,
    AuthFailed,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayAccountHealth {
    pub state: GatewayAccountHealthState,
    pub slots: Vec<GatewayAccountHealthSlot>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayNativeAuth {
    pub account_id_hash: Option<String>,
    pub valid: bool,
    pub native: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayAuthDiagnosisState {
    Ok,
    AuthDrift,
    AuthFailed,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayAuthDiagnostic {
    pub state: GatewayAuthDiagnosisState,
    pub failed_slots: Vec<u64>,
    pub drift_slots: Vec<u64>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolLineageMatch {
    pub slot: u64,
    pub profile: ProfileId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayPoolRepairFacts {
    pub attempted: bool,
    pub ok: bool,
    pub detail: String,
}

pub fn unknown_gateway_account_health(detail: impl Into<String>) -> GatewayAccountHealth {
    GatewayAccountHealth {
        state: GatewayAccountHealthState::Unknown,
        slots: Vec::new(),
        detail: Some(detail.into()),
    }
}

fn record(value: &Value) -> Option<&Map<String, Value>> {
    value.as_object()
}

fn read_bool(value: Option<&Value>) -> Option<bool> {
    value.and_then(Value::as_bool)
}

fn read_int(value: Option<&Value>) -> Option<i64> {
    value.and_then(|value| {
        value
            .as_i64()
            .or_else(|| value.as_u64().and_then(|number| i64::try_from(number).ok()))
    })
}

fn read_text(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(str::to_owned)
}

fn read_digest(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .filter(|value| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .map(str::to_owned)
}

fn read_home(value: Option<&Value>) -> Option<String> {
    read_text(value).filter(|value| value.starts_with('/'))
}

fn account_health_from_slots(slots: Vec<GatewayAccountHealthSlot>) -> GatewayAccountHealth {
    let failed = slots
        .iter()
        .filter(|slot| slot.state == GatewayAccountSlotState::Unauthorized)
        .count();
    if failed > 0 {
        return GatewayAccountHealth {
            state: GatewayAccountHealthState::AuthFailed,
            slots,
            detail: Some("gateway account usage returned HTTP 401".to_owned()),
        };
    }
    let proven = !slots.is_empty()
        && slots
            .iter()
            .all(|slot| slot.state == GatewayAccountSlotState::Available);
    GatewayAccountHealth {
        state: if proven {
            GatewayAccountHealthState::Ok
        } else {
            GatewayAccountHealthState::Unknown
        },
        slots,
        detail: if proven {
            None
        } else {
            Some("gateway account usage was not fully verified".to_owned())
        },
    }
}

pub fn parse_gateway_account_health(
    upstream: &Value,
    capacity: &Value,
    identities: &Value,
    now_ms: i64,
) -> GatewayAccountHealth {
    let Some(auth) = record(upstream)
        .and_then(|upstream| upstream.get("auth"))
        .and_then(record)
    else {
        return unknown_gateway_account_health("gateway account health metadata was unavailable");
    };
    let Some(raw_accounts) = auth.get("accounts").and_then(Value::as_array) else {
        return unknown_gateway_account_health("gateway account health metadata was unavailable");
    };
    let Some(capacity) = record(capacity) else {
        return unknown_gateway_account_health("gateway account health metadata was unavailable");
    };
    let Some(sources) = capacity.get("sources").and_then(Value::as_array) else {
        return unknown_gateway_account_health("gateway account health metadata was unavailable");
    };
    let Some(identities) = record(identities) else {
        return unknown_gateway_account_health("gateway account health metadata was unavailable");
    };
    let Some(identity_data) = identities.get("data").and_then(Value::as_array) else {
        return unknown_gateway_account_health("gateway account health metadata was unavailable");
    };
    let persisted = capacity.get("cache_state").and_then(Value::as_str) == Some("persisted");
    let snapshot_at_ms = read_int(capacity.get("snapshot_at_ms"));
    let stale_after_ms = read_int(capacity.get("stale_after_ms"));
    let persisted_fresh = persisted
        && snapshot_at_ms.is_some_and(|value| value > 0 && value <= now_ms)
        && stale_after_ms.is_some_and(|stale| {
            now_ms - snapshot_at_ms.unwrap_or(i64::MAX) < GATEWAY_CAPACITY_READ_FRESH_MS
                && now_ms - snapshot_at_ms.unwrap_or(i64::MAX) < stale
        });
    if capacity.get("cache_state").and_then(Value::as_str) != Some("live") && !persisted_fresh {
        return unknown_gateway_account_health("gateway account capacity snapshot was not fresh");
    }
    let mut slots = Vec::new();
    for raw in raw_accounts {
        let Some(raw) = record(raw) else {
            continue;
        };
        let Some(slot) = read_int(raw.get("slot")).filter(|slot| *slot >= 1) else {
            continue;
        };
        let matching_sources: Vec<_> = sources
            .iter()
            .filter_map(record)
            .filter(|entry| entry.get("source").and_then(Value::as_str) == Some("codex"))
            .filter(|entry| read_int(entry.get("slot")) == Some(slot))
            .collect();
        let matching_accounts: Vec<_> = identity_data
            .iter()
            .filter_map(record)
            .filter(|entry| read_int(entry.get("slot")) == Some(slot))
            .collect();
        let source = (matching_sources.len() == 1).then(|| matching_sources[0]);
        let account = (matching_accounts.len() == 1).then(|| matching_accounts[0]);
        let source_fresh = !persisted
            || source.is_some_and(|source| {
                read_int(source.get("snapshot_at_ms")) == snapshot_at_ms
                    && read_int(source.get("source_observed_at_ms")) == snapshot_at_ms
            });
        let cohort = source.and_then(|source| read_digest(source.get("account_cohort_id")));
        let same_account = cohort.is_some()
            && account
                .is_some_and(|account| read_digest(account.get("account_cohort_id")) == cohort);
        let identity = if same_account {
            account
                .and_then(|account| read_digest(account.get("account_id_hash")))
                .map(|value| value[..16].to_owned())
        } else {
            None
        };
        let state = if source.is_none() || !source_fresh {
            GatewayAccountSlotState::Unknown
        } else {
            let source = source.expect("checked above");
            if source.get("state").and_then(Value::as_str) == Some("unavailable")
                && read_int(source.get("failure_status")) == Some(401)
            {
                GatewayAccountSlotState::Unauthorized
            } else if same_account
                && source.get("state").and_then(Value::as_str) == Some("available")
            {
                GatewayAccountSlotState::Available
            } else {
                GatewayAccountSlotState::Unknown
            }
        };
        let native_owner_value = raw.get("native_owner_codex_home");
        let native_owner_codex_home = read_home(native_owner_value);
        let native_owner_known =
            native_owner_value.is_some_and(Value::is_null) || native_owner_codex_home.is_some();
        slots.push(GatewayAccountHealthSlot {
            slot: u64::try_from(slot).unwrap_or(0),
            account_id_hash: identity,
            state,
            native_owner_known,
            native_owner_codex_home,
        });
    }
    let unique = slots
        .iter()
        .map(|slot| slot.slot)
        .collect::<std::collections::BTreeSet<_>>();
    if slots.len() != raw_accounts.len()
        || unique.len() != slots.len()
        || read_int(auth.get("account_count")) != Some(i64::try_from(slots.len()).unwrap_or(-1))
    {
        return unknown_gateway_account_health("gateway account slot metadata was inconsistent");
    }
    account_health_from_slots(slots)
}

pub fn read_gateway_account_health(value: &Value) -> GatewayAccountHealth {
    let Some(raw) = record(value) else {
        return unknown_gateway_account_health("gateway account health was not reported");
    };
    let Some(raw_slots) = raw.get("slots").and_then(Value::as_array) else {
        return unknown_gateway_account_health("gateway account health was not reported");
    };
    let mut slots = Vec::new();
    for entry in raw_slots {
        let Some(entry) = record(entry) else {
            continue;
        };
        let Some(slot) = read_int(entry.get("slot")).filter(|slot| *slot >= 1) else {
            continue;
        };
        let account_id_hash = entry
            .get("accountIdHash")
            .and_then(Value::as_str)
            .filter(|value| {
                value.len() == 16
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
            .map(str::to_owned);
        let state = match entry.get("state").and_then(Value::as_str) {
            Some("available") => GatewayAccountSlotState::Available,
            Some("unauthorized") => GatewayAccountSlotState::Unauthorized,
            _ => GatewayAccountSlotState::Unknown,
        };
        slots.push(GatewayAccountHealthSlot {
            slot: u64::try_from(slot).unwrap_or(0),
            account_id_hash,
            state,
            native_owner_known: entry.get("nativeOwnerKnown").and_then(Value::as_bool)
                == Some(true),
            native_owner_codex_home: read_home(entry.get("nativeOwnerCodexHome")),
        });
    }
    let unique = slots
        .iter()
        .map(|slot| slot.slot)
        .collect::<std::collections::BTreeSet<_>>();
    if slots.len() != raw_slots.len() || unique.len() != slots.len() {
        return unknown_gateway_account_health("gateway account health report was malformed");
    }
    account_health_from_slots(slots)
}

pub fn diagnose_gateway_auth(
    health: Option<&GatewayAccountHealth>,
    native_auth: &[GatewayNativeAuth],
) -> GatewayAuthDiagnostic {
    let failed: Vec<_> = health
        .map(|health| {
            health
                .slots
                .iter()
                .filter(|slot| slot.state == GatewayAccountSlotState::Unauthorized)
                .collect()
        })
        .unwrap_or_default();
    let drift: Vec<_> = failed
        .iter()
        .copied()
        .filter(|slot| {
            slot.native_owner_known
                && slot.native_owner_codex_home.is_none()
                && slot.account_id_hash.as_deref().is_some_and(|hash| {
                    native_auth.iter().any(|entry| {
                        entry.native
                            && entry.valid
                            && entry.account_id_hash.as_deref() == Some(hash)
                    })
                })
        })
        .collect();
    let state = if !drift.is_empty() {
        GatewayAuthDiagnosisState::AuthDrift
    } else if !failed.is_empty() {
        GatewayAuthDiagnosisState::AuthFailed
    } else {
        match health.map(|health| health.state) {
            Some(GatewayAccountHealthState::Ok) => GatewayAuthDiagnosisState::Ok,
            Some(GatewayAccountHealthState::AuthFailed) => GatewayAuthDiagnosisState::AuthFailed,
            _ => GatewayAuthDiagnosisState::Unknown,
        }
    };
    GatewayAuthDiagnostic {
        state,
        failed_slots: failed.iter().map(|slot| slot.slot).collect(),
        drift_slots: drift.iter().map(|slot| slot.slot).collect(),
        detail: match state {
            GatewayAuthDiagnosisState::AuthDrift => Some("gateway account returned HTTP 401 despite a valid same-account host-local native login; verify the gateway native-owner binding on this host".to_owned()),
            GatewayAuthDiagnosisState::AuthFailed => Some("gateway account returned HTTP 401; inspect this host's gateway account authorization and native-owner binding".to_owned()),
            GatewayAuthDiagnosisState::Unknown => Some("gateway account health is unverified; native login and Remote connectivity do not prove gateway authorization".to_owned()),
            GatewayAuthDiagnosisState::Ok => None,
        },
    }
}

pub fn parse_gateway_pool_facts(value: &Value) -> GatewayPoolFacts {
    let empty = || GatewayPoolFacts {
        state: GatewayPoolState::Unknown,
        source: None,
        account_count: None,
        dead_slots: Vec::new(),
        slots: Vec::new(),
        empty: false,
        detail: Some("gateway pool health was not readable".to_owned()),
        auth_health: None,
    };
    let Some(value) = record(value) else {
        return empty();
    };
    let Some(auth) = value.get("auth").and_then(record) else {
        return empty();
    };
    let raw_slots = auth
        .get("accounts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let slots: Vec<GatewayPoolSlotFacts> = raw_slots
        .iter()
        .filter_map(record)
        .map(|entry| GatewayPoolSlotFacts {
            slot: read_int(entry.get("slot")).and_then(|slot| u64::try_from(slot).ok()),
            expired: read_bool(entry.get("access_token_expired")),
            refresh_recommended: read_bool(entry.get("refresh_recommended")),
            refresh_sha256: read_digest(entry.get("refresh_sha256")),
            native_owner_codex_home: read_home(entry.get("native_owner_codex_home")),
        })
        .collect();
    let mut dead_slots: Vec<u64> = slots
        .iter()
        .filter(|slot| slot.expired == Some(true))
        .filter_map(|slot| slot.slot)
        .collect();
    dead_slots.sort_unstable();
    let account_count = read_int(auth.get("account_count"))
        .and_then(|count| u64::try_from(count).ok())
        .or(Some(slots.len() as u64));
    let source = read_text(auth.get("source"));
    if account_count == Some(0) || slots.is_empty() {
        return GatewayPoolFacts {
            state: GatewayPoolState::DeadSlot,
            source,
            account_count,
            dead_slots,
            slots,
            empty: true,
            detail: Some("the gateway holds no Codex account".to_owned()),
            auth_health: None,
        };
    }
    if !dead_slots.is_empty() {
        let detail = format!(
            "{} of {} Codex pool slot(s) hold an expired access token",
            dead_slots.len(),
            slots.len()
        );
        return GatewayPoolFacts {
            state: GatewayPoolState::DeadSlot,
            source,
            account_count,
            dead_slots,
            slots,
            empty: false,
            detail: Some(detail),
            auth_health: None,
        };
    }
    if slots.iter().all(|slot| slot.expired.is_none()) {
        return GatewayPoolFacts {
            state: GatewayPoolState::Unknown,
            source,
            account_count,
            dead_slots,
            slots,
            empty: false,
            detail: Some("no slot reported an access-token expiry".to_owned()),
            auth_health: None,
        };
    }
    GatewayPoolFacts {
        state: GatewayPoolState::Ok,
        source,
        account_count,
        dead_slots,
        slots,
        empty: false,
        detail: None,
        auth_health: None,
    }
}

pub fn read_gateway_pool_facts(value: &Value) -> Option<GatewayPoolFacts> {
    let value = record(value)?;
    let raw_slots = value
        .get("slots")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let slots: Vec<_> = raw_slots
        .iter()
        .filter_map(record)
        .map(|entry| GatewayPoolSlotFacts {
            slot: read_int(entry.get("slot")).and_then(|slot| u64::try_from(slot).ok()),
            expired: read_bool(entry.get("expired")),
            refresh_recommended: read_bool(entry.get("refreshRecommended")),
            refresh_sha256: read_digest(entry.get("refreshSha256")),
            native_owner_codex_home: read_home(entry.get("nativeOwnerCodexHome")),
        })
        .collect();
    let mut dead_slots: Vec<u64> = value
        .get("deadSlots")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(|value| read_int(Some(value)))
                .filter_map(|slot| u64::try_from(slot).ok())
                .collect()
        })
        .unwrap_or_default();
    dead_slots.sort_unstable();
    let state = match value.get("state").and_then(Value::as_str) {
        Some("ok") => GatewayPoolState::Ok,
        Some("dead_slot") => GatewayPoolState::DeadSlot,
        _ => GatewayPoolState::Unknown,
    };
    Some(GatewayPoolFacts {
        state,
        source: read_text(value.get("source")),
        account_count: read_int(value.get("accountCount"))
            .and_then(|value| u64::try_from(value).ok()),
        dead_slots,
        slots,
        empty: value.get("empty").and_then(Value::as_bool) == Some(true),
        detail: read_text(value.get("detail")),
        auth_health: value.get("authHealth").map(read_gateway_account_health),
    })
}

pub fn shared_pool_lineage(
    slots: &[GatewayPoolSlotFacts],
    digests: &[(ProfileId, String)],
    homes: &[(ProfileId, String)],
) -> Vec<PoolLineageMatch> {
    let mut matches = Vec::new();
    for slot in slots {
        let (Some(slot_number), Some(refresh_digest)) = (slot.slot, slot.refresh_sha256.as_deref())
        else {
            continue;
        };
        for (profile, digest) in digests {
            if digest != refresh_digest {
                continue;
            }
            let bound = slot
                .native_owner_codex_home
                .as_deref()
                .and_then(|bound| {
                    homes
                        .iter()
                        .find(|(candidate, _)| candidate == profile)
                        .map(|(_, home)| home.as_str() == bound)
                })
                .unwrap_or(false);
            if !bound {
                matches.push(PoolLineageMatch {
                    slot: slot_number,
                    profile: *profile,
                });
            }
        }
    }
    matches
}
