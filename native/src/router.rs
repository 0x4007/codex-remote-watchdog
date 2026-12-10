//! Pure typed repair routing.
//!
//! Fixed reasons map in code. Only the open `relay=errored` case may be answered
//! by the System One model, as a typed choice with confidence. This module never
//! performs HTTP and never executes a verb.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::future::Future;

pub const REPAIR_ACTIONS: [RepairAction; 6] = [
    RepairAction::HostRepairPool,
    RepairAction::HostRestartDaemon,
    RepairAction::HostAdoptCredential,
    RepairAction::HostEnsureConfig,
    RepairAction::HostRecover,
    RepairAction::NeedsHuman,
];

pub const MODEL_ACTION_CONFIDENCE: f64 = 0.6;
/// The Ubiquity AI gateway's first-class OpenRouter Decisions route. The
/// gateway owns the OpenRouter credential, so this route is the only repair
/// inference destination the watchdog knows.
pub const GATEWAY_DECISION_ENDPOINT: &str = "https://ai.ubq.fi/v1/decisions";
/// Single pinned repair decision model. The gateway catalog advertises this
/// alias; it currently resolves to liquid/d1.3-ultra-20261130.
pub const REPAIR_DECISION_MODEL: &str = "~liquid/d1-ultra-latest";
/// The model id the gateway reported for the pinned alias on 2026-12-01.
pub const REPAIR_DECISION_RESOLVED_MODEL: &str = "liquid/d1.3-ultra-20261130";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairAction {
    HostRepairPool,
    HostRestartDaemon,
    HostAdoptCredential,
    HostEnsureConfig,
    HostRecover,
    NeedsHuman,
}

impl RepairAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostRepairPool => "host_repair_pool",
            Self::HostRestartDaemon => "host_restart_daemon",
            Self::HostAdoptCredential => "host_adopt_credential",
            Self::HostEnsureConfig => "host_ensure_config",
            Self::HostRecover => "host_recover",
            Self::NeedsHuman => "needs_human",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        REPAIR_ACTIONS
            .into_iter()
            .find(|action| action.as_str() == value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairStateFacts {
    pub host: String,
    pub reason: String,
    pub relay_status: Option<String>,
    pub daemon_credential_stale: Option<bool>,
    pub app_server_version: Option<String>,
    pub codex_version: Option<String>,
    pub daemon_log_tail: Option<String>,
    pub pool_state: Option<String>,
    pub recovery_attempts: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RepairDecisionSource {
    Rule,
    Model,
    Defer,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairDecision {
    pub action: RepairAction,
    pub confidence: f64,
    pub probabilities: BTreeMap<String, f64>,
    pub source: RepairDecisionSource,
    pub detail: String,
}

pub fn rule_action(reason: &str) -> Option<RepairAction> {
    if reason.contains("catalog_missing_model") {
        return Some(RepairAction::HostEnsureConfig);
    }
    if reason.contains("codexPool=dead_slot") {
        return Some(RepairAction::HostRepairPool);
    }
    if reason.contains("helper_error") {
        return Some(RepairAction::HostRecover);
    }
    if reason.contains("consecutiveFailures=") {
        return Some(RepairAction::HostRestartDaemon);
    }
    None
}

fn option_criteria() -> Map<String, Value> {
    let mut criteria = Map::new();
    criteria.insert(
        "host_restart_daemon".to_owned(),
        Value::String("restart the host Codex daemon so it releases and reclaims its control socket; correct when the daemon log shows the control socket already in use, or the process predates an in-place CLI update".to_owned()),
    );
    criteria.insert(
        "host_adopt_credential".to_owned(),
        Value::String("ask the already-running daemon to reload a credential store that was replaced underneath it, without a restart; correct when the credential file changed while the daemon kept running".to_owned()),
    );
    criteria.insert(
        "host_recover".to_owned(),
        Value::String(
            "the general recovery path, for a host whose daemon cannot be restarted cleanly"
                .to_owned(),
        ),
    );
    criteria.insert(
        "needs_human".to_owned(),
        Value::String("no automated action applies; a person must resolve this, for example a superseded login or a session that must not be interrupted".to_owned()),
    );
    criteria
}

pub fn build_repair_state(facts: &RepairStateFacts) -> String {
    let mut lines = vec![
        "Codex remote watchdog: a monitored host has a fault the watchdog cannot fix by rule."
            .to_owned(),
        format!("Host: {}", facts.host),
        format!("Recorded reason: {}", facts.reason),
    ];
    let mut add = |label: &str, value: Option<String>| {
        if let Some(value) = value {
            lines.push(format!("{label}: {value}"));
        }
    };
    add("remoteControl status", facts.relay_status.clone());
    add(
        "daemon credential stale",
        facts.daemon_credential_stale.map(|value| value.to_string()),
    );
    add("app-server version", facts.app_server_version.clone());
    add("codex CLI version", facts.codex_version.clone());
    add("gateway pool state", facts.pool_state.clone());
    add(
        "recovery attempts already made",
        Some(facts.recovery_attempts.to_string()),
    );
    add("daemon log tail", facts.daemon_log_tail.clone());
    lines.join("\n")
}

pub fn build_request(facts: &RepairStateFacts) -> Value {
    json!({
        "state": build_repair_state(facts),
        "model": REPAIR_DECISION_MODEL,
        "questions": {
            "repair_action": {
                "type": "choice",
                "instructions": "Which single repair action should the watchdog take for this host? Choose the least invasive action that addresses the recorded fault.",
                "criteria": option_criteria(),
            }
        }
    })
}

pub fn parse_model_decision(value: &Value) -> Option<RepairDecision> {
    let answer = value.get("answers")?.get("repair_action")?;
    let action = RepairAction::parse(answer.get("choice")?.as_str()?)?;
    let confidence = answer.get("confidence")?.as_f64()?;
    if !(0.0..=1.0).contains(&confidence) {
        return None;
    }
    let mut probabilities = BTreeMap::new();
    if let Some(values) = answer.get("probabilities").and_then(Value::as_object) {
        for action in REPAIR_ACTIONS {
            if let Some(probability) = values.get(action.as_str()).and_then(Value::as_f64) {
                probabilities.insert(action.as_str().to_owned(), probability);
            }
        }
    }
    Some(RepairDecision {
        action,
        confidence,
        probabilities,
        source: RepairDecisionSource::Model,
        detail: format!(
            "model chose {} at confidence {:.2}",
            action.as_str(),
            confidence
        ),
    })
}

/// Resolve one need without performing I/O. Fixed reasons never inspect the
/// model response. The caller must supply only an already-authorized model
/// response for the open case.
pub fn resolve_repair(facts: &RepairStateFacts, model_response: Option<&Value>) -> RepairDecision {
    if let Some(action) = rule_action(&facts.reason) {
        return RepairDecision {
            action,
            confidence: 1.0,
            probabilities: BTreeMap::new(),
            source: RepairDecisionSource::Rule,
            detail: format!("fixed mapping for {}", facts.reason),
        };
    }
    let Some(mut decision) = model_response.and_then(parse_model_decision) else {
        return RepairDecision {
            action: RepairAction::NeedsHuman,
            confidence: 0.0,
            probabilities: BTreeMap::new(),
            source: RepairDecisionSource::Defer,
            detail: "the open case could not be routed".to_owned(),
        };
    };
    if decision.confidence < MODEL_ACTION_CONFIDENCE {
        decision.detail = format!(
            "model confidence {:.2} is below the {:.1} action threshold",
            decision.confidence, MODEL_ACTION_CONFIDENCE
        );
        decision.action = RepairAction::NeedsHuman;
        decision.source = RepairDecisionSource::Defer;
    }
    decision
}

/// The future controller supplies this port. No implementation exists in phase A.
pub trait RepairModelPort {
    type Error: std::error::Error + Send + Sync + 'static;

    fn decide(&mut self, request: Value)
        -> impl Future<Output = Result<Value, Self::Error>> + Send;
}
