//! Controller engine boundary and retained cycle implementation.
//!
//! The generic entry point is frozen by the shared foundation. This module owns
//! the complete retained scheduling, observation, sharing, maintenance,
//! routing and notification behavior; effect implementations stay behind
//! `RuntimePort` and are never fabricated here.

use crate::host::{ExecutionTarget, HostId};
use crate::notifications::{NotificationCooldown, NotifyRequest};
use crate::protocol::ProbeReport;
use crate::runtime::{Clock, HelperRun, RuntimeError, RuntimePort};
use crate::state::{FileStateStore, StateError, ValidationCache, WatchdogLock, WatchdogState};
use crate::verb::HelperInvocation;
use serde::Serialize;
use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

mod alerts;
mod diagnostics;
mod engine;
mod gateway_alert;
mod model;
mod refresh;
mod repair;
mod sharing;
mod update;
mod validation;

pub trait ControllerStatePort {
    type Error: std::error::Error + Send + Sync + 'static;

    fn load(&self, now_ms: i64) -> Result<WatchdogState, Self::Error>;
    fn save(&self, state: &WatchdogState) -> Result<(), Self::Error>;

    /// Exclusive admission for one cycle. A state port that cannot prove
    /// admission is not run: production uses `FileStateStore` and its deployed
    /// permanent OS lock, while fixtures override this explicitly.
    fn acquire_cycle_lock(&self, _now_ms: i64) -> Result<WatchdogLock, Self::Error> {
        Ok(WatchdogLock::Busy)
    }

    fn load_validation_cache(&self) -> Result<ValidationCache, Self::Error> {
        Ok(ValidationCache::new())
    }

    fn save_validation_cache(&self, _cache: &ValidationCache) -> Result<(), Self::Error> {
        Ok(())
    }

    /// The durable six-hour successful-delivery ledger. A port without a ledger
    /// must not send: an unrecorded send would defeat successful-send dedup.
    fn notification_cooldown(&self) -> Option<NotificationCooldown> {
        None
    }
}

impl ControllerStatePort for FileStateStore {
    type Error = StateError;

    fn load(&self, now_ms: i64) -> Result<WatchdogState, Self::Error> {
        FileStateStore::load(self, now_ms)
    }

    fn save(&self, state: &WatchdogState) -> Result<(), Self::Error> {
        FileStateStore::save(self, state)
    }

    fn acquire_cycle_lock(&self, now_ms: i64) -> Result<WatchdogLock, Self::Error> {
        FileStateStore::acquire_lock(self, now_ms)
    }

    fn load_validation_cache(&self) -> Result<ValidationCache, Self::Error> {
        FileStateStore::load_validation_cache(self)
    }

    fn save_validation_cache(&self, cache: &ValidationCache) -> Result<(), Self::Error> {
        FileStateStore::save_validation_cache(self, cache)
    }

    fn notification_cooldown(&self) -> Option<NotificationCooldown> {
        Some(FileStateStore::notification_cooldown(self))
    }
}

/// One safe cycle event. Values are produced by controller code, never copied
/// from raw helper output or credential material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CycleEvent {
    pub action: String,
    pub host: Option<String>,
    pub result: Option<String>,
    pub detail: Option<String>,
    pub fields: BTreeMap<String, String>,
}

impl CycleEvent {
    pub fn new(action: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            host: None,
            result: None,
            detail: None,
            fields: BTreeMap::new(),
        }
    }

    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    pub fn result(mut self, result: impl Into<String>) -> Self {
        self.result = Some(result.into());
        self
    }

    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.insert(key.into(), value.into());
        self
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CycleLog {
    pub events: Vec<CycleEvent>,
}

impl CycleLog {
    pub fn push(&mut self, event: CycleEvent) {
        self.events.push(event);
    }
}

/// Safe cycle metadata only. No credential or raw host output belongs here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CycleSummary {
    pub started_ms: i64,
    pub finished_ms: i64,
    pub hosts_checked: Vec<HostId>,
    pub overall_status: String,
    pub notifications_sent: u32,
    pub notifications_suppressed: u32,
    pub repairs_attempted: u32,
    pub repairs_deferred: u32,
    pub shares_applied: u32,
    pub pool_failures: u32,
    pub events: Vec<CycleEvent>,
}

impl CycleSummary {
    pub fn idle(started_ms: i64, status: impl Into<String>, events: Vec<CycleEvent>) -> Self {
        Self {
            started_ms,
            finished_ms: started_ms,
            hosts_checked: Vec::new(),
            overall_status: status.into(),
            notifications_sent: 0,
            notifications_suppressed: 0,
            repairs_attempted: 0,
            repairs_deferred: 0,
            shares_applied: 0,
            pool_failures: 0,
            events,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ControllerError {
    #[error("controller engine is unresolved in the shared foundation")]
    Unresolved,
    #[error("controller state is invalid")]
    InvalidState,
    #[error("controller state could not be persisted")]
    Persistence,
    #[error("controller effect was denied")]
    Denied,
    #[error("controller runtime failed: {0}")]
    Runtime(#[from] RuntimeError),
}

/// Exact controller entry API. Implemented in `controller::engine`.
pub async fn run_cycle<S, R, C>(
    state: &S,
    runtime: &mut R,
    clock: &C,
) -> Result<CycleSummary, ControllerError>
where
    S: ControllerStatePort,
    R: RuntimePort,
    C: Clock,
{
    engine::run_cycle(state, runtime, clock).await
}

/// Compatibility/effect port for controller code that needs a probe convenience
/// while retaining the complete helper outcome.
pub trait ControllerHostPort {
    type Error: std::error::Error + Send + Sync + 'static;

    fn probe(
        &mut self,
        host: HostId,
    ) -> impl Future<Output = Result<ProbeReport, Self::Error>> + Send;

    fn run_helper(
        &mut self,
        target: ExecutionTarget,
        invocation: HelperInvocation,
        stdin: Option<Vec<u8>>,
        deadline: Duration,
    ) -> impl Future<Output = Result<HelperRun, Self::Error>> + Send;

    fn notify(
        &mut self,
        request: &NotifyRequest,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}
