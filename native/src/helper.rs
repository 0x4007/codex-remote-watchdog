//! Helper boundary and complete retained 19-verb engine.
//!
//! `HelperScope` is a test seam and a copy of already-validated launch data; it
//! is not a trusted production constructor. Production dispatch always begins
//! with `HelperContext`, whose fields only the platform subtree can create.

use crate::protocol::HelperEnvelope;
use crate::runtime::{Clock, RuntimeError, RuntimePort, MAX_HELPER_STDIN_BYTES};
use crate::verb::{HelperInvocation, VerbNeed};
use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

pub use crate::platform::HelperContext;

mod config;
mod credential_ops;
mod gateway_ops;
mod probe;
mod service;
mod support;

pub use gateway_ops::host_gateway_evaluation;

#[derive(Clone, PartialEq, Eq)]
pub struct HelperRequest {
    pub invocation: HelperInvocation,
    /// Raw helper stdin can contain credential bytes for an explicitly allowed
    /// access-only path. Debug never prints it.
    pub stdin: Option<Vec<u8>>,
}

impl HelperRequest {
    pub fn new(invocation: HelperInvocation, stdin: Option<Vec<u8>>) -> Result<Self, HelperError> {
        let request = Self { invocation, stdin };
        request.validate()?;
        Ok(request)
    }

    pub fn validate(&self) -> Result<(), HelperError> {
        if self
            .stdin
            .as_ref()
            .is_some_and(|stdin| stdin.len() > MAX_HELPER_STDIN_BYTES)
        {
            return Err(HelperError::InvalidRequest);
        }
        Ok(())
    }
}

impl fmt::Debug for HelperRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelperRequest")
            .field("invocation", &self.invocation)
            .field("stdin_bytes", &self.stdin.as_ref().map(Vec::len))
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HelperError {
    #[error("helper engine is unresolved in the shared foundation")]
    Unresolved,
    #[error("helper request is invalid")]
    InvalidRequest,
    #[error("helper operation was denied")]
    Denied,
    #[error("helper runtime failed: {0}")]
    Runtime(#[from] RuntimeError),
}

/// Validated execution data used by the engine. Integration tests construct it
/// only with synthetic homes and fake ports; it cannot be converted back into a
/// platform-capability claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperScope {
    pub target: crate::host::ExecutionTarget,
    pub home: PathBuf,
    pub invocation: HelperInvocation,
    allowed: BTreeSet<VerbNeed>,
    #[cfg(debug_assertions)]
    gateway_fixture: bool,
}

impl HelperScope {
    pub fn fixture(
        target: crate::host::ExecutionTarget,
        home: impl Into<PathBuf>,
        invocation: HelperInvocation,
        allowed: impl IntoIterator<Item = VerbNeed>,
    ) -> Self {
        Self {
            target,
            home: home.into(),
            invocation,
            allowed: allowed.into_iter().collect(),
            #[cfg(debug_assertions)]
            gateway_fixture: false,
        }
    }

    /// Synthetic Mac reload scope; never available to production dispatch.
    #[doc(hidden)]
    #[cfg(debug_assertions)]
    pub fn fixture_gateway_reload(
        home: impl Into<PathBuf>,
        allowed: impl IntoIterator<Item = VerbNeed>,
    ) -> Result<Self, HelperError> {
        let home = home.into();
        if !cfg!(target_os = "macos") || !home.is_absolute() {
            return Err(HelperError::InvalidRequest);
        }
        let home = std::fs::canonicalize(home).map_err(|_| HelperError::InvalidRequest)?;
        if home == std::path::Path::new(crate::host::host_config(crate::HostId::Mac).home) {
            return Err(HelperError::InvalidRequest);
        }
        let mut scope = Self::fixture(
            crate::host::ExecutionTarget::Remote(crate::HostId::Mac),
            home,
            HelperInvocation::GatewayReload,
            allowed,
        );
        scope.gateway_fixture = true;
        Ok(scope)
    }

    fn from_context(context: &HelperContext) -> Self {
        Self {
            target: context.target(),
            home: context.home().to_path_buf(),
            invocation: context.invocation().clone(),
            allowed: crate::verb::ALL_VERBS
                .iter()
                .flat_map(|verb| crate::verb::verb_needs(*verb).iter().copied())
                .filter(|need| context.capabilities().allows(*need))
                .collect(),
            #[cfg(debug_assertions)]
            gateway_fixture: false,
        }
    }

    pub fn allows(&self, need: VerbNeed) -> bool {
        self.allowed.contains(&need)
    }

    pub fn host_name(&self) -> &'static str {
        self.target.as_str()
    }
}

/// Exact helper entry API. Active operations dispatch to real domain engines;
/// the retained `Unresolved` category is never returned by this function.
pub async fn dispatch<R, C>(
    context: &HelperContext,
    request: HelperRequest,
    runtime: &mut R,
    clock: &C,
) -> Result<HelperEnvelope, HelperError>
where
    R: RuntimePort,
    C: Clock,
{
    request.validate()?;
    if &request.invocation != context.invocation() {
        return Err(HelperError::InvalidRequest);
    }
    let scope = HelperScope::from_context(context);
    run_scope(&scope, request, runtime, clock).await
}

pub async fn run_scope<R, C>(
    scope: &HelperScope,
    request: HelperRequest,
    runtime: &mut R,
    clock: &C,
) -> Result<HelperEnvelope, HelperError>
where
    R: RuntimePort,
    C: Clock,
{
    request.validate()?;
    if request.invocation != scope.invocation {
        return Err(HelperError::InvalidRequest);
    }
    match request.invocation {
        HelperInvocation::Inspect => Ok(service::inspect(scope, runtime).await),
        HelperInvocation::Probe => Ok(probe::probe_envelope(scope, runtime, clock).await),
        HelperInvocation::Cycle => Ok(service::cycle(scope, runtime, clock).await),
        HelperInvocation::Validate { profile } => {
            Ok(service::validate(scope, profile, runtime, clock).await)
        }
        HelperInvocation::ValidateAll => Ok(service::validate_all(scope, runtime, clock).await),
        HelperInvocation::RefreshProfile { profile } => {
            Ok(service::refresh_profile(scope, profile, runtime, clock).await)
        }
        HelperInvocation::Adopt => {
            Ok(credential_ops::adopt(scope, request.stdin, runtime, clock).await)
        }
        HelperInvocation::Export { profile } => {
            Ok(credential_ops::export(scope, profile, request.stdin, runtime, clock).await)
        }
        HelperInvocation::Import {
            profile,
            expected_sha256,
            account_hash,
        } => Ok(credential_ops::import(
            scope,
            profile,
            expected_sha256.as_deref(),
            &account_hash,
            request.stdin,
            runtime,
            clock,
        )
        .await),
        HelperInvocation::Recover => Ok(service::recover(scope, runtime, clock).await),
        HelperInvocation::RestartDaemon => Ok(service::restart_daemon(scope, runtime, clock).await),
        HelperInvocation::Logs { lines } => Ok(service::logs(scope, lines)),
        HelperInvocation::Update => Ok(service::update(scope, runtime, clock).await),
        HelperInvocation::ConfigEnsure => Ok(config::config_ensure(scope, clock)),
        HelperInvocation::GatewayReload => {
            Ok(gateway_ops::gateway_reload(scope, runtime, clock).await)
        }
        HelperInvocation::GatewayPool => Ok(gateway_ops::gateway_pool(scope, runtime, clock).await),
        HelperInvocation::GatewayPoolRepair => {
            Ok(credential_ops::gateway_pool_repair(scope, request.stdin, runtime, clock).await)
        }
        HelperInvocation::GatewayEnsure => Ok(gateway_ops::gateway_ensure(scope, runtime).await),
        HelperInvocation::GatewayRestart => Ok(gateway_ops::gateway_restart(scope, runtime).await),
    }
}

pub(crate) fn envelope(
    op: &str,
    ok: bool,
    detail: Option<String>,
    fields: serde_json::Map<String, serde_json::Value>,
) -> HelperEnvelope {
    HelperEnvelope {
        op: Some(op.to_owned()),
        ok: Some(ok),
        detail,
        fields,
    }
}

pub(crate) fn gateway_unknown_pool(detail: impl Into<String>) -> crate::gateway::GatewayPoolFacts {
    crate::gateway::GatewayPoolFacts {
        state: crate::gateway::GatewayPoolState::Unknown,
        source: None,
        account_count: None,
        dead_slots: Vec::new(),
        slots: Vec::new(),
        empty: false,
        detail: Some(detail.into()),
        auth_health: None,
    }
}

pub(crate) fn refusal(op: &str) -> HelperEnvelope {
    envelope(
        op,
        false,
        Some(crate::credentials::LEGACY_CREDENTIAL_REFUSAL.to_owned()),
        serde_json::Map::new(),
    )
}
