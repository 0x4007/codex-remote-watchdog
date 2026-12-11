//! Platform entry, capability, and confinement boundary.
//!
//! This module freezes the role/handshake vocabulary and operation-to-need map.
//! It deliberately contains no successful confinement verifier and no unbounded
//! fallback: an unresolved backend returns a typed nonzero denial.

use crate::host::{
    profile_config_home, state_root, ExecutionTarget, ProfileId, ReleasePin, PROFILES,
};
use crate::runtime::GatewayReadKind;
use crate::runtime::{FixedOperation, NativeIdentity, VersionReadKind, NATIVE_PROTOCOL_VERSION};
use crate::verb::{verb_needs, HelperInvocation, VerbNeed};
use std::collections::BTreeSet;
use std::future::Future;
use std::path::{Path, PathBuf};

pub mod broker;
pub mod ipc;
pub mod launch;
pub mod linux;
pub mod macos;
pub mod release;
pub mod resource;
pub mod transport;

pub const UNRESOLVED_BACKEND_EXIT_CODE: i32 = 78;
pub const INVALID_ENTRYPOINT_EXIT_CODE: i32 = 64;
/// Conservative kernel PID ranges for the two supported production platforms.
/// Linux defaults to 4,194,304; Darwin PID_MAX is 99,999.
pub const MAX_PLATFORM_PID: u32 = if cfg!(target_os = "macos") {
    99_999
} else {
    4_194_304
};

pub fn valid_platform_pid(pid: u32) -> bool {
    pid > 0 && pid <= MAX_PLATFORM_PID
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlatformRole {
    Controller,
    Helper,
    Supervisor,
    Worker,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformHandshake {
    pub role: PlatformRole,
    pub identity: NativeIdentity,
}

impl PlatformHandshake {
    pub fn new(
        role: PlatformRole,
        release: ReleasePin,
        protocol_version: u32,
    ) -> Result<Self, PlatformError> {
        if protocol_version != NATIVE_PROTOCOL_VERSION {
            return Err(PlatformError::MixedProtocolIdentity);
        }
        Ok(Self {
            role,
            identity: NativeIdentity {
                release,
                protocol_version,
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnforcedCapabilities {
    capabilities: BTreeSet<VerbNeed>,
}

impl EnforcedCapabilities {
    /// Constructed only inside the platform subtree after enforcement starts.
    #[allow(dead_code)]
    fn for_platform(capabilities: impl IntoIterator<Item = VerbNeed>) -> Self {
        Self {
            capabilities: capabilities.into_iter().collect(),
        }
    }

    pub fn allows(&self, need: VerbNeed) -> bool {
        self.capabilities.contains(&need)
    }

    pub fn missing(&self, needs: &[VerbNeed]) -> Vec<VerbNeed> {
        needs
            .iter()
            .copied()
            .filter(|need| !self.allows(*need))
            .collect()
    }
}

/// Trusted helper launch context. Fields are private and construction is private
/// to the platform subtree, so engines cannot manufacture a claimed-enforced
/// context or decode one from remote JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperContext {
    target: ExecutionTarget,
    home: PathBuf,
    identity: NativeIdentity,
    capabilities: EnforcedCapabilities,
    invocation: HelperInvocation,
}

impl HelperContext {
    #[allow(dead_code)]
    fn from_platform(
        target: ExecutionTarget,
        home: PathBuf,
        release: ReleasePin,
        protocol_version: u32,
        capabilities: EnforcedCapabilities,
        invocation: HelperInvocation,
    ) -> Result<Self, PlatformError> {
        if protocol_version != NATIVE_PROTOCOL_VERSION {
            return Err(PlatformError::MixedProtocolIdentity);
        }
        if release.target != target.native_target() {
            return Err(PlatformError::MixedReleaseTarget);
        }
        let missing = capabilities.missing(verb_needs(invocation.verb()));
        if !missing.is_empty() {
            return Err(PlatformError::Capability(CapabilityDenial {
                operation: invocation.verb().as_str().to_owned(),
                need: missing[0],
                backend: ConfinementBackend::None,
                detail: "required capability is absent".to_owned(),
            }));
        }
        Ok(Self {
            target,
            home,
            identity: NativeIdentity {
                release,
                protocol_version,
            },
            capabilities,
            invocation,
        })
    }

    pub fn target(&self) -> ExecutionTarget {
        self.target
    }

    pub fn home(&self) -> &std::path::Path {
        &self.home
    }

    pub fn identity(&self) -> &NativeIdentity {
        &self.identity
    }

    pub fn capabilities(&self) -> &EnforcedCapabilities {
        &self.capabilities
    }

    pub fn invocation(&self) -> &HelperInvocation {
        &self.invocation
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfinementBackend {
    Bubblewrap,
    SandboxExec,
    Landlock,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnforcementStatus {
    Enforced,
    Unresolved,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfinementPlan {
    pub role: PlatformRole,
    /// Executable path of the selected backend. No backend is selected in F.
    pub backend_path: Option<PathBuf>,
    pub backend: ConfinementBackend,
    pub status: EnforcementStatus,
    pub needs: Vec<VerbNeed>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("capability {need:?} denied for {operation} by {backend:?}: {detail}")]
pub struct CapabilityDenial {
    pub operation: String,
    pub need: VerbNeed,
    pub backend: ConfinementBackend,
    pub detail: String,
}

impl CapabilityDenial {
    pub fn unresolved(operation: impl Into<String>, need: VerbNeed) -> Self {
        Self {
            operation: operation.into(),
            need,
            backend: ConfinementBackend::None,
            detail: "backend enforcement is not implemented in the shared foundation".to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlatformError {
    #[error("confinement backend is unresolved")]
    Unresolved,
    #[error("capability denied: {0}")]
    Capability(#[from] CapabilityDenial),
    #[error("entrypoint arguments are invalid")]
    InvalidEntrypoint,
    #[error("release target does not match the execution target")]
    MixedReleaseTarget,
    #[error("release protocol identity is mixed or unsupported")]
    MixedProtocolIdentity,
}

impl PlatformError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::InvalidEntrypoint => INVALID_ENTRYPOINT_EXIT_CODE,
            Self::Unresolved | Self::Capability(_) => UNRESOLVED_BACKEND_EXIT_CODE,
            Self::MixedReleaseTarget | Self::MixedProtocolIdentity => UNRESOLVED_BACKEND_EXIT_CODE,
        }
    }
}

/// Controller is a no-argument external entrypoint.
pub fn controller_entry_arguments(args: &[String]) -> Result<(), PlatformError> {
    if args.is_empty() {
        Ok(())
    } else {
        Err(PlatformError::InvalidEntrypoint)
    }
}

/// Helper accepts exactly the existing 19-verb vocabulary and no other flag or
/// operation. This does not replace OS enforcement.
pub fn helper_entry_arguments(args: &[String]) -> Result<HelperInvocation, PlatformError> {
    HelperInvocation::parse(args).map_err(|_| PlatformError::InvalidEntrypoint)
}

pub fn cycle_read_operations() -> [FixedOperation; 2] {
    [
        FixedOperation::GatewayListenerRead,
        FixedOperation::GatewayJobRead,
    ]
}

/// Operation-specific capability profile. The helper and platform must use this
/// same mapping rather than widening cycle or verb grants independently.
pub fn fixed_operation_needs(operation: &FixedOperation) -> &'static [VerbNeed] {
    use VerbNeed::*;
    match operation {
        FixedOperation::VersionRead {
            kind: VersionReadKind::Cli,
        }
        | FixedOperation::VersionRead {
            kind: VersionReadKind::ManagedPackage,
        } => &[CodexCredentialsRead, CodexBinary],
        FixedOperation::NativeOwnerDaemonStart { .. }
        | FixedOperation::NativeOwnerDaemonStop { .. } => {
            &[CodexCredentialsRead, Socket, CodexBinary]
        }
        FixedOperation::NativeRemoteEnable { .. }
        | FixedOperation::NativeRemoteRecover { .. }
        | FixedOperation::NativeRemoteStop { .. } => &[CodexCredentialsRead, Socket, CodexBinary],
        FixedOperation::CodexUpdate => &[CodexCredentialsRead, CodexBinary, Chatgpt],
        FixedOperation::DaemonLauncher { .. } => &[Launcher],
        FixedOperation::GatewayListenerRead
        | FixedOperation::GatewayJobRead
        | FixedOperation::GatewayUnitRead => &[ServiceRead],
        FixedOperation::GatewayEnsureStart | FixedOperation::GatewayRestart => &[ServiceTools],
        FixedOperation::BoundSocketRead { .. } => &[ProcessTable],
        FixedOperation::PublishBoundSocket { .. } => &[Socket, ProcessTable],
        FixedOperation::ClearStalePrimarySocket => &[Socket, ProcessTable],
        FixedOperation::MacGatewayDefinitionReload => &[ServiceTools],
        FixedOperation::ExternalOnlyGatewayPoolRepair { .. } => &[
            CodexCredentialsRead,
            CodexCredentialsWrite,
            ScriptRoot,
            ScriptWrite,
            Interpreter,
            Loopback,
            Chatgpt,
        ],
    }
}

impl EnforcedCapabilities {
    pub fn assert_operation(&self, operation: &FixedOperation) -> Result<(), CapabilityDenial> {
        let needs = fixed_operation_needs(operation);
        let missing = self.missing(needs);
        if let Some(need) = missing.first() {
            Err(CapabilityDenial::unresolved(
                fixed_operation_name(operation),
                *need,
            ))
        } else {
            Ok(())
        }
    }
}

fn fixed_operation_name(operation: &FixedOperation) -> &'static str {
    match operation {
        FixedOperation::VersionRead { .. } => "version-read",
        FixedOperation::NativeOwnerDaemonStart { .. } => "native-owner-daemon-start",
        FixedOperation::NativeOwnerDaemonStop { .. } => "native-owner-daemon-stop",
        FixedOperation::NativeRemoteEnable { .. } => "native-remote-enable",
        FixedOperation::NativeRemoteRecover { .. } => "native-remote-recover",
        FixedOperation::NativeRemoteStop { .. } => "native-remote-stop",
        FixedOperation::CodexUpdate => "codex-update",
        FixedOperation::DaemonLauncher { .. } => "daemon-launcher",
        FixedOperation::GatewayListenerRead => "gateway-listener-read",
        FixedOperation::GatewayJobRead => "gateway-job-read",
        FixedOperation::GatewayUnitRead => "gateway-unit-read",
        FixedOperation::GatewayEnsureStart => "gateway-ensure-start",
        FixedOperation::GatewayRestart => "gateway-restart",
        FixedOperation::BoundSocketRead { .. } => "bound-socket-read",
        FixedOperation::PublishBoundSocket { .. } => "publish-bound-socket",
        FixedOperation::ClearStalePrimarySocket => "clear-stale-primary-socket",
        FixedOperation::MacGatewayDefinitionReload => "mac-gateway-definition-reload",
        FixedOperation::ExternalOnlyGatewayPoolRepair { .. } => "external-gateway-pool-repair",
    }
}

/// Future platform verification. F has no implementation.
pub trait ConfinementVerifier {
    type Error: std::error::Error + Send + Sync + 'static;

    fn verify(
        &mut self,
        plan: &ConfinementPlan,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

/// Closed supervisor endpoints. A worker request carries no URL or host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EndpointKind {
    Usage,
    LatestStableRelease,
    GatewayDecision,
    Notify,
    GatewayRead,
}

/// Closed fixed-operation families. Every actual argv is constructed by the
/// trusted supervisor from this enum and fixed host constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FixedOperationKind {
    VersionCli,
    VersionManaged,
    NativeOwnerDaemonStart,
    NativeOwnerDaemonStop,
    NativeRemoteEnable,
    NativeRemoteRecover,
    NativeRemoteStop,
    CodexUpdate,
    DaemonLauncher,
    GatewayListenerRead,
    GatewayJobRead,
    GatewayUnitRead,
    GatewayEnsureStart,
    GatewayRestart,
    BoundSocketRead,
    PublishBoundSocket,
    ClearStalePrimarySocket,
    MacGatewayDefinitionReload,
    ExternalOnlyGatewayPoolRepair,
}

impl FixedOperationKind {
    pub fn from_operation(operation: &FixedOperation) -> Self {
        match operation {
            FixedOperation::VersionRead {
                kind: VersionReadKind::Cli,
            } => Self::VersionCli,
            FixedOperation::VersionRead {
                kind: VersionReadKind::ManagedPackage,
            } => Self::VersionManaged,
            FixedOperation::NativeOwnerDaemonStart { .. } => Self::NativeOwnerDaemonStart,
            FixedOperation::NativeOwnerDaemonStop { .. } => Self::NativeOwnerDaemonStop,
            FixedOperation::NativeRemoteEnable { .. } => Self::NativeRemoteEnable,
            FixedOperation::NativeRemoteRecover { .. } => Self::NativeRemoteRecover,
            FixedOperation::NativeRemoteStop { .. } => Self::NativeRemoteStop,
            FixedOperation::CodexUpdate => Self::CodexUpdate,
            FixedOperation::DaemonLauncher { .. } => Self::DaemonLauncher,
            FixedOperation::GatewayListenerRead => Self::GatewayListenerRead,
            FixedOperation::GatewayJobRead => Self::GatewayJobRead,
            FixedOperation::GatewayUnitRead => Self::GatewayUnitRead,
            FixedOperation::GatewayEnsureStart => Self::GatewayEnsureStart,
            FixedOperation::GatewayRestart => Self::GatewayRestart,
            FixedOperation::BoundSocketRead { .. } => Self::BoundSocketRead,
            FixedOperation::PublishBoundSocket { .. } => Self::PublishBoundSocket,
            FixedOperation::ClearStalePrimarySocket => Self::ClearStalePrimarySocket,
            FixedOperation::MacGatewayDefinitionReload => Self::MacGatewayDefinitionReload,
            FixedOperation::ExternalOnlyGatewayPoolRepair { .. } => {
                Self::ExternalOnlyGatewayPoolRepair
            }
        }
    }
}

/// Everything the trusted supervisor may hand to one confined worker. The
/// grant is derived from the exact host/role/verb, never from request JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerGrant {
    target: ExecutionTarget,
    home: PathBuf,
    role: PlatformRole,
    invocation: Option<HelperInvocation>,
    needs: Vec<VerbNeed>,
    read_roots: Vec<PathBuf>,
    write_roots: Vec<PathBuf>,
    endpoints: BTreeSet<EndpointKind>,
    fixed_operations: BTreeSet<FixedOperationKind>,
    rpc_profiles: BTreeSet<ProfileId>,
    metadata_profiles: BTreeSet<ProfileId>,
}

impl WorkerGrant {
    pub fn target(&self) -> ExecutionTarget {
        self.target
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn role(&self) -> PlatformRole {
        self.role
    }

    pub fn invocation(&self) -> Option<&HelperInvocation> {
        self.invocation.as_ref()
    }

    pub fn needs(&self) -> &[VerbNeed] {
        &self.needs
    }

    pub fn read_roots(&self) -> &[PathBuf] {
        &self.read_roots
    }

    pub fn write_roots(&self) -> &[PathBuf] {
        &self.write_roots
    }

    pub fn endpoints(&self) -> &BTreeSet<EndpointKind> {
        &self.endpoints
    }

    #[doc(hidden)]
    #[cfg(debug_assertions)]
    pub fn remove_fixed_for_fixture(&mut self, operation: FixedOperationKind) -> bool {
        self.fixed_operations.remove(&operation)
    }

    #[doc(hidden)]
    #[cfg(debug_assertions)]
    pub fn remove_rpc_for_fixture(&mut self, profile: ProfileId) -> bool {
        self.rpc_profiles.remove(&profile)
    }

    #[doc(hidden)]
    #[cfg(debug_assertions)]
    pub fn remove_endpoint_for_fixture(&mut self, endpoint: EndpointKind) -> bool {
        self.endpoints.remove(&endpoint)
    }

    pub fn fixed_operations(&self) -> &BTreeSet<FixedOperationKind> {
        &self.fixed_operations
    }

    pub fn rpc_profiles(&self) -> &BTreeSet<ProfileId> {
        &self.rpc_profiles
    }

    pub fn allows_endpoint(&self, kind: EndpointKind) -> bool {
        self.endpoints.contains(&kind)
    }

    pub fn allows_fixed(&self, kind: FixedOperationKind) -> bool {
        self.fixed_operations.contains(&kind)
    }

    pub fn allows_rpc(&self, profile: ProfileId) -> bool {
        self.rpc_profiles.contains(&profile)
    }

    pub fn metadata_profiles(&self) -> &BTreeSet<ProfileId> {
        &self.metadata_profiles
    }

    pub fn allows_socket_metadata(&self, profile: ProfileId) -> bool {
        self.metadata_profiles.contains(&profile)
    }
}

pub fn worker_grant(
    target: ExecutionTarget,
    role: PlatformRole,
    invocation: Option<HelperInvocation>,
) -> Result<WorkerGrant, PlatformError> {
    let (needs, endpoints, fixed_operations, rpc_profiles) = match role {
        PlatformRole::Controller => (
            vec![VerbNeed::CodexCredentialsRead, VerbNeed::CodexBinary],
            BTreeSet::from([
                EndpointKind::Usage,
                EndpointKind::LatestStableRelease,
                EndpointKind::GatewayDecision,
                EndpointKind::Notify,
                EndpointKind::GatewayRead,
            ]),
            BTreeSet::from([FixedOperationKind::VersionCli]),
            BTreeSet::from([ProfileId::Primary, ProfileId::Pavlovcik]),
        ),
        PlatformRole::Helper | PlatformRole::Worker => {
            let invocation = invocation
                .as_ref()
                .ok_or(PlatformError::InvalidEntrypoint)?;
            (
                verb_needs(invocation.verb()).to_vec(),
                BTreeSet::new(),
                BTreeSet::new(),
                BTreeSet::new(),
            )
        }
        PlatformRole::Supervisor => return Err(PlatformError::InvalidEntrypoint),
    };
    if role == PlatformRole::Helper || role == PlatformRole::Worker {
        let invocation = invocation
            .as_ref()
            .ok_or(PlatformError::InvalidEntrypoint)?;
        let mut needs = needs;
        if invocation.verb() == crate::verb::Verb::GatewayReload
            && !needs.contains(&VerbNeed::ServiceRead)
        {
            needs.push(VerbNeed::ServiceRead);
        }
        let mut endpoints = BTreeSet::new();
        if needs.contains(&VerbNeed::Chatgpt) {
            endpoints.insert(EndpointKind::Usage);
        }
        if needs.contains(&VerbNeed::Loopback) {
            endpoints.insert(EndpointKind::GatewayRead);
        }
        let fixed_operations = fixed_operations_for(invocation).into_iter().collect();
        let rpc_profiles = rpc_profiles_for(target, invocation, &needs)
            .into_iter()
            .collect();
        return finish_grant(
            target,
            role,
            Some(invocation.clone()),
            needs,
            endpoints,
            fixed_operations,
            rpc_profiles,
        );
    }
    finish_grant(
        target,
        role,
        invocation,
        needs,
        endpoints,
        fixed_operations,
        rpc_profiles,
    )
}

fn finish_grant(
    target: ExecutionTarget,
    role: PlatformRole,
    invocation: Option<HelperInvocation>,
    needs: Vec<VerbNeed>,
    endpoints: BTreeSet<EndpointKind>,
    fixed_operations: BTreeSet<FixedOperationKind>,
    rpc_profiles: BTreeSet<ProfileId>,
) -> Result<WorkerGrant, PlatformError> {
    let home = PathBuf::from(target.home());
    let mut read_roots = BTreeSet::new();
    let mut write_roots = BTreeSet::new();
    if needs.contains(&VerbNeed::CodexCredentialsRead) {
        if let Some(profiles) = read_profiles_for(role, invocation.as_ref()) {
            for profile in profiles {
                read_roots.insert(profile_config_home(&home, profile));
            }
        }
        read_roots.insert(state_root(&home));
        read_roots.insert(home.join(".codex/app-server-daemon"));
    }
    if needs.contains(&VerbNeed::CodexCredentialsWrite) {
        let selected = invocation.as_ref().and_then(selected_profile);
        match selected {
            Some(profile) => {
                write_roots.insert(profile_config_home(&home, profile));
            }
            None => {
                if matches!(
                    invocation.as_ref(),
                    Some(HelperInvocation::Adopt | HelperInvocation::GatewayPoolRepair)
                ) {
                    write_roots.insert(profile_config_home(&home, ProfileId::Primary));
                } else {
                    for profile in PROFILES {
                        write_roots.insert(profile_config_home(&home, profile.id));
                    }
                }
            }
        }
        write_roots.insert(state_root(&home));
    }
    if needs.contains(&VerbNeed::ScriptRoot) {
        read_roots.insert(PathBuf::from(host_gateway_repo(target)));
    }
    if target == ExecutionTarget::Remote(crate::HostId::Mac)
        && needs.contains(&VerbNeed::ServiceRead)
        && matches!(
            invocation.as_ref(),
            Some(HelperInvocation::Cycle | HelperInvocation::GatewayReload)
        )
    {
        read_roots.insert(PathBuf::from(crate::gateway::GATEWAY_PLIST_PATH));
    }
    if needs.contains(&VerbNeed::ScriptWrite) {
        write_roots.insert(PathBuf::from(host_gateway_repo(target)));
    }
    if role == PlatformRole::Controller
        || invocation.as_ref().is_some_and(|invocation| {
            matches!(
                invocation,
                HelperInvocation::Recover
                    | HelperInvocation::RestartDaemon
                    | HelperInvocation::GatewayReload
            )
        })
    {
        write_roots.insert(state_root(&home));
    }
    // Inspect has narrow read-only metadata visibility but no Rpc permission.
    // Other helper predicates use exactly the profiles already selected for
    // their existing RPC path.
    let mut metadata_profiles = rpc_profiles.clone();
    if role != PlatformRole::Controller && invocation.as_ref() == Some(&HelperInvocation::Inspect) {
        metadata_profiles.insert(ProfileId::Primary);
    }
    let grant = WorkerGrant {
        target,
        home,
        role,
        invocation,
        needs,
        read_roots: read_roots.into_iter().collect(),
        write_roots: write_roots.into_iter().collect(),
        endpoints,
        fixed_operations,
        rpc_profiles,
        metadata_profiles,
    };
    validate_grant_paths(&grant)?;
    Ok(grant)
}

#[doc(hidden)]
#[cfg(debug_assertions)]
pub fn grant_for_fixture(
    home: PathBuf,
    target: ExecutionTarget,
    role: PlatformRole,
    invocation: HelperInvocation,
    read_roots: Vec<PathBuf>,
    write_roots: Vec<PathBuf>,
) -> WorkerGrant {
    let mut grant = worker_grant(target, role, Some(invocation)).expect("fixture grant");
    grant.home = home;
    grant.read_roots = read_roots;
    grant.write_roots = write_roots;
    grant
}

fn read_profiles_for(
    role: PlatformRole,
    invocation: Option<&HelperInvocation>,
) -> Option<Vec<ProfileId>> {
    if role == PlatformRole::Controller {
        return Some(PROFILES.iter().map(|profile| profile.id).collect());
    }
    let invocation = invocation?;
    match invocation {
        HelperInvocation::Logs { .. } => None,
        HelperInvocation::Inspect
        | HelperInvocation::Probe
        | HelperInvocation::Cycle
        | HelperInvocation::ValidateAll => {
            Some(PROFILES.iter().map(|profile| profile.id).collect())
        }
        HelperInvocation::Validate { profile }
        | HelperInvocation::RefreshProfile { profile }
        | HelperInvocation::Export { profile }
        | HelperInvocation::Import { profile, .. } => Some(vec![*profile]),
        HelperInvocation::Adopt | HelperInvocation::GatewayPoolRepair => {
            Some(vec![ProfileId::Primary])
        }
        HelperInvocation::ConfigEnsure
        | HelperInvocation::Recover
        | HelperInvocation::RestartDaemon
        | HelperInvocation::Update
        | HelperInvocation::GatewayReload
        | HelperInvocation::GatewayPool
        | HelperInvocation::GatewayEnsure
        | HelperInvocation::GatewayRestart => Some(vec![ProfileId::Primary]),
    }
}

fn selected_profile(invocation: &HelperInvocation) -> Option<ProfileId> {
    match invocation {
        HelperInvocation::Validate { profile }
        | HelperInvocation::RefreshProfile { profile }
        | HelperInvocation::Export { profile }
        | HelperInvocation::Import { profile, .. } => Some(*profile),
        HelperInvocation::ConfigEnsure => Some(ProfileId::Primary),
        _ => None,
    }
}

fn host_gateway_repo(target: ExecutionTarget) -> &'static str {
    match target {
        ExecutionTarget::Remote(host) => crate::host::host_config(host).gateway_repo,
        ExecutionTarget::LocalPi => "/var/empty",
    }
}

fn rpc_profiles_for(
    target: ExecutionTarget,
    invocation: &HelperInvocation,
    needs: &[VerbNeed],
) -> Vec<ProfileId> {
    let selected = match invocation {
        HelperInvocation::Validate { profile }
        | HelperInvocation::RefreshProfile { profile }
        | HelperInvocation::Export { profile }
        | HelperInvocation::Import { profile, .. } => Some(*profile),
        _ => None,
    };
    if invocation == &HelperInvocation::Adopt {
        return vec![ProfileId::Primary];
    }
    if needs.contains(&VerbNeed::ProfileSockets) {
        if let Some(profile) = selected {
            return vec![profile];
        }
        return match target {
            ExecutionTarget::Remote(_) | ExecutionTarget::LocalPi => {
                PROFILES.iter().map(|profile| profile.id).collect()
            }
        };
    }
    if needs.contains(&VerbNeed::Socket) {
        return vec![selected.unwrap_or(ProfileId::Primary)];
    }
    Vec::new()
}

fn fixed_operations_for(invocation: &HelperInvocation) -> Vec<FixedOperationKind> {
    use crate::verb::Verb;
    use FixedOperationKind::*;
    let mut operations = Vec::new();
    match invocation.verb() {
        Verb::Inspect
        | Verb::Validate
        | Verb::ValidateAll
        | Verb::Adopt
        | Verb::Export
        | Verb::Import
        | Verb::Logs
        | Verb::ConfigEnsure
        | Verb::GatewayPool => {}
        Verb::Probe => {
            operations.push(VersionCli);
            operations.push(VersionManaged);
        }
        Verb::Cycle => {
            operations.push(VersionCli);
            operations.push(VersionManaged);
            operations.push(GatewayListenerRead);
            operations.push(GatewayJobRead);
            operations.push(GatewayUnitRead);
        }
        Verb::RefreshProfile => {}
        Verb::Recover => {
            operations.push(VersionCli);
            operations.push(VersionManaged);
            operations.push(DaemonLauncher);
            operations.push(NativeRemoteEnable);
            operations.push(NativeRemoteRecover);
            operations.push(BoundSocketRead);
            operations.push(PublishBoundSocket);
            operations.push(ClearStalePrimarySocket);
            operations.push(GatewayListenerRead);
        }
        Verb::RestartDaemon => {
            operations.push(VersionCli);
            operations.push(VersionManaged);
            operations.push(DaemonLauncher);
            operations.push(NativeRemoteStop);
            operations.push(NativeRemoteRecover);
        }
        Verb::Update => {
            operations.push(VersionCli);
            operations.push(VersionManaged);
            operations.push(CodexUpdate);
        }
        Verb::GatewayReload => {
            operations.push(GatewayListenerRead);
            operations.push(GatewayJobRead);
            operations.push(MacGatewayDefinitionReload);
        }
        Verb::GatewayPoolRepair => operations.push(ExternalOnlyGatewayPoolRepair),
        Verb::GatewayEnsure => {
            operations.push(GatewayUnitRead);
            operations.push(GatewayJobRead);
            operations.push(GatewayEnsureStart);
        }
        Verb::GatewayRestart => {
            operations.push(GatewayUnitRead);
            operations.push(GatewayJobRead);
            operations.push(GatewayRestart);
        }
    }
    operations
}

fn validate_grant_paths(grant: &WorkerGrant) -> Result<(), PlatformError> {
    let home = grant.home.as_path();
    let canonical_home = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    for root in grant.read_roots.iter().chain(grant.write_roots.iter()) {
        if !root.is_absolute() || !root.starts_with(home) {
            return Err(PlatformError::InvalidEntrypoint);
        }
        let text = root.to_string_lossy();
        if text.contains('\0') || text.split('/').any(|part| part == "..") {
            return Err(PlatformError::InvalidEntrypoint);
        }
        if root.exists() {
            let canonical =
                std::fs::canonicalize(root).map_err(|_| PlatformError::InvalidEntrypoint)?;
            if !canonical.starts_with(&canonical_home) {
                return Err(PlatformError::InvalidEntrypoint);
            }
        }
    }
    Ok(())
}

pub fn endpoint_for(request: &crate::runtime::NetworkRequest) -> EndpointKind {
    match request {
        crate::runtime::NetworkRequest::Usage { .. }
        | crate::runtime::NetworkRequest::UsageCandidate { .. } => EndpointKind::Usage,
        crate::runtime::NetworkRequest::LatestStableRelease => EndpointKind::LatestStableRelease,
        crate::runtime::NetworkRequest::SystemOne { .. } => EndpointKind::GatewayDecision,
        crate::runtime::NetworkRequest::Notify { .. } => EndpointKind::Notify,
        crate::runtime::NetworkRequest::GatewayRead {
            kind:
                GatewayReadKind::Models
                | GatewayReadKind::AuthStatus
                | GatewayReadKind::Health
                | GatewayReadKind::AdminIdentity
                | GatewayReadKind::AdminCapacity
                | GatewayReadKind::UpstreamHealth,
        } => EndpointKind::GatewayRead,
    }
}

#[cfg(test)]
mod tests;
