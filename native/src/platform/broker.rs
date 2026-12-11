//! Finite per-invocation supervisor and its worker-side RuntimePort adapter.
//!
//! The worker can request only the closed `RuntimePort` vocabulary. The
//! supervisor resolves every request against the host/verb grant, constructs
//! fixed argv itself, applies one deadline, and never exposes a raw URL, shell,
//! executable path, or socket path to the worker. RPC responses transfer one
//! descriptor over the private channel.

mod client;
mod fixed;
mod home;
mod wire;

pub use client::{BrokerRuntime, WorkerBootstrap};

pub const MAX_BROKER_REQUESTS: usize = 128;
pub const MAX_BROKER_OUTPUT_BYTES: usize = 1024 * 1024;
const IPC_GRACE: Duration = Duration::from_secs(5);
const MAX_HELPER_EFFECT_MS: u64 = 240_000;
pub(crate) const BROKER_FAILURE_PREFIX: &str = "watchdog-broker-diagnostic ";
const MAX_USAGE_TOKEN_BYTES: usize = 16 * 1024;

use crate::host::{release_root, ExecutionTarget, ProfileId, HELPER_PROGRAM};
use crate::notifications::NotifyRequest;
use crate::platform::ipc::{FdChannel, IpcError};
use crate::platform::transport::Transport;
use crate::platform::{
    EndpointKind, EnforcedCapabilities, FixedOperationKind, PlatformRole, WorkerGrant,
};
use crate::process::{run_bounded, ProcessOutput, ProcessSpec};
use crate::runtime::{
    DaemonLauncherAction, FixedOperation, GatewayReadKind, HttpReply, NetworkRequest, RuntimeError,
    SystemOneRequest, VerifiedSocketPath, VersionReadKind,
};
use crate::ssh::{ssh_argv, SSH_PROGRAM};
use crate::verb::HelperInvocation;
use client::error_code;
use fixed::map_process_error;
use home::{
    connect_profile_socket, host_pin, profile_socket_state, read_gateway_admin_token,
    usage_account_from_profile, usage_candidate_from_import,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;
use wire::{BrokerEnvelope, BrokerReply, BrokerRequest, BrokerResponse};

fn emit_broker_failure(phase: &'static str, cause: &'static str, error: RuntimeError) {
    let error = match error {
        RuntimeError::Unresolved => "unresolved",
        RuntimeError::Deadline => "deadline",
        RuntimeError::Denied => "denied",
        RuntimeError::MissingApiKey => "missing-api-key",
        RuntimeError::InvalidRequest => "invalid_request",
        RuntimeError::Transport => "transport",
        RuntimeError::Protocol => "protocol",
        RuntimeError::Truncated => "truncated",
        RuntimeError::Io => "io",
    };
    if let Ok(line) = serde_json::to_string(&json!({
        "schema": 1,
        "phase": phase,
        "cause": cause,
        "error": error,
    })) {
        let _ = writeln!(std::io::stderr(), "{BROKER_FAILURE_PREFIX}{line}");
    }
}

#[doc(hidden)]
#[cfg(debug_assertions)]
pub fn send_test_process_reply(
    mut channel: FdChannel,
    id: u64,
    output: ProcessOutput,
) -> Result<(), IpcError> {
    channel.send(&BrokerReply {
        id,
        response: BrokerResponse::Process {
            output: output.into(),
        },
    })
}

#[doc(hidden)]
#[cfg(debug_assertions)]
pub fn recv_test_process_reply(mut channel: FdChannel) -> Result<ProcessOutput, RuntimeError> {
    let received = channel
        .recv::<BrokerReply>()
        .map_err(|_| RuntimeError::Protocol)?;
    match received.value.response {
        BrokerResponse::Process { output } => Ok(output.into()),
        _ => Err(RuntimeError::Protocol),
    }
}

#[doc(hidden)]
#[cfg(debug_assertions)]
pub fn send_test_http_reply(
    mut channel: FdChannel,
    id: u64,
    reply: HttpReply,
) -> Result<(), IpcError> {
    let (reply, headers) = reply.into();
    channel.send(&BrokerReply {
        id,
        response: BrokerResponse::Http { reply, headers },
    })
}

#[doc(hidden)]
#[cfg(debug_assertions)]
pub fn recv_test_http_reply(mut channel: FdChannel) -> Result<HttpReply, RuntimeError> {
    let received = channel
        .recv::<BrokerReply>()
        .map_err(|_| RuntimeError::Protocol)?;
    match received.value.response {
        BrokerResponse::Http { reply, headers } => (reply, headers).try_into(),
        _ => Err(RuntimeError::Protocol),
    }
}

#[cfg(debug_assertions)]
mod fixture_fixed;
#[cfg(debug_assertions)]
#[doc(hidden)]
pub use fixed::FixedFixturePhase;
#[cfg(debug_assertions)]
#[doc(hidden)]
pub use fixture_fixed::{FixedFixtureCall, FixedFixtureHandle, FixedFixtureStep};

pub struct Supervisor {
    grant: WorkerGrant,
    release: crate::host::NativeRelease,
    transport: Transport,
    bootstrap_nonce: Option<String>,
    #[cfg(debug_assertions)]
    fixture_fixed: Option<FixedFixtureHandle>,
    #[cfg(debug_assertions)]
    fixture_gateway_admin_token: Option<String>,
}

impl Supervisor {
    pub fn production(
        grant: WorkerGrant,
        release: crate::host::NativeRelease,
    ) -> Result<Self, RuntimeError> {
        Ok(Self {
            grant,
            release,
            transport: Transport::new(crate::platform::transport::Endpoints::production())?,
            bootstrap_nonce: None,
            #[cfg(debug_assertions)]
            fixture_fixed: None,
            #[cfg(debug_assertions)]
            fixture_gateway_admin_token: None,
        })
    }

    #[doc(hidden)]
    #[cfg(debug_assertions)]
    pub fn fixture(
        grant: WorkerGrant,
        release: crate::host::NativeRelease,
        transport: Transport,
    ) -> Self {
        Self {
            grant,
            release,
            transport,
            bootstrap_nonce: Some("fixture".to_owned()),
            fixture_fixed: None,
            fixture_gateway_admin_token: Some("fixture-admin".to_owned()),
        }
    }

    #[doc(hidden)]
    #[cfg(debug_assertions)]
    pub fn fixture_with_fixed_effects(
        grant: WorkerGrant,
        release: crate::host::NativeRelease,
        transport: Transport,
        steps: Vec<FixedFixtureStep>,
    ) -> Result<(Self, FixedFixtureHandle), RuntimeError> {
        let handle = FixedFixtureHandle::new(steps)?;
        let mut supervisor = Self::fixture(grant, release, transport);
        supervisor.fixture_fixed = Some(handle.clone());
        Ok((supervisor, handle))
    }

    pub(crate) fn with_bootstrap_nonce(mut self, nonce: String) -> Self {
        self.bootstrap_nonce = Some(nonce);
        self
    }

    pub async fn serve(mut self, mut channel: FdChannel) -> Result<(), RuntimeError> {
        let mut last_id = 0_u64;
        let mut authenticated = false;
        for _ in 0..MAX_BROKER_REQUESTS {
            let mut reader = match channel.try_clone() {
                Ok(reader) => reader,
                Err(_) => {
                    emit_broker_failure("receive", "io", RuntimeError::Io);
                    return Err(RuntimeError::Io);
                }
            };
            let received =
                match tokio::task::spawn_blocking(move || reader.recv::<BrokerEnvelope>()).await {
                    Ok(received) => received,
                    Err(_) => {
                        emit_broker_failure("receive", "io", RuntimeError::Io);
                        return Err(RuntimeError::Io);
                    }
                };
            let received = match received {
                Ok(received) => received,
                Err(error) if error.is_closed() => return Ok(()),
                Err(_) => {
                    emit_broker_failure("receive", "protocol", RuntimeError::Protocol);
                    return Err(RuntimeError::Protocol);
                }
            };
            let envelope = received.value;
            if envelope.id != last_id.saturating_add(1) {
                emit_broker_failure("request_order", "protocol", RuntimeError::Protocol);
                let _ = channel.send(&BrokerReply {
                    id: envelope.id,
                    response: BrokerResponse::Error {
                        code: "protocol".to_owned(),
                    },
                });
                return Err(RuntimeError::Protocol);
            }
            last_id = envelope.id;
            if !authenticated && !matches!(envelope.request, BrokerRequest::Bootstrap { .. }) {
                emit_broker_failure("authenticate", "denied", RuntimeError::Denied);
                let _ = channel.send(&BrokerReply {
                    id: envelope.id,
                    response: BrokerResponse::Error {
                        code: "denied".to_owned(),
                    },
                });
                return Err(RuntimeError::Denied);
            }
            let (response, descriptor) = match self.dispatch(envelope.request).await {
                Ok(response) => response,
                Err(error) => (
                    BrokerResponse::Error {
                        code: error_code(error).to_owned(),
                    },
                    None,
                ),
            };
            if !authenticated {
                if !matches!(response, BrokerResponse::Bootstrap { .. }) {
                    emit_broker_failure("authenticate", "denied", RuntimeError::Denied);
                    let _ = channel.send(&BrokerReply {
                        id: envelope.id,
                        response: BrokerResponse::Error {
                            code: "denied".to_owned(),
                        },
                    });
                    return Err(RuntimeError::Denied);
                }
                authenticated = true;
            }
            let reply = BrokerReply {
                id: envelope.id,
                response,
            };
            let mut send_channel = match channel.try_clone() {
                Ok(channel) => channel,
                Err(_) => {
                    emit_broker_failure("send", "io", RuntimeError::Io);
                    return Err(RuntimeError::Io);
                }
            };
            let send_result = tokio::task::spawn_blocking(move || {
                use std::os::fd::AsRawFd;
                let descriptor = descriptor.as_ref().map(|stream| stream.as_raw_fd());
                send_channel.send_with_descriptor(&reply, descriptor)
            })
            .await;
            let send_result = match send_result {
                Ok(result) => result,
                Err(_) => {
                    emit_broker_failure("send", "io", RuntimeError::Io);
                    return Err(RuntimeError::Io);
                }
            };
            if let Err(error) = send_result {
                let (phase, cause, error) = match error {
                    IpcError::Io(_) => ("send", "io", RuntimeError::Io),
                    _ => ("send", "protocol", RuntimeError::Protocol),
                };
                emit_broker_failure(phase, cause, error);
                return Err(error);
            }
        }
        emit_broker_failure("request_limit", "protocol", RuntimeError::Protocol);
        Err(RuntimeError::Protocol)
    }

    async fn dispatch(
        &mut self,
        request: BrokerRequest,
    ) -> Result<(BrokerResponse, Option<UnixStream>), RuntimeError> {
        match request {
            BrokerRequest::Bootstrap { nonce } => {
                if self.bootstrap_nonce.as_deref() != Some(nonce.as_str()) {
                    return Err(RuntimeError::Denied);
                }
                Ok((
                    BrokerResponse::Bootstrap {
                        git_sha: self.release.pin.git_sha.clone(),
                        policy_sha256: self.release.pin.policy_sha256.clone(),
                        target: self.release.pin.target.as_str().to_owned(),
                        execution_target: self.grant.target().as_str().to_owned(),
                        role: match self.grant.role() {
                            PlatformRole::Controller => "controller",
                            PlatformRole::Helper => "helper",
                            PlatformRole::Supervisor => "supervisor",
                            PlatformRole::Worker => "worker",
                        }
                        .to_owned(),
                        args: self
                            .grant
                            .invocation()
                            .map(HelperInvocation::remote_args)
                            .unwrap_or_default(),
                    },
                    None,
                ))
            }
            BrokerRequest::RunHelper {
                target,
                args,
                stdin,
                deadline_ms,
            } => {
                if self.grant.role() != PlatformRole::Controller
                    || deadline_ms == 0
                    || deadline_ms > MAX_HELPER_EFFECT_MS
                {
                    return Err(RuntimeError::Denied);
                }
                let target = ExecutionTarget::from(target);
                let invocation =
                    HelperInvocation::parse(&args).map_err(|_| RuntimeError::InvalidRequest)?;
                if invocation.remote_args() != args {
                    return Err(RuntimeError::InvalidRequest);
                }
                let output = self
                    .run_helper(
                        target,
                        &invocation,
                        stdin,
                        Duration::from_millis(deadline_ms),
                    )
                    .await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
            BrokerRequest::NetworkUsage {
                profile,
                access_token,
                expected_sha256,
            } => {
                self.allowed_endpoint(EndpointKind::Usage)?;
                if access_token.is_empty() || access_token.len() > MAX_USAGE_TOKEN_BYTES {
                    return Err(RuntimeError::InvalidRequest);
                }
                let profile = ProfileId::parse(&profile).ok_or(RuntimeError::InvalidRequest)?;
                let account_id = usage_account_from_profile(
                    &self.grant,
                    profile,
                    &expected_sha256,
                    &access_token,
                )?;
                let reply = self
                    .transport
                    .usage_with_account(access_token, Some(&account_id))
                    .await?;
                let (reply, headers) = reply.into();
                Ok((BrokerResponse::Http { reply, headers }, None))
            }
            BrokerRequest::NetworkUsageCandidate { profile, envelope } => {
                self.allowed_endpoint(EndpointKind::Usage)?;
                let profile = ProfileId::parse(&profile).ok_or(RuntimeError::InvalidRequest)?;
                let (access_token, account_id) =
                    usage_candidate_from_import(&self.grant, profile, &envelope)?;
                if access_token.is_empty() || access_token.len() > MAX_USAGE_TOKEN_BYTES {
                    return Err(RuntimeError::InvalidRequest);
                }
                let reply = self
                    .transport
                    .usage_with_account(access_token, Some(&account_id))
                    .await?;
                let (reply, headers) = reply.into();
                Ok((BrokerResponse::Http { reply, headers }, None))
            }
            BrokerRequest::NetworkRelease => {
                self.allowed_endpoint(EndpointKind::LatestStableRelease)?;
                let reply = self
                    .transport
                    .send(NetworkRequest::LatestStableRelease)
                    .await?;
                let (reply, headers) = reply.into();
                Ok((BrokerResponse::Http { reply, headers }, None))
            }
            BrokerRequest::NetworkSystemOne { facts } => {
                self.allowed_endpoint(EndpointKind::GatewayDecision)?;
                let reply = self
                    .transport
                    .send(NetworkRequest::SystemOne {
                        typed_request: SystemOneRequest {
                            facts: facts.into(),
                        },
                    })
                    .await?;
                let (reply, headers) = reply.into();
                Ok((BrokerResponse::Http { reply, headers }, None))
            }
            BrokerRequest::NetworkNotify {
                issue_key,
                title,
                message,
                priority,
                tags,
            } => {
                self.allowed_endpoint(EndpointKind::Notify)?;
                let reply = self
                    .transport
                    .send(NetworkRequest::Notify {
                        request: NotifyRequest {
                            issue_key,
                            title,
                            message,
                            priority,
                            tags,
                        },
                    })
                    .await?;
                let (reply, headers) = reply.into();
                Ok((BrokerResponse::Http { reply, headers }, None))
            }
            BrokerRequest::NetworkGatewayRead { kind } => {
                self.allowed_endpoint(EndpointKind::GatewayRead)?;
                let kind = match kind.as_str() {
                    "models" => GatewayReadKind::Models,
                    "auth-status" => GatewayReadKind::AuthStatus,
                    "health" => GatewayReadKind::Health,
                    "admin-identity" => GatewayReadKind::AdminIdentity,
                    "admin-capacity" => GatewayReadKind::AdminCapacity,
                    "upstream-health" => GatewayReadKind::UpstreamHealth,
                    _ => return Err(RuntimeError::InvalidRequest),
                };
                if self.grant.invocation() == Some(&HelperInvocation::GatewayReload)
                    && kind != GatewayReadKind::AuthStatus
                {
                    return Err(RuntimeError::Denied);
                }
                if matches!(
                    kind,
                    GatewayReadKind::AdminIdentity
                        | GatewayReadKind::AdminCapacity
                        | GatewayReadKind::UpstreamHealth
                ) {
                    let token = match self.grant.target() {
                        ExecutionTarget::Remote(host) => {
                            #[cfg(debug_assertions)]
                            {
                                self.fixture_gateway_admin_token
                                    .clone()
                                    .or_else(|| read_gateway_admin_token(host))
                            }
                            #[cfg(not(debug_assertions))]
                            {
                                read_gateway_admin_token(host)
                            }
                        }
                        ExecutionTarget::LocalPi => None,
                    };
                    self.transport.set_gateway_admin_token(token);
                }
                let reply = self
                    .transport
                    .send(NetworkRequest::GatewayRead { kind })
                    .await?;
                let (reply, headers) = reply.into();
                Ok((BrokerResponse::Http { reply, headers }, None))
            }
            BrokerRequest::Rpc { profile } => {
                let profile = ProfileId::parse(&profile).ok_or(RuntimeError::InvalidRequest)?;
                if !self.grant.allows_rpc(profile) {
                    return Err(RuntimeError::Denied);
                }
                let stream = connect_profile_socket(&self.grant, profile).await?;
                Ok((
                    BrokerResponse::Rpc {
                        role: "rpc".to_owned(),
                    },
                    Some(stream),
                ))
            }
            BrokerRequest::SocketState { profile } => {
                let profile = ProfileId::parse(&profile).ok_or(RuntimeError::InvalidRequest)?;
                if !self.grant.allows_socket_metadata(profile) {
                    return Err(RuntimeError::Denied);
                }
                let present = profile_socket_state(&self.grant, profile)?;
                Ok((BrokerResponse::SocketState { present }, None))
            }
            BrokerRequest::FixedVersion { managed } => {
                let operation = FixedOperation::VersionRead {
                    kind: if managed {
                        VersionReadKind::ManagedPackage
                    } else {
                        VersionReadKind::Cli
                    },
                };
                self.fixed_allowed(&operation)?;
                let output = self.execute_fixed(&operation).await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
            BrokerRequest::FixedNativeOwner { start, profile } => {
                let profile = ProfileId::parse(&profile).ok_or(RuntimeError::InvalidRequest)?;
                let operation = if start {
                    FixedOperation::NativeOwnerDaemonStart { profile }
                } else {
                    FixedOperation::NativeOwnerDaemonStop { profile }
                };
                self.fixed_allowed(&operation)?;
                let output = self.execute_fixed(&operation).await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
            BrokerRequest::FixedNativeRemote { mode, profile } => {
                let profile = ProfileId::parse(&profile).ok_or(RuntimeError::InvalidRequest)?;
                let operation = match mode.as_str() {
                    "enable" => FixedOperation::NativeRemoteEnable { profile },
                    "recover" => FixedOperation::NativeRemoteRecover { profile },
                    "stop" => FixedOperation::NativeRemoteStop { profile },
                    _ => return Err(RuntimeError::InvalidRequest),
                };
                self.fixed_allowed(&operation)?;
                let output = self.execute_fixed(&operation).await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
            BrokerRequest::FixedCodexUpdate => {
                self.fixed_allowed(&FixedOperation::CodexUpdate)?;
                let output = self.execute_fixed(&FixedOperation::CodexUpdate).await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
            BrokerRequest::FixedDaemonLauncher { action } => {
                let action = match action.as_str() {
                    "start" => DaemonLauncherAction::Start,
                    "stop" => DaemonLauncherAction::Stop,
                    "restart" => DaemonLauncherAction::Restart,
                    "kickstart" => DaemonLauncherAction::Kickstart,
                    _ => return Err(RuntimeError::InvalidRequest),
                };
                let operation = FixedOperation::DaemonLauncher { action };
                self.fixed_allowed(&operation)?;
                let output = self.execute_fixed(&operation).await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
            BrokerRequest::FixedGatewayListenerRead => {
                let operation = FixedOperation::GatewayListenerRead;
                self.fixed_allowed(&operation)?;
                let output = self.execute_fixed(&operation).await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
            BrokerRequest::FixedGatewayJobRead => {
                let operation = FixedOperation::GatewayJobRead;
                self.fixed_allowed(&operation)?;
                let output = self.execute_fixed(&operation).await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
            BrokerRequest::FixedGatewayUnitRead => {
                let operation = FixedOperation::GatewayUnitRead;
                self.fixed_allowed(&operation)?;
                let output = self.execute_fixed(&operation).await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
            BrokerRequest::FixedGatewayEnsureStart => {
                let operation = FixedOperation::GatewayEnsureStart;
                self.fixed_allowed(&operation)?;
                let output = self.execute_fixed(&operation).await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
            BrokerRequest::FixedGatewayRestart => {
                let operation = FixedOperation::GatewayRestart;
                self.fixed_allowed(&operation)?;
                let output = self.execute_fixed(&operation).await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
            BrokerRequest::FixedBoundSocketRead { daemon_pid } => {
                let operation = FixedOperation::BoundSocketRead { daemon_pid };
                self.fixed_allowed(&operation)?;
                if !crate::platform::valid_platform_pid(daemon_pid) {
                    return Err(RuntimeError::InvalidRequest);
                }
                if self.current_daemon_pid()? != daemon_pid {
                    return Err(RuntimeError::Denied);
                }
                let output = self.execute_fixed(&operation).await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
            BrokerRequest::FixedPublishBoundSocket { daemon_pid, socket } => {
                let socket =
                    VerifiedSocketPath::new(PathBuf::from(socket)).map_err(|error| error)?;
                let operation = FixedOperation::PublishBoundSocket { daemon_pid, socket };
                self.fixed_allowed(&operation)?;
                if !crate::platform::valid_platform_pid(daemon_pid) {
                    return Err(RuntimeError::InvalidRequest);
                }
                if self.current_daemon_pid()? != daemon_pid {
                    return Err(RuntimeError::Denied);
                }
                let output = self.execute_fixed(&operation).await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
            BrokerRequest::FixedClearStalePrimarySocket => {
                let operation = FixedOperation::ClearStalePrimarySocket;
                self.fixed_allowed(&operation)?;
                let output = self.execute_fixed(&operation).await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
            BrokerRequest::FixedMacGatewayDefinitionReload => {
                let operation = FixedOperation::MacGatewayDefinitionReload;
                self.fixed_allowed(&operation)?;
                let output = self.execute_fixed(&operation).await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
            BrokerRequest::FixedExternalOnlyGatewayPoolRepair {
                profile,
                timeout_ms,
            } => {
                let profile = ProfileId::parse(&profile).ok_or(RuntimeError::InvalidRequest)?;
                let operation = FixedOperation::ExternalOnlyGatewayPoolRepair {
                    profile,
                    timeout_ms,
                };
                self.fixed_allowed(&operation)?;
                let output = self.execute_fixed(&operation).await?;
                Ok((
                    BrokerResponse::Process {
                        output: output.into(),
                    },
                    None,
                ))
            }
        }
    }

    fn allowed_endpoint(&self, kind: EndpointKind) -> Result<(), RuntimeError> {
        if self.grant.allows_endpoint(kind) {
            Ok(())
        } else {
            Err(RuntimeError::Denied)
        }
    }

    fn fixed_allowed(&self, operation: &FixedOperation) -> Result<(), RuntimeError> {
        if !self
            .grant
            .allows_fixed(FixedOperationKind::from_operation(operation))
            || !self.fixed_profile_authorized(operation)
        {
            return Err(RuntimeError::Denied);
        }
        let capabilities = EnforcedCapabilities::for_platform(self.grant.needs().iter().copied());
        capabilities
            .assert_operation(operation)
            .map_err(|_| RuntimeError::Denied)
    }

    fn fixed_profile_authorized(&self, operation: &FixedOperation) -> bool {
        match operation {
            FixedOperation::NativeOwnerDaemonStart { profile }
            | FixedOperation::NativeOwnerDaemonStop { profile } => matches!(
                self.grant.invocation(),
                Some(HelperInvocation::RefreshProfile { profile: selected }) if selected == profile
            ),
            FixedOperation::NativeRemoteEnable { profile }
            | FixedOperation::NativeRemoteRecover { profile }
            | FixedOperation::NativeRemoteStop { profile } => {
                *profile == ProfileId::Primary
                    && matches!(
                        self.grant.invocation(),
                        Some(HelperInvocation::Recover | HelperInvocation::RestartDaemon)
                    )
            }
            _ => true,
        }
    }

    async fn run_helper(
        &self,
        target: ExecutionTarget,
        invocation: &HelperInvocation,
        stdin: Option<Vec<u8>>,
        deadline: Duration,
    ) -> Result<ProcessOutput, RuntimeError> {
        if deadline.is_zero() {
            return Err(RuntimeError::InvalidRequest);
        }
        let spec = match target {
            ExecutionTarget::Remote(host) => {
                let pin = host_pin(&self.release.pin, host.native_target())?;
                let argv =
                    ssh_argv(host, &pin, invocation).map_err(|_| RuntimeError::InvalidRequest)?;
                ProcessSpec {
                    program: PathBuf::from(SSH_PROGRAM),
                    args: argv.into_iter().skip(1).collect(),
                    timeout: deadline,
                    stdin,
                    max_output_bytes: MAX_BROKER_OUTPUT_BYTES,
                    env: None,
                }
            }
            ExecutionTarget::LocalPi => {
                if self.release.pin.target != target.native_target() {
                    return Err(RuntimeError::Denied);
                }
                let helper = release_root(target.home(), &self.release.pin).join(HELPER_PROGRAM);
                let mut env = BTreeMap::new();
                env.insert("WATCHDOG_EXECUTION_TARGET".to_owned(), "pi".to_owned());
                ProcessSpec {
                    program: helper,
                    args: invocation.remote_args(),
                    timeout: deadline,
                    stdin,
                    max_output_bytes: MAX_BROKER_OUTPUT_BYTES,
                    env: Some(env),
                }
            }
        };
        run_bounded(&spec).await.map_err(map_process_error)
    }
}

#[cfg(test)]
mod tests;
