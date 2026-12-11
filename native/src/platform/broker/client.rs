//! Worker-side RuntimePort adapter and fixed error mapping.

use super::fixed::fixed_timeout;
use super::wire::{BrokerEnvelope, BrokerReply, BrokerRequest, BrokerResponse};
use super::IPC_GRACE;
use crate::host::{ExecutionTarget, ProfileId};
use crate::platform::ipc::{FdChannel, IpcError, Received};
use crate::process::ProcessOutput;
use crate::rpc::{RpcDeadlines, RpcSession};
use crate::runtime::{
    DaemonLauncherAction, FixedOperation, GatewayReadKind, HelperRun, HttpReply, NetworkRequest,
    RuntimeError, RuntimePort, VersionReadKind, NETWORK_DEADLINE,
};
use crate::verb::HelperInvocation;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerBootstrap {
    pub git_sha: String,
    pub policy_sha256: String,
    pub target: String,
    pub execution_target: String,
    pub role: String,
    pub args: Vec<String>,
}

pub struct BrokerRuntime {
    channel: FdChannel,
    next_id: u64,
}

impl BrokerRuntime {
    pub fn new(channel: FdChannel) -> Self {
        Self {
            channel,
            next_id: 1,
        }
    }

    pub async fn bootstrap(&mut self, nonce: String) -> Result<WorkerBootstrap, RuntimeError> {
        let received = self
            .call(BrokerRequest::Bootstrap { nonce }, Duration::from_secs(10))
            .await?;
        match received.value.response {
            BrokerResponse::Bootstrap {
                git_sha,
                policy_sha256,
                target,
                execution_target,
                role,
                args,
            } => Ok(WorkerBootstrap {
                git_sha,
                policy_sha256,
                target,
                execution_target,
                role,
                args,
            }),
            BrokerResponse::Error { code } => Err(error_from_code(&code)),
            _ => Err(RuntimeError::Protocol),
        }
    }

    #[doc(hidden)]
    #[cfg(debug_assertions)]
    pub async fn send_gateway_auth_status_without_receive(&mut self) -> Result<(), RuntimeError> {
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(RuntimeError::Protocol)?;
        let envelope = BrokerEnvelope {
            id,
            request: BrokerRequest::NetworkGatewayRead {
                kind: "auth-status".to_owned(),
            },
        };
        let mut channel = self.channel.try_clone().map_err(|_| RuntimeError::Io)?;
        channel
            .set_deadline(NETWORK_DEADLINE)
            .map_err(|_| RuntimeError::Io)?;
        channel.send(&envelope).map_err(map_ipc_error)
    }

    async fn call(
        &mut self,
        request: BrokerRequest,
        deadline: Duration,
    ) -> Result<Received<BrokerReply>, RuntimeError> {
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(RuntimeError::Protocol)?;
        let envelope = BrokerEnvelope { id, request };
        let mut channel = self.channel.try_clone().map_err(|_| RuntimeError::Io)?;
        let received: Received<BrokerReply> =
            tokio::task::spawn_blocking(move || channel.request(&envelope, deadline + IPC_GRACE))
                .await
                .map_err(|_| RuntimeError::Io)?
                .map_err(map_ipc_error)?;
        if received.value.id != id {
            return Err(RuntimeError::Protocol);
        }
        Ok(received)
    }
}

impl RuntimePort for BrokerRuntime {
    fn run_helper(
        &mut self,
        target: ExecutionTarget,
        invocation: HelperInvocation,
        stdin: Option<Vec<u8>>,
        deadline: Duration,
    ) -> impl std::future::Future<Output = Result<HelperRun, RuntimeError>> + Send {
        let args = invocation.remote_args();
        let deadline_ms = deadline.as_millis().min(u64::MAX as u128) as u64;
        async move {
            let received = self
                .call(
                    BrokerRequest::RunHelper {
                        target: target.into(),
                        args,
                        stdin,
                        deadline_ms,
                    },
                    deadline,
                )
                .await?;
            match received.value.response {
                BrokerResponse::Process { output } => Ok(HelperRun::from_process(output.into())),
                BrokerResponse::Error { code } => Err(error_from_code(&code)),
                _ => Err(RuntimeError::Protocol),
            }
        }
    }

    fn network(
        &mut self,
        request: NetworkRequest,
    ) -> impl std::future::Future<Output = Result<HttpReply, RuntimeError>> + Send {
        let body_limit = request.max_reply_body_bytes();
        let wire = match request {
            NetworkRequest::Usage {
                profile,
                access_token,
                expected_sha256,
            } => BrokerRequest::NetworkUsage {
                profile: profile.as_str().to_owned(),
                access_token,
                expected_sha256,
            },
            NetworkRequest::UsageCandidate { profile, envelope } => {
                BrokerRequest::NetworkUsageCandidate {
                    profile: profile.as_str().to_owned(),
                    envelope,
                }
            }
            NetworkRequest::LatestStableRelease => BrokerRequest::NetworkRelease,
            NetworkRequest::SystemOne { typed_request } => BrokerRequest::NetworkSystemOne {
                facts: (&typed_request.facts).into(),
            },
            NetworkRequest::Notify { request } => BrokerRequest::NetworkNotify {
                issue_key: request.issue_key,
                title: request.title,
                message: request.message,
                priority: request.priority,
                tags: request.tags,
            },
            NetworkRequest::GatewayRead { kind } => BrokerRequest::NetworkGatewayRead {
                kind: match kind {
                    GatewayReadKind::Models => "models",
                    GatewayReadKind::AuthStatus => "auth-status",
                    GatewayReadKind::Health => "health",
                    GatewayReadKind::AdminIdentity => "admin-identity",
                    GatewayReadKind::AdminCapacity => "admin-capacity",
                    GatewayReadKind::UpstreamHealth => "upstream-health",
                }
                .to_owned(),
            },
        };
        async move {
            let received = self.call(wire, NETWORK_DEADLINE).await?;
            match received.value.response {
                BrokerResponse::Http { reply, headers } => reply.into_reply(headers, body_limit),
                BrokerResponse::Error { code } => Err(error_from_code(&code)),
                _ => Err(RuntimeError::Protocol),
            }
        }
    }

    fn rpc(
        &mut self,
        profile: ProfileId,
    ) -> impl std::future::Future<Output = Result<RpcSession, RuntimeError>> + Send {
        async move {
            let received = self
                .call(
                    BrokerRequest::Rpc {
                        profile: profile.as_str().to_owned(),
                    },
                    Duration::from_secs(20),
                )
                .await?;
            match received.value.response {
                BrokerResponse::Rpc { role } if role == "rpc" => {
                    let descriptor: OwnedFd = received.descriptor.ok_or(RuntimeError::Protocol)?;
                    let standard = UnixStream::from(descriptor);
                    standard
                        .set_nonblocking(true)
                        .map_err(|_| RuntimeError::Io)?;
                    let stream =
                        tokio::net::UnixStream::from_std(standard).map_err(|_| RuntimeError::Io)?;
                    RpcSession::from_stream(stream, RpcDeadlines::default())
                        .await
                        .map_err(map_rpc_error)
                }
                BrokerResponse::Error { code } => Err(error_from_code(&code)),
                _ => Err(RuntimeError::Protocol),
            }
        }
    }

    fn socket_state(
        &mut self,
        profile: ProfileId,
    ) -> impl std::future::Future<Output = Result<bool, RuntimeError>> + Send {
        async move {
            let received = self
                .call(
                    BrokerRequest::SocketState {
                        profile: profile.as_str().to_owned(),
                    },
                    NETWORK_DEADLINE,
                )
                .await?;
            if received.descriptor.is_some() {
                return Err(RuntimeError::Protocol);
            }
            match received.value.response {
                BrokerResponse::SocketState { present } => Ok(present),
                BrokerResponse::Error { code } => Err(error_from_code(&code)),
                _ => Err(RuntimeError::Protocol),
            }
        }
    }

    fn fixed_operation(
        &mut self,
        operation: FixedOperation,
    ) -> impl std::future::Future<Output = Result<ProcessOutput, RuntimeError>> + Send {
        let wire = match &operation {
            FixedOperation::VersionRead { kind } => BrokerRequest::FixedVersion {
                managed: matches!(kind, VersionReadKind::ManagedPackage),
            },
            FixedOperation::NativeOwnerDaemonStart { profile } => BrokerRequest::FixedNativeOwner {
                start: true,
                profile: profile.as_str().to_owned(),
            },
            FixedOperation::NativeOwnerDaemonStop { profile } => BrokerRequest::FixedNativeOwner {
                start: false,
                profile: profile.as_str().to_owned(),
            },
            FixedOperation::NativeRemoteEnable { profile } => BrokerRequest::FixedNativeRemote {
                mode: "enable".to_owned(),
                profile: profile.as_str().to_owned(),
            },
            FixedOperation::NativeRemoteRecover { profile } => BrokerRequest::FixedNativeRemote {
                mode: "recover".to_owned(),
                profile: profile.as_str().to_owned(),
            },
            FixedOperation::NativeRemoteStop { profile } => BrokerRequest::FixedNativeRemote {
                mode: "stop".to_owned(),
                profile: profile.as_str().to_owned(),
            },
            FixedOperation::CodexUpdate => BrokerRequest::FixedCodexUpdate,
            FixedOperation::DaemonLauncher { action } => BrokerRequest::FixedDaemonLauncher {
                action: match action {
                    DaemonLauncherAction::Start => "start",
                    DaemonLauncherAction::Stop => "stop",
                    DaemonLauncherAction::Restart => "restart",
                    DaemonLauncherAction::Kickstart => "kickstart",
                }
                .to_owned(),
            },
            FixedOperation::GatewayListenerRead => BrokerRequest::FixedGatewayListenerRead,
            FixedOperation::GatewayJobRead => BrokerRequest::FixedGatewayJobRead,
            FixedOperation::GatewayUnitRead => BrokerRequest::FixedGatewayUnitRead,
            FixedOperation::GatewayEnsureStart => BrokerRequest::FixedGatewayEnsureStart,
            FixedOperation::GatewayRestart => BrokerRequest::FixedGatewayRestart,
            FixedOperation::BoundSocketRead { daemon_pid } => BrokerRequest::FixedBoundSocketRead {
                daemon_pid: *daemon_pid,
            },
            FixedOperation::PublishBoundSocket { daemon_pid, socket } => {
                BrokerRequest::FixedPublishBoundSocket {
                    daemon_pid: *daemon_pid,
                    socket: socket.as_path().to_string_lossy().into_owned(),
                }
            }
            FixedOperation::ClearStalePrimarySocket => BrokerRequest::FixedClearStalePrimarySocket,
            FixedOperation::MacGatewayDefinitionReload => {
                BrokerRequest::FixedMacGatewayDefinitionReload
            }
            FixedOperation::ExternalOnlyGatewayPoolRepair {
                profile,
                timeout_ms,
            } => BrokerRequest::FixedExternalOnlyGatewayPoolRepair {
                profile: profile.as_str().to_owned(),
                timeout_ms: *timeout_ms,
            },
        };
        let deadline = match &operation {
            FixedOperation::ExternalOnlyGatewayPoolRepair { timeout_ms, .. } => {
                Duration::from_millis((*timeout_ms).clamp(1, 120_000))
            }
            _ => fixed_timeout(&operation),
        };
        async move {
            let received = self.call(wire, deadline).await?;
            match received.value.response {
                BrokerResponse::Process { output } => Ok(output.into()),
                BrokerResponse::Error { code } => Err(error_from_code(&code)),
                _ => Err(RuntimeError::Protocol),
            }
        }
    }
}

fn map_ipc_error(error: IpcError) -> RuntimeError {
    match error {
        IpcError::FrameTooLarge => RuntimeError::Truncated,
        IpcError::Json(_) | IpcError::DescriptorContract => RuntimeError::Protocol,
        IpcError::Io(io)
            if io.kind() == std::io::ErrorKind::TimedOut
                || io.kind() == std::io::ErrorKind::WouldBlock =>
        {
            RuntimeError::Deadline
        }
        IpcError::Io(_) => RuntimeError::Io,
        IpcError::Timeout => RuntimeError::Deadline,
    }
}

fn map_rpc_error(error: crate::rpc::RpcError) -> RuntimeError {
    use crate::rpc::RpcError;
    match error {
        RpcError::ConnectTimeout
        | RpcError::HandshakeTimeout
        | RpcError::ReadTimeout
        | RpcError::WriteTimeout => RuntimeError::Deadline,
        RpcError::MessageTooLarge => RuntimeError::Truncated,
        RpcError::Framing | RpcError::Json(_) | RpcError::UpgradeStatus(_) => {
            RuntimeError::Protocol
        }
        RpcError::Closed | RpcError::Eof => RuntimeError::Transport,
        RpcError::Response { .. } | RpcError::Io(_) | RpcError::WebSocket(_) => {
            RuntimeError::Transport
        }
    }
}

pub(super) fn error_code(error: RuntimeError) -> &'static str {
    match error {
        RuntimeError::Unresolved => "unresolved",
        RuntimeError::Deadline => "deadline",
        RuntimeError::Denied => "denied",
        RuntimeError::MissingApiKey => "missing-api-key",
        RuntimeError::InvalidRequest => "invalid-request",
        RuntimeError::Transport => "transport",
        RuntimeError::Protocol => "protocol",
        RuntimeError::Truncated => "truncated",
        RuntimeError::Io => "io",
    }
}

fn error_from_code(code: &str) -> RuntimeError {
    match code {
        "unresolved" => RuntimeError::Unresolved,
        "deadline" => RuntimeError::Deadline,
        "denied" => RuntimeError::Denied,
        "missing-api-key" => RuntimeError::MissingApiKey,
        "invalid-request" => RuntimeError::InvalidRequest,
        "transport" => RuntimeError::Transport,
        "protocol" => RuntimeError::Protocol,
        "truncated" => RuntimeError::Truncated,
        _ => RuntimeError::Io,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_provider_key_roundtrips_without_becoming_permission_denial() {
        assert_eq!(
            error_from_code(error_code(RuntimeError::MissingApiKey)),
            RuntimeError::MissingApiKey
        );
        assert_eq!(
            error_from_code(error_code(RuntimeError::Denied)),
            RuntimeError::Denied
        );
    }

    use crate::platform::broker::wire::{BrokerEnvelope, BrokerReply, BrokerResponse};
    use std::os::fd::AsRawFd;

    #[tokio::test]
    async fn socket_state_refuses_an_attached_descriptor() {
        let (mut supervisor, worker) = FdChannel::pair().unwrap();
        let server = std::thread::spawn(move || {
            let bootstrap: BrokerEnvelope = supervisor.recv().unwrap().value;
            assert!(matches!(bootstrap.request, BrokerRequest::Bootstrap { .. }));
            supervisor
                .send(&BrokerReply {
                    id: 1,
                    response: BrokerResponse::Bootstrap {
                        git_sha: "a".repeat(40),
                        policy_sha256: "b".repeat(64),
                        target: "linux-arm64".to_owned(),
                        execution_target: "vps".to_owned(),
                        role: "helper".to_owned(),
                        args: vec!["probe".to_owned()],
                    },
                })
                .unwrap();
            let state: BrokerEnvelope = supervisor.recv().unwrap().value;
            assert!(matches!(state.request, BrokerRequest::SocketState { .. }));
            let file = std::fs::File::open("/dev/null").unwrap();
            supervisor
                .send_with_descriptor(
                    &BrokerReply {
                        id: 2,
                        response: BrokerResponse::SocketState { present: true },
                    },
                    Some(file.as_raw_fd()),
                )
                .unwrap();
        });

        let mut runtime = BrokerRuntime::new(worker);
        runtime.bootstrap("fixture".to_owned()).await.unwrap();
        assert_eq!(
            runtime.socket_state(ProfileId::Primary).await,
            Err(RuntimeError::Protocol)
        );
        server.join().unwrap();
    }
}
