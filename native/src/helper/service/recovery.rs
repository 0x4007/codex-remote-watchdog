//! Fail-closed socket-recovery orchestration beneath the helper service.

use super::{rpc_handshake, runtime_detail, HelperScope};
use crate::gateway::bound_socket_for_pid;
use crate::helper::support::{daemon_pid, profile_socket_for};
use crate::platform::valid_platform_pid;
use crate::runtime::{FixedOperation, RuntimePort, VerifiedSocketPath};
use std::fs;
use std::path::PathBuf;

#[derive(Default)]
pub(super) struct SocketRepairReport {
    pub(super) ok: bool,
    pub(super) healthy: bool,
    pub(super) attempted: bool,
    pub(super) detail: Option<String>,
    pub(super) repaired_to: Option<String>,
    pub(super) pid: Option<u32>,
    pub(super) relay: Option<String>,
}

fn socket_report(detail: impl Into<String>) -> SocketRepairReport {
    SocketRepairReport {
        detail: Some(detail.into()),
        ..Default::default()
    }
}

fn attempted_socket_report(detail: impl Into<String>) -> SocketRepairReport {
    SocketRepairReport {
        attempted: true,
        detail: Some(detail.into()),
        ..Default::default()
    }
}

async fn clear_stale_link<R: RuntimePort>(runtime: &mut R, has_target: bool) -> Option<String> {
    if !has_target {
        return None;
    }
    match runtime
        .fixed_operation(FixedOperation::ClearStalePrimarySocket)
        .await
    {
        Ok(output)
            if !output.timed_out
                && !output.stdout_truncated
                && !output.stderr_truncated
                && output.code == Some(0) =>
        {
            Some("stale published control socket removed".to_owned())
        }
        Ok(output) if output.timed_out => Some("stale socket clear timed out".to_owned()),
        Ok(_) => Some("stale socket clear failed".to_owned()),
        Err(error) => Some(runtime_detail(error)),
    }
}

pub(super) async fn repair_socket<R: RuntimePort>(
    scope: &HelperScope,
    runtime: &mut R,
) -> SocketRepairReport {
    let present = match runtime.socket_state(crate::host::ProfileId::Primary).await {
        Ok(present) => present,
        Err(_) => return socket_report("control socket state unknown"),
    };
    if present {
        if let Ok(relay) = rpc_handshake(runtime).await {
            return SocketRepairReport {
                healthy: true,
                relay,
                detail: Some("published socket answers".to_owned()),
                ..Default::default()
            };
        }
    }
    let published = profile_socket_for(scope, crate::host::ProfileId::Primary);
    let target = fs::read_link(&published)
        .ok()
        .map(|path| path.to_string_lossy().into_owned());
    let Some(pid) = daemon_pid(&scope.home) else {
        if !present && target.is_some() {
            return socket_report(
                clear_stale_link(runtime, true)
                    .await
                    .unwrap_or_else(|| "published control socket target is unknown".to_owned()),
            );
        }
        return socket_report("no proven daemon pid recorded");
    };
    if !valid_platform_pid(pid) {
        return attempted_socket_report("daemon pid is outside the platform process range");
    }
    let bound = match runtime
        .fixed_operation(FixedOperation::BoundSocketRead { daemon_pid: pid })
        .await
    {
        Ok(output) => {
            if output.timed_out {
                return attempted_socket_report("bound socket read timed out");
            }
            if output.stdout_truncated || output.stderr_truncated {
                return attempted_socket_report("bound socket read output was truncated");
            }
            if output.code != Some(0) {
                return attempted_socket_report("bound socket read failed");
            }
            let Some(bound) = bound_socket_for_pid(&output.stdout, pid) else {
                return attempted_socket_report("no unambiguous PID-bound control socket evidence");
            };
            bound
        }
        Err(error) => {
            return attempted_socket_report(runtime_detail(error));
        }
    };
    let candidate = match crate::gateway::socket_repair_target(
        false,
        target.as_deref(),
        Some(pid),
        Some(&bound),
    ) {
        crate::gateway::SocketRepairDecision::Repair { socket, .. } => socket,
        crate::gateway::SocketRepairDecision::None(reason) => {
            return attempted_socket_report(reason);
        }
    };
    let verified = match VerifiedSocketPath::new(PathBuf::from(&candidate)) {
        Ok(verified) => verified,
        Err(_) => return attempted_socket_report("bound control socket path is invalid"),
    };
    if fs::symlink_metadata(&published)
        .map(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
        .unwrap_or(false)
    {
        return attempted_socket_report("published control socket is a regular file");
    }
    let published_output = match runtime
        .fixed_operation(FixedOperation::PublishBoundSocket {
            daemon_pid: pid,
            socket: verified,
        })
        .await
    {
        Ok(output) => output,
        Err(error) => return attempted_socket_report(runtime_detail(error)),
    };
    if published_output.timed_out {
        return attempted_socket_report("bound socket publication timed out");
    }
    if published_output.stdout_truncated || published_output.stderr_truncated {
        return attempted_socket_report("bound socket publication output was truncated");
    }
    if published_output.code != Some(0) {
        return attempted_socket_report("bound socket publication failed");
    }
    let relay = match rpc_handshake(runtime).await {
        Ok(relay) => relay,
        Err(_) => {
            return attempted_socket_report("published socket did not answer after publication")
        }
    };
    SocketRepairReport {
        ok: true,
        healthy: false,
        attempted: true,
        detail: None,
        repaired_to: Some(candidate),
        pid: Some(pid),
        relay,
    }
}
