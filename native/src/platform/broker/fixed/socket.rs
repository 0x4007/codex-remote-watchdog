//! PID-bound daemon-socket evidence, publication and exact stale-link clearing.

use super::{output, FixedFixturePhase, Supervisor, MAX_BROKER_OUTPUT_BYTES};
use crate::gateway::bound_socket_for_pid;
use crate::host::{profile_socket, ProfileId};
use crate::platform::valid_platform_pid;
use crate::process::{ProcessOutput, ProcessSpec};
use crate::runtime::{FixedOperation, RuntimeError, VerifiedSocketPath};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
struct LinkSnapshot {
    target: PathBuf,
    dev: u64,
    ino: u64,
    mtime: i64,
    mtime_nsec: i64,
}

impl Supervisor {
    pub(crate) fn current_daemon_pid(&self) -> Result<u32, RuntimeError> {
        let path = self
            .grant
            .home()
            .join(".codex/app-server-daemon/app-server.pid");
        let bytes = fs::read(path).map_err(|_| RuntimeError::InvalidRequest)?;
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| RuntimeError::InvalidRequest)?;
        value
            .get("pid")
            .and_then(serde_json::Value::as_u64)
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|pid| valid_platform_pid(*pid))
            .ok_or(RuntimeError::InvalidRequest)
    }
}

pub(super) fn read_spec(daemon_pid: u32) -> Result<ProcessSpec, RuntimeError> {
    if !valid_platform_pid(daemon_pid) {
        return Err(RuntimeError::InvalidRequest);
    }
    let lsof = if cfg!(target_os = "macos") {
        "/usr/sbin/lsof"
    } else {
        "/usr/bin/lsof"
    };
    Ok(ProcessSpec {
        program: PathBuf::from(lsof),
        args: vec![
            "-nP".to_owned(),
            "-p".to_owned(),
            daemon_pid.to_string(),
            "-a".to_owned(),
            "-U".to_owned(),
            "-Fn".to_owned(),
        ],
        timeout: Duration::from_secs(15),
        stdin: None,
        max_output_bytes: MAX_BROKER_OUTPUT_BYTES,
        env: Some(BTreeMap::new()),
    })
}

pub(super) async fn bound_socket_read(
    supervisor: &Supervisor,
    daemon_pid: u32,
) -> Result<ProcessOutput, RuntimeError> {
    if supervisor.current_daemon_pid()? != daemon_pid {
        return Err(RuntimeError::InvalidRequest);
    }
    let started = Instant::now();
    let read = supervisor
        .run_fixtureable_fixed_spec(
            &FixedOperation::BoundSocketRead { daemon_pid },
            FixedFixturePhase::Main,
            &read_spec(daemon_pid)?,
        )
        .await?;
    if read.timed_out || read.code != Some(0) || read.stdout_truncated {
        return Ok(read);
    }
    let Some(path) = bound_socket_for_pid(&read.stdout, daemon_pid) else {
        return Ok(output(
            Some(1),
            Vec::new(),
            b"bound socket evidence unavailable\n".to_vec(),
            started,
        ));
    };
    if VerifiedSocketPath::new(PathBuf::from(&path)).is_err() {
        return Ok(output(
            Some(1),
            Vec::new(),
            b"bound socket path is invalid\n".to_vec(),
            started,
        ));
    }
    Ok(output(
        Some(0),
        format!("p{daemon_pid}\nn{path}\n").into_bytes(),
        Vec::new(),
        started,
    ))
}

pub(super) async fn publish(
    supervisor: &Supervisor,
    daemon_pid: u32,
    socket: &Path,
) -> Result<ProcessOutput, RuntimeError> {
    let started = Instant::now();
    if supervisor.current_daemon_pid()? != daemon_pid
        || VerifiedSocketPath::new(socket.to_path_buf()).is_err()
    {
        return Err(RuntimeError::InvalidRequest);
    }
    let bound = match supervisor
        .run_fixtureable_fixed_spec(
            &FixedOperation::PublishBoundSocket {
                daemon_pid,
                socket: VerifiedSocketPath::new(socket.to_path_buf())?,
            },
            FixedFixturePhase::PublishSocketRecheck,
            &read_spec(daemon_pid)?,
        )
        .await
    {
        Ok(read) if !read.timed_out && read.code == Some(0) && !read.stdout_truncated => read,
        _ => {
            return Ok(output(
                Some(1),
                Vec::new(),
                b"bound socket evidence unavailable\n".to_vec(),
                started,
            ))
        }
    };
    let Some(bound_path) = bound_socket_for_pid(&bound.stdout, daemon_pid) else {
        return Ok(output(
            Some(1),
            Vec::new(),
            b"bound socket evidence unavailable\n".to_vec(),
            started,
        ));
    };
    if Path::new(&bound_path) != socket {
        return Ok(output(
            Some(1),
            Vec::new(),
            b"bound socket changed\n".to_vec(),
            started,
        ));
    }
    let socket_info = fs::symlink_metadata(socket).map_err(|_| RuntimeError::InvalidRequest)?;
    if socket_info.file_type().is_symlink()
        || !socket_info.file_type().is_socket()
        || socket_info.uid() != current_uid()
    {
        return Ok(output(
            Some(1),
            Vec::new(),
            b"bound socket metadata is unsafe\n".to_vec(),
            started,
        ));
    }
    let socket_dir = socket.parent().ok_or(RuntimeError::InvalidRequest)?;
    let dir_info = fs::symlink_metadata(socket_dir).map_err(|_| RuntimeError::InvalidRequest)?;
    if !dir_info.is_dir()
        || dir_info.file_type().is_symlink()
        || dir_info.uid() != current_uid()
        || dir_info.mode() & 0o022 != 0
    {
        return Ok(output(
            Some(1),
            Vec::new(),
            b"bound socket directory is unsafe\n".to_vec(),
            started,
        ));
    }
    let destination = profile_socket(supervisor.grant.home(), ProfileId::Primary);
    let destination_dir = destination.parent().ok_or(RuntimeError::InvalidRequest)?;
    let dest_dir_info =
        fs::symlink_metadata(destination_dir).map_err(|_| RuntimeError::InvalidRequest)?;
    if !dest_dir_info.is_dir()
        || dest_dir_info.file_type().is_symlink()
        || dest_dir_info.uid() != current_uid()
        || dest_dir_info.mode() & 0o022 != 0
    {
        return Ok(output(
            Some(1),
            Vec::new(),
            b"publication destination directory is unsafe\n".to_vec(),
            started,
        ));
    }
    let before = destination_snapshot(&destination)?;
    match replace_link_if_unchanged(&destination, before, socket) {
        Ok(true) => Ok(output(Some(0), Vec::new(), Vec::new(), started)),
        Ok(false) => Ok(output(
            Some(1),
            Vec::new(),
            b"publication destination changed\n".to_vec(),
            started,
        )),
        Err(_) => Ok(output(
            Some(1),
            Vec::new(),
            b"publication replace failed\n".to_vec(),
            started,
        )),
    }
}

pub(super) async fn clear_stale_primary(
    supervisor: &Supervisor,
) -> Result<ProcessOutput, RuntimeError> {
    let started = Instant::now();
    let destination = profile_socket(supervisor.grant.home(), ProfileId::Primary);
    let before = destination_snapshot(&destination)?;
    let Some(link) = before else {
        return Ok(output(
            Some(1),
            Vec::new(),
            b"published socket is absent\n".to_vec(),
            started,
        ));
    };
    let info = fs::symlink_metadata(&destination).map_err(|_| RuntimeError::InvalidRequest)?;
    if info.uid() != current_uid() {
        return Ok(output(
            Some(1),
            Vec::new(),
            b"published socket changed\n".to_vec(),
            started,
        ));
    }
    match clear_link_if_unchanged(&destination, Some(link)) {
        Ok(true) => Ok(output(Some(0), Vec::new(), Vec::new(), started)),
        Ok(false) => Ok(output(
            Some(1),
            Vec::new(),
            b"published socket changed\n".to_vec(),
            started,
        )),
        Err(_) => Ok(output(
            Some(1),
            Vec::new(),
            b"stale published socket clear failed\n".to_vec(),
            started,
        )),
    }
}

fn positively_absent_socket(target: &Path) -> bool {
    if VerifiedSocketPath::new(target.to_path_buf()).is_err() {
        return false;
    }
    let Some(marker) = target
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("codex-daemon-"))
        .and_then(|value| value.parse::<u32>().ok())
    else {
        return false;
    };
    valid_platform_pid(marker)
        && matches!(fs::symlink_metadata(target), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

fn clear_link_if_unchanged(
    destination: &Path,
    before: Option<LinkSnapshot>,
) -> Result<bool, RuntimeError> {
    let Some(expected) = before.as_ref() else {
        return Ok(false);
    };
    if !positively_absent_socket(&expected.target)
        || destination_snapshot(destination)? != before
        || !positively_absent_socket(&expected.target)
    {
        return Ok(false);
    }
    if fs::remove_file(destination).is_err() {
        return Err(RuntimeError::Io);
    }
    Ok(true)
}

fn replace_link_if_unchanged(
    destination: &Path,
    before: Option<LinkSnapshot>,
    target: &Path,
) -> Result<bool, RuntimeError> {
    if destination_snapshot(destination)? != before {
        return Ok(false);
    }
    let parent = destination.parent().ok_or(RuntimeError::InvalidRequest)?;
    let temp = parent.join(format!(
        ".app-server-control.watchdog-{}-{}",
        std::process::id(),
        nonce()
    ));
    std::os::unix::fs::symlink(target, &temp).map_err(|_| RuntimeError::Io)?;
    if destination_snapshot(destination)? != before {
        let _ = fs::remove_file(&temp);
        return Ok(false);
    }
    if fs::rename(&temp, destination).is_err() {
        let _ = fs::remove_file(&temp);
        return Err(RuntimeError::Io);
    }
    Ok(true)
}

fn destination_snapshot(path: &Path) -> Result<Option<LinkSnapshot>, RuntimeError> {
    let info = match fs::symlink_metadata(path) {
        Ok(info) => info,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(RuntimeError::InvalidRequest),
    };
    if !info.file_type().is_symlink() {
        return Err(RuntimeError::InvalidRequest);
    }
    let target = fs::read_link(path).map_err(|_| RuntimeError::InvalidRequest)?;
    Ok(Some(LinkSnapshot {
        target,
        dev: info.dev(),
        ino: info.ino(),
        mtime: info.mtime(),
        mtime_nsec: info.mtime_nsec(),
    }))
}

fn current_uid() -> u32 {
    // SAFETY: geteuid has no arguments and no failure mode.
    unsafe { libc::geteuid() }
}

fn nonce() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_link(name: &str, target: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::Builder::new()
            .prefix("wd-socket-fixed-")
            .tempdir_in("/tmp")
            .unwrap();
        let link = dir.path().join(name);
        std::os::unix::fs::symlink(target, &link).unwrap();
        (dir, link)
    }

    #[test]
    fn clear_requires_the_exact_unchanged_symlink_snapshot() {
        let (_dir, link) = temp_link("socket", "/tmp/codex-daemon-1/0123456789abcdef");
        let before = destination_snapshot(&link).unwrap();
        assert!(clear_link_if_unchanged(&link, before.clone()).unwrap());
        assert!(!link.exists());
        let (_dir2, link2) = temp_link("socket2", "/tmp/codex-daemon-1/0123456789abcdef");
        let before2 = destination_snapshot(&link2).unwrap();
        fs::remove_file(&link2).unwrap();
        std::os::unix::fs::symlink("/tmp/codex-daemon-1/fedcba9876543210", &link2).unwrap();
        assert!(!clear_link_if_unchanged(&link2, before2).unwrap());
        assert!(link2.is_symlink());
    }

    #[test]
    fn regular_file_destination_is_never_cleared_or_replaced() {
        let dir = tempfile::Builder::new()
            .prefix("wd-socket-regular-")
            .tempdir_in("/tmp")
            .unwrap();
        let path = dir.path().join("socket");
        fs::write(&path, b"regular").unwrap();
        assert!(destination_snapshot(&path).is_err());
    }

    #[test]
    fn replacement_refuses_a_concurrent_destination_change() {
        let (_dir, link) = temp_link("socket", "/tmp/codex-daemon-1/0123456789abcdef");
        let before = destination_snapshot(&link).unwrap();
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("/tmp/codex-daemon-1/fedcba9876543210", &link).unwrap();
        assert!(!replace_link_if_unchanged(
            &link,
            before,
            Path::new("/tmp/codex-daemon-1/aaaaaaaaaaaaaaaa"),
        )
        .unwrap());
    }
}
