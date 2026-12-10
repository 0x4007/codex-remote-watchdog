//! Fixed profile-socket connection, usage identity and local environment reads.

use crate::credentials::AccessOwnerHost;
use crate::host::{
    host_config, profile_config_home, profile_socket, HostId, ProfileId, ReleasePin,
};
use crate::platform::WorkerGrant;
use crate::runtime::{RuntimeError, VerifiedSocketPath};
use std::fs::{self, Metadata, OpenOptions};
use std::io::Read;
use std::mem::size_of;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

const PID_RECORD_MAX_BYTES: u64 = 4 * 1024;

/// Read-only presence for one fixed profile control socket. This uses the same
/// canonical, PID-record, owner and private-mode authority as the RPC path; it
/// never connects, upgrades, or transfers a descriptor.
pub(super) fn profile_socket_state(
    grant: &WorkerGrant,
    profile: ProfileId,
) -> Result<bool, RuntimeError> {
    if !grant.allows_socket_metadata(profile) {
        return Err(RuntimeError::Denied);
    }
    let home = grant.home();
    let path = profile_socket(home, profile);
    let link_metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(RuntimeError::Io),
    };
    let canonical = match fs::canonicalize(&path) {
        Ok(canonical) => canonical,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(RuntimeError::Io),
    };
    let canonical_home = fs::canonicalize(home).map_err(|_| RuntimeError::Io)?;

    if link_metadata.file_type().is_socket() {
        if !canonical.starts_with(&canonical_home) {
            return Err(RuntimeError::Denied);
        }
        return Ok(fs::metadata(&canonical)
            .map_err(|_| RuntimeError::Io)?
            .file_type()
            .is_socket());
    }
    if !link_metadata.file_type().is_symlink() {
        return Ok(false);
    }

    let target = match fs::metadata(&canonical) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(RuntimeError::Io),
    };
    if !target.file_type().is_socket() {
        return Ok(false);
    }
    if canonical.starts_with(&canonical_home) {
        return Ok(true);
    }

    let link_target = fs::read_link(&path).map_err(|_| RuntimeError::Io)?;
    validate_external_socket(
        grant,
        profile,
        &link_metadata,
        &link_target,
        &canonical,
        &canonical_home,
    )?;
    Ok(true)
}

pub(super) async fn connect_profile_socket(
    grant: &WorkerGrant,
    profile: ProfileId,
) -> Result<UnixStream, RuntimeError> {
    connect_profile_socket_with_deadline(
        grant,
        profile,
        crate::rpc::RpcDeadlines::default().connect,
    )
    .await
}

async fn connect_profile_socket_with_deadline(
    grant: &WorkerGrant,
    profile: ProfileId,
    deadline: std::time::Duration,
) -> Result<UnixStream, RuntimeError> {
    if !grant.allows_rpc(profile) {
        return Err(RuntimeError::Denied);
    }
    let home = grant.home();
    let path = profile_socket(home, profile);
    let link_metadata = fs::symlink_metadata(&path).map_err(|_| RuntimeError::Io)?;
    let canonical = fs::canonicalize(&path).map_err(|_| RuntimeError::Io)?;
    let canonical_home = fs::canonicalize(home).map_err(|_| RuntimeError::Io)?;

    if link_metadata.file_type().is_socket() {
        if !canonical.starts_with(&canonical_home) {
            return Err(RuntimeError::Denied);
        }
        require_socket_metadata(&canonical)?;
        return connect_unix_bounded(&canonical, deadline).await;
    }
    if !link_metadata.file_type().is_symlink() {
        return Err(RuntimeError::InvalidRequest);
    }

    // Preserve the predecessor's accepted in-home symlink behavior.
    if canonical.starts_with(&canonical_home) {
        require_socket_metadata(&canonical)?;
        return connect_unix_bounded(&canonical, deadline).await;
    }

    let link_target = fs::read_link(&path).map_err(|_| RuntimeError::Io)?;
    let external = validate_external_socket(
        grant,
        profile,
        &link_metadata,
        &link_target,
        &canonical,
        &canonical_home,
    )?;
    let stream = connect_unix_bounded(&canonical, deadline).await?;
    let (peer_pid, peer_uid) = peer_pid_uid(&stream)?;
    match &external.record {
        RecordEvidence::Validated { pid, identity } => {
            if peer_pid != *pid || peer_uid != effective_uid() {
                return Err(RuntimeError::Denied);
            }
            // The daemon may have restarted while this descriptor was being
            // connected. Re-read the same fixed record and verify both the PID
            // and file identity before the descriptor is transferred.
            read_pid_record_matching(&external.record_path, *pid)?;
            let current_record =
                fs::symlink_metadata(&external.record_path).map_err(|_| RuntimeError::Denied)?;
            if NodeIdentity::from_metadata(&current_record) != *identity {
                return Err(RuntimeError::Denied);
            }
        }
        #[cfg(target_os = "linux")]
        RecordEvidence::Missing => {
            if peer_uid != effective_uid() || !crate::platform::valid_platform_pid(peer_pid) {
                return Err(RuntimeError::Denied);
            }
            let (again_pid, again_uid) = peer_pid_uid(&stream)?;
            if again_pid != peer_pid || again_uid != peer_uid {
                return Err(RuntimeError::Denied);
            }
            if !record_is_missing(&external.record_path)? {
                return Err(RuntimeError::Denied);
            }
        }
    }
    recheck_external_identity(&path, &external)?;
    Ok(stream)
}

async fn connect_unix_bounded(
    path: &Path,
    deadline: std::time::Duration,
) -> Result<UnixStream, RuntimeError> {
    connected_stream_with_deadline(tokio::net::UnixStream::connect(path), deadline).await
}

async fn connected_stream_with_deadline(
    connect: impl std::future::Future<Output = std::io::Result<tokio::net::UnixStream>>,
    deadline: std::time::Duration,
) -> Result<UnixStream, RuntimeError> {
    let stream = tokio::time::timeout(deadline, connect)
        .await
        .map_err(|_| RuntimeError::Deadline)?
        .map_err(|_| RuntimeError::Io)?;
    stream.into_std().map_err(|_| RuntimeError::Io)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NodeIdentity {
    device: u64,
    inode: u64,
    uid: u32,
    mode: u32,
}

impl NodeIdentity {
    fn from_metadata(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            uid: metadata.uid(),
            mode: metadata.mode(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordEvidence {
    Validated {
        pid: u32,
        identity: NodeIdentity,
    },
    #[cfg(target_os = "linux")]
    Missing,
}

struct ExternalSocket {
    record_path: PathBuf,
    record: RecordEvidence,
    identity: SocketIdentity,
}

struct SocketIdentity {
    link_target: PathBuf,
    canonical: PathBuf,
    parent_path: PathBuf,
    link: NodeIdentity,
    parent: NodeIdentity,
    socket: NodeIdentity,
}

fn validate_external_socket(
    grant: &WorkerGrant,
    profile: ProfileId,
    link_metadata: &Metadata,
    link_target: &Path,
    canonical: &Path,
    canonical_home: &Path,
) -> Result<ExternalSocket, RuntimeError> {
    if !link_target.is_absolute() || canonical.starts_with(canonical_home) {
        return Err(RuntimeError::Denied);
    }
    require_owned(link_metadata, effective_uid())?;
    let directory_pid = verified_socket_pid(link_target).ok_or(RuntimeError::Denied)?;
    let canonical_link = fs::canonicalize(link_target).map_err(|_| RuntimeError::Denied)?;
    let canonical_pid = verified_socket_pid(canonical).ok_or(RuntimeError::Denied)?;
    if canonical_link != canonical || canonical_pid != directory_pid {
        return Err(RuntimeError::Denied);
    }

    let tmp_root = fs::canonicalize("/tmp").map_err(|_| RuntimeError::Denied)?;
    let expected_directory = tmp_root.join(format!("codex-daemon-{directory_pid}"));
    if canonical.parent() != Some(expected_directory.as_path())
        || canonical.file_name() != link_target.file_name()
    {
        return Err(RuntimeError::Denied);
    }
    let directory = fs::symlink_metadata(&expected_directory).map_err(|_| RuntimeError::Denied)?;
    if !directory.is_dir() || directory.file_type().is_symlink() || directory.mode() & 0o022 != 0 {
        return Err(RuntimeError::Denied);
    }
    require_owned(&directory, effective_uid())?;
    let socket = fs::symlink_metadata(canonical).map_err(|_| RuntimeError::Denied)?;
    if !socket.file_type().is_socket() {
        return Err(RuntimeError::Denied);
    }
    require_owned(&socket, effective_uid())?;

    let profile_home = profile_config_home(grant.home(), profile);
    let record_path = profile_home
        .join("app-server-daemon")
        .join("app-server.pid");
    if !record_path.starts_with(grant.home())
        || !grant
            .read_roots()
            .iter()
            .any(|root| record_path.starts_with(root))
    {
        return Err(RuntimeError::Denied);
    }
    let record = read_record_evidence(&record_path)?;
    Ok(ExternalSocket {
        record_path,
        record,
        identity: SocketIdentity {
            link_target: link_target.to_path_buf(),
            canonical: canonical.to_path_buf(),
            parent_path: expected_directory,
            link: NodeIdentity::from_metadata(link_metadata),
            parent: NodeIdentity::from_metadata(&directory),
            socket: NodeIdentity::from_metadata(&socket),
        },
    })
}

fn recheck_external_identity(
    selected: &Path,
    external: &ExternalSocket,
) -> Result<(), RuntimeError> {
    if fs::read_link(selected).map_err(|_| RuntimeError::Denied)? != external.identity.link_target {
        return Err(RuntimeError::Denied);
    }
    if fs::canonicalize(selected).map_err(|_| RuntimeError::Denied)? != external.identity.canonical
    {
        return Err(RuntimeError::Denied);
    }
    let link = fs::symlink_metadata(selected).map_err(|_| RuntimeError::Denied)?;
    if NodeIdentity::from_metadata(&link) != external.identity.link {
        return Err(RuntimeError::Denied);
    }
    let parent =
        fs::symlink_metadata(&external.identity.parent_path).map_err(|_| RuntimeError::Denied)?;
    if NodeIdentity::from_metadata(&parent) != external.identity.parent {
        return Err(RuntimeError::Denied);
    }
    let socket =
        fs::symlink_metadata(&external.identity.canonical).map_err(|_| RuntimeError::Denied)?;
    if NodeIdentity::from_metadata(&socket) != external.identity.socket
        || !socket.file_type().is_socket()
    {
        return Err(RuntimeError::Denied);
    }
    Ok(())
}

fn read_record_evidence(path: &Path) -> Result<RecordEvidence, RuntimeError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(target_os = "linux")]
            {
                return Ok(RecordEvidence::Missing);
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(RuntimeError::Denied);
            }
        }
        Err(_) => return Err(RuntimeError::Denied),
    };
    let identity = NodeIdentity::from_metadata(&metadata);
    let pid = read_pid_record(path)?;
    Ok(RecordEvidence::Validated { pid, identity })
}

#[cfg(target_os = "linux")]
fn record_is_missing(path: &Path) -> Result<bool, RuntimeError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(_) => Err(RuntimeError::Denied),
    }
}

fn verified_socket_pid(path: &Path) -> Option<u32> {
    VerifiedSocketPath::new(path.to_path_buf()).ok()?;
    let text = path.to_string_lossy();
    let rest = text
        .strip_prefix("/tmp/codex-daemon-")
        .or_else(|| text.strip_prefix("/private/tmp/codex-daemon-"))?;
    let (pid, socket) = rest.split_once('/')?;
    if socket.is_empty() || socket.contains('/') {
        return None;
    }
    pid.parse::<u32>()
        .ok()
        .filter(|pid| crate::platform::valid_platform_pid(*pid))
}

fn require_socket_metadata(path: &Path) -> Result<(), RuntimeError> {
    let metadata = fs::metadata(path).map_err(|_| RuntimeError::Io)?;
    if !metadata.file_type().is_socket() {
        return Err(RuntimeError::InvalidRequest);
    }
    Ok(())
}

fn read_pid_record(path: &Path) -> Result<u32, RuntimeError> {
    let link_metadata = fs::symlink_metadata(path).map_err(|_| RuntimeError::Denied)?;
    if link_metadata.file_type().is_symlink()
        || !link_metadata.is_file()
        || link_metadata.mode() & 0o022 != 0
        || link_metadata.len() > PID_RECORD_MAX_BYTES
    {
        return Err(RuntimeError::Denied);
    }
    require_owned(&link_metadata, effective_uid())?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| RuntimeError::Denied)?;
    let metadata = file.metadata().map_err(|_| RuntimeError::Denied)?;
    if !metadata.is_file() || metadata.mode() & 0o022 != 0 || metadata.len() > PID_RECORD_MAX_BYTES
    {
        return Err(RuntimeError::Denied);
    }
    require_owned(&metadata, effective_uid())?;
    let mut bytes = Vec::new();
    file.take(PID_RECORD_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| RuntimeError::Denied)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > PID_RECORD_MAX_BYTES {
        return Err(RuntimeError::Denied);
    }
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| RuntimeError::Denied)?;
    value
        .get("pid")
        .and_then(serde_json::Value::as_u64)
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|pid| *pid > 0)
        .ok_or(RuntimeError::Denied)
}

fn read_pid_record_matching(path: &Path, expected_pid: u32) -> Result<u32, RuntimeError> {
    let pid = read_pid_record(path)?;
    if pid == expected_pid {
        Ok(pid)
    } else {
        Err(RuntimeError::Denied)
    }
}

fn require_owned(metadata: &Metadata, expected_uid: u32) -> Result<(), RuntimeError> {
    if metadata.uid() == expected_uid {
        Ok(())
    } else {
        Err(RuntimeError::Denied)
    }
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and touches no process memory.
    unsafe { libc::geteuid() }
}

#[cfg(target_os = "macos")]
fn peer_pid_uid(stream: &UnixStream) -> Result<(u32, u32), RuntimeError> {
    use std::ffi::c_void;

    let fd = stream.as_raw_fd();
    let mut pid: libc::pid_t = 0;
    let mut pid_len = size_of::<libc::pid_t>() as libc::socklen_t;
    // LOCAL_PEERPID in <sys/un.h> returns the connected peer's PID; SOL_LOCAL is 0.
    let pid_result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast::<c_void>(),
            &mut pid_len,
        )
    };
    if pid_result != 0 || pid_len as usize != size_of::<libc::pid_t>() || pid <= 0 {
        return Err(RuntimeError::Denied);
    }
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // getpeereid(2) is exported on macOS and supplies the peer's effective UID.
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return Err(RuntimeError::Denied);
    }
    Ok((pid as u32, uid))
}

#[cfg(target_os = "linux")]
fn peer_pid_uid(stream: &UnixStream) -> Result<(u32, u32), RuntimeError> {
    use std::ffi::c_void;

    let fd = stream.as_raw_fd();
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = size_of::<libc::ucred>() as libc::socklen_t;
    // SO_PEERCRED in <sys/socket.h> returns the connected peer's PID and UID.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast::<c_void>(),
            &mut length,
        )
    };
    if result != 0 || length as usize != size_of::<libc::ucred>() || credentials.pid <= 0 {
        return Err(RuntimeError::Denied);
    }
    u32::try_from(credentials.pid)
        .map(|pid| (pid, credentials.uid))
        .map_err(|_| RuntimeError::Denied)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn peer_pid_uid(_stream: &UnixStream) -> Result<(u32, u32), RuntimeError> {
    Err(RuntimeError::Denied)
}

pub(super) fn host_pin(
    pin: &ReleasePin,
    target: crate::host::NativeTarget,
) -> Result<ReleasePin, RuntimeError> {
    ReleasePin::new(pin.git_sha.clone(), pin.policy_sha256.clone(), target)
        .map_err(|_| RuntimeError::InvalidRequest)
}

pub(super) fn usage_account_from_profile(
    grant: &WorkerGrant,
    profile: ProfileId,
    expected_sha256: &str,
    access_token: &str,
) -> Result<String, RuntimeError> {
    let home = profile_config_home(grant.home(), profile);
    if !grant.read_roots().iter().any(|root| root == &home) {
        return Err(RuntimeError::Denied);
    }
    let path = crate::host::profile_path(grant.home(), profile);
    let bytes =
        crate::credentials::read_regular_bytes(&path).map_err(|_| RuntimeError::InvalidRequest)?;
    if crate::credentials::sha256_hex(&bytes) != expected_sha256
        || crate::credentials::credential_tokens(&bytes).1.as_deref() != Some(access_token)
    {
        return Err(RuntimeError::InvalidRequest);
    }
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| RuntimeError::InvalidRequest)?;
    value
        .get("tokens")
        .and_then(|tokens| tokens.get("account_id"))
        .and_then(|account| account.as_str())
        .filter(|account| {
            !account.is_empty() && !account.bytes().any(|byte| byte.is_ascii_control())
        })
        .map(str::to_owned)
        .ok_or(RuntimeError::InvalidRequest)
}

pub(super) fn usage_candidate_from_import(
    grant: &WorkerGrant,
    profile: ProfileId,
    envelope: &crate::credentials::AccessEnvelope,
) -> Result<(String, String), RuntimeError> {
    use crate::credentials::{
        access_identity, account_hash, auth_bytes, inspect_access_binding, read_regular_optional,
        sha256_hex, shared_profile, user_hash, valid_access_envelope, AccessOperation,
        CredentialMode,
    };
    let Some(crate::verb::HelperInvocation::Import {
        profile: selected,
        expected_sha256,
        account_hash: pinned,
    }) = grant.invocation()
    else {
        return Err(RuntimeError::Denied);
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|value| i64::try_from(value.as_millis()).ok())
        .ok_or(RuntimeError::InvalidRequest)?;
    let profile_home = profile_config_home(grant.home(), profile);
    if selected != &profile
        || !grant.read_roots().contains(&profile_home)
        || shared_profile(profile) != Some(envelope.binding.owner_profile)
        || pinned != &envelope.binding.account_id_hash
        || !envelope.has_valid_shape(AccessOperation::Import)
        || !valid_access_envelope(envelope, now)
    {
        return Err(RuntimeError::Denied);
    }
    let config_bytes = crate::credentials::read_regular_bytes(&profile_home.join("config.toml"))
        .map_err(|_| RuntimeError::Denied)?;
    let config = String::from_utf8(config_bytes)
        .map_err(|_| RuntimeError::Denied)?
        .parse::<toml_edit::DocumentMut>()
        .map_err(|_| RuntimeError::Denied)?;
    if config
        .get("cli_auth_credentials_store")
        .and_then(toml_edit::Item::as_str)
        != Some("file")
    {
        return Err(RuntimeError::Denied);
    }
    let current = read_regular_optional(&crate::host::profile_path(grant.home(), profile))
        .map_err(|_| RuntimeError::InvalidRequest)?;
    if current.as_ref().map(|bytes| sha256_hex(bytes)) != *expected_sha256 {
        return Err(RuntimeError::Denied);
    }
    if let Some(current) = current.as_deref() {
        let identity = access_identity(current).ok_or(RuntimeError::Denied)?;
        if account_hash(&identity.account) != envelope.binding.account_id_hash
            || user_hash(&identity.user) != envelope.binding.user_id_hash
        {
            return Err(RuntimeError::Denied);
        }
        if identity.mode == CredentialMode::ChatgptAuthTokens {
            let owner = inspect_access_binding(grant.home(), profile, current)
                .ok_or(RuntimeError::Denied)?;
            if owner.owner_host != envelope.binding.owner_host
                || owner.owner_profile != envelope.binding.owner_profile
            {
                return Err(RuntimeError::Denied);
            }
        } else if identity.mode != CredentialMode::Chatgpt
            || !envelope.handover.as_ref().is_some_and(|handover| {
                handover.previous_owner_host == owner_host_for_target(grant.target())
                    && handover.previous_owner_profile == envelope.binding.owner_profile
                    && handover.previous_sha256 == sha256_hex(current)
                    && envelope.binding.owner_host != handover.previous_owner_host
            })
        {
            return Err(RuntimeError::Denied);
        }
    }
    let bytes = auth_bytes(envelope.auth.as_ref().ok_or(RuntimeError::InvalidRequest)?)
        .map_err(|_| RuntimeError::InvalidRequest)?;
    let identity = access_identity(&bytes).ok_or(RuntimeError::InvalidRequest)?;
    if identity.account.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(RuntimeError::InvalidRequest);
    }
    Ok((identity.access, identity.account))
}

fn owner_host_for_target(target: crate::host::ExecutionTarget) -> AccessOwnerHost {
    match target {
        crate::host::ExecutionTarget::Remote(crate::host::HostId::Vps) => AccessOwnerHost::Vps,
        crate::host::ExecutionTarget::Remote(crate::host::HostId::Mac) => AccessOwnerHost::Mac,
        crate::host::ExecutionTarget::LocalPi => AccessOwnerHost::Pi,
    }
}

pub(super) fn read_gateway_admin_token(host: HostId) -> Option<String> {
    let path = Path::new(host_config(host).gateway_repo).join(".env");
    let text = fs::read_to_string(path).ok()?;
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("DENO_DEPLOY_TOKEN=") {
            let value = value.trim().trim_matches('"').trim_matches('\'');
            if !value.is_empty() && !value.bytes().any(|byte| byte.is_ascii_control()) {
                return Some(value.to_owned());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn ownership_guard_rejects_a_mismatched_uid() {
        let fixture = tempfile::Builder::new()
            .prefix("wd-socket-owner-")
            .tempdir_in("/tmp")
            .unwrap();
        let file = fixture.path().join("owned");
        fs::write(&file, b"fixture").unwrap();
        let metadata = fs::metadata(&file).unwrap();
        assert!(require_owned(&metadata, effective_uid()).is_ok());
        assert_eq!(
            require_owned(&metadata, effective_uid().saturating_add(1)),
            Err(RuntimeError::Denied)
        );
    }

    #[test]
    fn pid_record_recheck_detects_a_changed_pid() {
        let fixture = tempfile::Builder::new()
            .prefix("wd-socket-pid-")
            .tempdir_in("/tmp")
            .unwrap();
        let path = fixture.path().join("app-server.pid");
        let first = std::process::id().max(1);
        let second = first.checked_add(1).unwrap();
        fs::write(&path, format!(r#"{{"pid":{first}}}"#)).unwrap();
        assert_eq!(read_pid_record_matching(&path, first), Ok(first));
        fs::write(&path, format!(r#"{{"pid":{second}}}"#)).unwrap();
        assert_eq!(
            read_pid_record_matching(&path, first),
            Err(RuntimeError::Denied)
        );
        assert_eq!(read_pid_record(&path), Ok(second));
        assert_eq!(read_pid_record_matching(&path, second), Ok(second));
    }

    #[test]
    fn missing_record_is_classified_only_on_linux() {
        let fixture = tempfile::Builder::new()
            .prefix("wd-socket-missing-record-")
            .tempdir_in("/tmp")
            .unwrap();
        let path = fixture.path().join("app-server.pid");
        #[cfg(target_os = "linux")]
        assert!(matches!(
            read_record_evidence(&path),
            Ok(RecordEvidence::Missing)
        ));
        #[cfg(not(target_os = "linux"))]
        assert_eq!(read_record_evidence(&path), Err(RuntimeError::Denied));

        fs::write(&path, b"not-json").unwrap();
        assert_eq!(read_record_evidence(&path), Err(RuntimeError::Denied));

        #[cfg(target_os = "linux")]
        {
            fs::remove_file(&path).unwrap();
            assert!(record_is_missing(&path).unwrap());
            fs::write(&path, br#"{"pid":431}"#).unwrap();
            assert!(!record_is_missing(&path).unwrap());
            assert!(matches!(
                read_record_evidence(&path),
                Ok(RecordEvidence::Validated { pid: 431, .. })
            ));
        }
    }

    #[test]
    fn identity_recheck_rejects_parent_link_and_socket_changes() {
        let fixture = tempfile::Builder::new()
            .prefix("wd-socket-identity-")
            .tempdir_in("/tmp")
            .unwrap();
        let parent = fixture.path().join("parent");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket_path = parent.join("socket");
        let _listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        let selected = fixture.path().join("selected");
        std::os::unix::fs::symlink(&socket_path, &selected).unwrap();
        let link = fs::symlink_metadata(&selected).unwrap();
        let parent_metadata = fs::symlink_metadata(&parent).unwrap();
        let socket = fs::symlink_metadata(&socket_path).unwrap();
        let external = ExternalSocket {
            record_path: fixture.path().join("app-server.pid"),
            record: RecordEvidence::Validated {
                pid: 1,
                identity: NodeIdentity::from_metadata(&link),
            },
            identity: SocketIdentity {
                link_target: socket_path.clone(),
                canonical: fs::canonicalize(&socket_path).unwrap(),
                parent_path: parent.clone(),
                link: NodeIdentity::from_metadata(&link),
                parent: NodeIdentity::from_metadata(&parent_metadata),
                socket: NodeIdentity::from_metadata(&socket),
            },
        };
        assert!(recheck_external_identity(&selected, &external).is_ok());

        fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            recheck_external_identity(&selected, &external),
            Err(RuntimeError::Denied)
        );
        fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();

        let other = parent.join("other");
        let _other = std::os::unix::net::UnixListener::bind(&other).unwrap();
        fs::remove_file(&selected).unwrap();
        std::os::unix::fs::symlink(&other, &selected).unwrap();
        assert_eq!(
            recheck_external_identity(&selected, &external),
            Err(RuntimeError::Denied)
        );
        fs::remove_file(&selected).unwrap();
        std::os::unix::fs::symlink(&socket_path, &selected).unwrap();

        fs::remove_file(&socket_path).unwrap();
        let _replacement = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        assert_eq!(
            recheck_external_identity(&selected, &external),
            Err(RuntimeError::Denied)
        );
    }

    #[test]
    fn pid_record_must_be_a_private_regular_file() {
        let fixture = tempfile::Builder::new()
            .prefix("wd-socket-pid-file-")
            .tempdir_in("/tmp")
            .unwrap();
        let path = fixture.path().join("app-server.pid");
        let pid = std::process::id().max(1);
        fs::write(&path, format!(r#"{{"pid":{pid}}}"#)).unwrap();
        fs::set_permissions(&path, std::fs::Permissions::from_mode(0o622)).unwrap();
        assert_eq!(read_pid_record(&path), Err(RuntimeError::Denied));

        fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = fixture.path().join("linked.pid");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(read_pid_record(&link), Err(RuntimeError::Denied));
    }

    #[test]
    fn backlog_socket_connect_child() {
        if std::env::var_os("WATCHDOG_BACKLOG_FIXTURE").is_none() {
            return;
        }
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                use crate::host::ExecutionTarget;
                use crate::platform::{grant_for_fixture, PlatformRole};
                use crate::verb::HelperInvocation;
                use std::os::fd::AsRawFd;
                let fixture = PathBuf::from(std::env::var_os("WATCHDOG_BACKLOG_FIXTURE").unwrap());
                for branch in 0..4 {
                    if branch == 3 && !cfg!(target_os = "linux") {
                        continue;
                    }
                    let home = fixture.join(format!("h{branch}"));
                    let selected = profile_socket(&home, ProfileId::Primary);
                    fs::create_dir_all(selected.parent().unwrap()).unwrap();
                    let external = if branch >= 2 {
                        Some(BacklogExternal::new(&fixture))
                    } else {
                        None
                    };
                    let target = match &external {
                        Some(directory) => directory.0.join("0011223344556677"),
                        None if branch == 1 => home.join("real.sock"),
                        None => selected.clone(),
                    };
                    let listener = std::os::unix::net::UnixListener::bind(&target).unwrap();
                    // SAFETY: this is our synthetic listener, and the positive
                    // backlog is deliberately small to fill without load.
                    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 1) }, 0);
                    if branch != 0 {
                        std::os::unix::fs::symlink(&target, &selected).unwrap();
                    }
                    if branch == 2 {
                        let record = profile_config_home(&home, ProfileId::Primary)
                            .join("app-server-daemon/app-server.pid");
                        fs::create_dir_all(record.parent().unwrap()).unwrap();
                        fs::write(&record, format!(r#"{{"pid":{}}}"#, std::process::id())).unwrap();
                        fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
                    }
                    let mut held = Vec::new();
                    let mut saturated = false;
                    for _ in 0..128 {
                        match tokio::time::timeout(
                            std::time::Duration::from_millis(5),
                            tokio::net::UnixStream::connect(&target),
                        )
                        .await
                        {
                            Ok(Ok(stream)) => held.push(stream),
                            _ => {
                                saturated = true;
                                break;
                            }
                        }
                    }
                    assert!(saturated, "fixture listener must actually be full");
                    let target_host = if cfg!(target_os = "macos") {
                        ExecutionTarget::Remote(HostId::Mac)
                    } else {
                        ExecutionTarget::Remote(HostId::Vps)
                    };
                    let grant = grant_for_fixture(
                        home.clone(),
                        target_host,
                        PlatformRole::Helper,
                        HelperInvocation::Probe,
                        vec![home.clone()],
                        Vec::new(),
                    );
                    let descriptor_count = fs::read_dir("/dev/fd").unwrap().count();
                    let started = std::time::Instant::now();
                    let (result, ()) = tokio::join!(
                        connect_profile_socket_with_deadline(
                            &grant,
                            ProfileId::Primary,
                            std::time::Duration::from_millis(40)
                        ),
                        tokio::time::sleep(std::time::Duration::from_millis(10))
                    );
                    assert!(
                        matches!(result, Err(RuntimeError::Deadline | RuntimeError::Io)),
                        "branch={branch}: {result:?}"
                    );
                    assert!(
                        started.elapsed() < std::time::Duration::from_millis(300),
                        "branch={branch}"
                    );
                    assert_eq!(
                        fs::read_dir("/dev/fd").unwrap().count(),
                        descriptor_count,
                        "connector leaked an FD for branch={branch}"
                    );
                    drop(held);
                    drop(listener);
                    // The failed connection retained no descriptor. Teardown also
                    // releases the task-owned listener and permits a fresh bind.
                    fs::remove_file(&target).unwrap();
                    let _replacement = std::os::unix::net::UnixListener::bind(&target).unwrap();
                }
            });
    }

    struct BacklogExternal(PathBuf);
    impl BacklogExternal {
        fn new(fixture: &Path) -> Self {
            for offset in 1..1000 {
                let marker =
                    (std::process::id() + 10_000 + offset) % crate::platform::MAX_PLATFORM_PID;
                if marker == 0 {
                    continue;
                }
                let directory = PathBuf::from(format!("/tmp/codex-daemon-{marker}"));
                match fs::create_dir(&directory) {
                    Ok(()) => {
                        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
                        use std::io::Write;
                        writeln!(
                            fs::OpenOptions::new()
                                .create(true)
                                .append(true)
                                .open(fixture.join("externals"))
                                .unwrap(),
                            "{}",
                            directory.display()
                        )
                        .unwrap();
                        return Self(directory);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("external fixture: {error}"),
                }
            }
            panic!("no task-owned external fixture directory");
        }
    }
    impl Drop for BacklogExternal {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn every_socket_connect_branch_is_bounded_on_current_thread() {
        let fixture = tempfile::Builder::new()
            .prefix("wd-backlog-")
            .tempdir_in("/tmp")
            .unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "platform::broker::home::tests::backlog_socket_connect_child",
                "--nocapture",
            ])
            .env("WATCHDOG_BACKLOG_FIXTURE", fixture.path())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                let output = child.wait_with_output().unwrap();
                cleanup_backlog_external(fixture.path());
                assert!(
                    status.success(),
                    "{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                return;
            }
            if std::time::Instant::now() >= deadline {
                child.kill().unwrap();
                let output = child.wait_with_output().unwrap();
                cleanup_backlog_external(fixture.path());
                panic!(
                    "current-thread connector blocked owned fixture process: {}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn cleanup_backlog_external(fixture: &Path) {
        if let Ok(manifest) = fs::read_to_string(fixture.join("externals")) {
            for path in manifest.lines() {
                let marker = path.strip_prefix("/tmp/codex-daemon-").unwrap();
                assert!(!marker.is_empty() && marker.bytes().all(|byte| byte.is_ascii_digit()));
                match fs::remove_dir_all(path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => panic!("fixture cleanup: {error}"),
                }
            }
        }
    }

    #[tokio::test]
    async fn pending_connection_obeys_deadline_while_executor_keeps_polling() {
        let started = std::time::Instant::now();
        let connect = connected_stream_with_deadline(
            std::future::pending::<std::io::Result<tokio::net::UnixStream>>(),
            std::time::Duration::from_millis(40),
        );
        let (result, ()) = tokio::join!(
            tokio::time::timeout(std::time::Duration::from_millis(200), connect),
            tokio::time::sleep(std::time::Duration::from_millis(10))
        );
        let result = result.expect("connect deadline was not enforced");
        assert!(matches!(result, Err(RuntimeError::Deadline)));
        assert!(started.elapsed() < std::time::Duration::from_millis(150));
    }
}
