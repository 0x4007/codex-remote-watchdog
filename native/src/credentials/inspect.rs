//! Read-only credential metadata and durable access-binding metadata.
//!
//! The store bytes never leave this module except through the explicit
//! access-only export path. Summaries contain hashes and fixed modes only.

use super::{
    access_identity, account_hash, auth_bytes, last_refresh_ms_of, parse_access_only_request,
    project_access, sha256_hex, user_hash, AccessBinding, AccessEnvelope, AccessOperation,
    ACCESS_SHARING,
};
use crate::host::{profile_config, profile_path, state_root, ProfileId};
use serde::ser::{Serialize, SerializeStruct, Serializer};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSummary {
    pub profile: ProfileId,
    pub exists: bool,
    pub mode: Option<String>,
    pub size_bytes: Option<u64>,
    pub sha256: Option<String>,
    pub account_id_hash: Option<String>,
    pub has_refresh_token: bool,
    pub access_expires_ms: Option<i64>,
    pub last_refresh_ms: Option<i64>,
    pub auth_mode: Option<String>,
    pub user_id_hash: Option<String>,
    pub leaf_sha256: Option<String>,
    pub access_owner: Option<AccessBinding>,
}

impl Serialize for ProfileSummary {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("ProfileSummary", 14)?;
        state.serialize_field("profile", &self.profile)?;
        state.serialize_field("exists", &self.exists)?;
        state.serialize_field("mode", &self.mode)?;
        state.serialize_field("sizeBytes", &self.size_bytes)?;
        state.serialize_field("sha256", &self.sha256)?;
        state.serialize_field("accountIdHash", &self.account_id_hash)?;
        state.serialize_field("hasRefreshToken", &self.has_refresh_token)?;
        state.serialize_field("accessExpiresMs", &self.access_expires_ms)?;
        state.serialize_field("lastRefreshMs", &self.last_refresh_ms)?;
        if self.exists {
            state.serialize_field("authMode", &self.auth_mode)?;
            state.serialize_field("userIdHash", &self.user_id_hash)?;
            state.serialize_field("leafSha256", &self.leaf_sha256)?;
            state.serialize_field("accessOwner", &self.access_owner)?;
        }
        state.end()
    }
}

pub fn inspect_profile(home: &Path, profile: ProfileId) -> ProfileSummary {
    let missing = ProfileSummary {
        profile,
        exists: false,
        mode: None,
        size_bytes: None,
        sha256: None,
        account_id_hash: None,
        has_refresh_token: false,
        access_expires_ms: None,
        last_refresh_ms: None,
        auth_mode: None,
        user_id_hash: None,
        leaf_sha256: None,
        access_owner: None,
    };
    let path = profile_path(home, profile);
    let Ok(metadata) = fs::symlink_metadata(&path) else {
        return missing;
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return missing;
    }
    let Ok(bytes) = read_regular_bytes(&path) else {
        return missing;
    };
    let identity = access_identity(&bytes);
    let account_id = super::account_id_of(&bytes);
    let now_ms = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(0);
    let leaf = project_access(&bytes, now_ms).and_then(|auth| auth_bytes(&auth).ok());
    ProfileSummary {
        profile,
        exists: true,
        mode: Some(format!("{:03o}", metadata.permissions().mode() & 0o777)),
        size_bytes: Some(metadata.len()),
        sha256: Some(sha256_hex(&bytes)),
        account_id_hash: account_id.as_deref().map(account_hash),
        has_refresh_token: super::has_refresh_token(&bytes),
        access_expires_ms: identity.as_ref().map(|value| value.expires_ms),
        last_refresh_ms: last_refresh_ms_of(&bytes),
        auth_mode: identity
            .as_ref()
            .map(|value| value.mode.as_str().to_owned()),
        user_id_hash: identity.as_ref().map(|value| user_hash(&value.user)),
        leaf_sha256: leaf.as_deref().map(sha256_hex),
        access_owner: inspect_access_binding(home, profile, &bytes),
    }
}

pub fn auth_mode_of(bytes: &[u8]) -> Option<String> {
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .and_then(|value| {
            value
                .get("auth_mode")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
}

pub fn read_regular_bytes(path: &Path) -> io::Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub fn read_regular_optional(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "credential is not a regular file",
            ))
        }
        Ok(_) => read_regular_bytes(path).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn file_sha256_or_none(path: &Path) -> Option<String> {
    read_regular_bytes(path).ok().map(sha256_hex)
}

fn binding_path(home: &Path, profile: ProfileId, pending: bool) -> PathBuf {
    state_root(home).join(format!(
        "access-{profile}{}.json",
        if pending { ".pending" } else { "" }
    ))
}

fn parse_binding(bytes: &[u8]) -> Option<AccessBinding> {
    parse_access_only_request(bytes, AccessOperation::Export)
        .ok()
        .map(|envelope| envelope.binding)
}

pub fn read_access_binding(
    home: &Path,
    profile: ProfileId,
    pending: bool,
) -> Option<AccessBinding> {
    if profile != ProfileId::Primary {
        return None;
    }
    read_regular_bytes(&binding_path(home, profile, pending))
        .ok()
        .and_then(|bytes| parse_binding(&bytes))
}

pub fn inspect_access_binding(
    home: &Path,
    profile: ProfileId,
    credential_bytes: &[u8],
) -> Option<AccessBinding> {
    let identity = access_identity(credential_bytes)?;
    if identity.mode != super::CredentialMode::ChatgptAuthTokens {
        return None;
    }
    for pending in [false, true] {
        let Some(binding) = read_access_binding(home, profile, pending) else {
            continue;
        };
        if binding.leaf_sha256 == sha256_hex(credential_bytes)
            && binding.account_id_hash == account_hash(&identity.account)
            && binding.user_id_hash == user_hash(&identity.user)
        {
            return Some(binding);
        }
    }
    None
}

pub fn write_access_binding(
    home: &Path,
    profile: ProfileId,
    binding: &AccessBinding,
    pending: bool,
) -> io::Result<()> {
    if profile != ProfileId::Primary {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "profile is not shared",
        ));
    }
    let envelope = AccessEnvelope {
        binding: binding.clone(),
        sharing: ACCESS_SHARING.to_owned(),
        op: AccessOperation::Export,
        auth: None,
        handover: None,
    };
    let bytes = serde_json::to_vec(&envelope)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let root = state_root(home);
    prepare_private_dir(&root)?;
    let path = binding_path(home, profile, pending);
    let temp = root.join(format!(".access-{profile}-{}.tmp", unique_suffix()));
    write_new_private(&temp, &bytes)?;
    if let Err(error) = fs::rename(&temp, &path) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    Ok(())
}

pub fn prepare_private_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a real directory",
            ));
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        }
        Err(error) => Err(error),
    }
}

pub fn write_new_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

pub fn unique_suffix() -> u128 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let counter = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    (nanos << 16) | u128::from(counter & 0xffff)
}

pub fn read_config_text(home: &Path, profile: ProfileId) -> io::Result<String> {
    let config = profile_config(profile);
    let path = home.join(config.config_home).join("config.toml");
    let bytes = read_regular_bytes(&path)?;
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "config is not UTF-8"))
}

pub fn file_mtime_ms(path: &Path) -> Option<i64> {
    let metadata = fs::metadata(path).ok()?;
    let modified = metadata.modified().ok()?;
    let millis = modified.duration_since(UNIX_EPOCH).ok()?.as_millis();
    i64::try_from(millis).ok()
}
