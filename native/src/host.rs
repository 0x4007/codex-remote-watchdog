//! Fixed host, profile, release, and runtime-location definitions.
//!
//! The model-facing host vocabulary is closed. Native execution identity is a
//! separate internal type: computed local work on the Pi is not a third
//! supervised host. Native binaries are resolved only from an immutable
//! full-SHA release layout; legacy TypeScript locations are rollback/audit data.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

/// The two hosts supervised by the watchdog. The Pi is deliberately absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostId {
    Vps,
    Mac,
}

impl HostId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vps => "vps",
            Self::Mac => "mac",
        }
    }

    pub const fn native_target(self) -> NativeTarget {
        match self {
            Self::Vps => NativeTarget::LinuxArm64,
            Self::Mac => NativeTarget::MacosArm64,
        }
    }
}

impl fmt::Display for HostId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub const HOST_ORDER: [HostId; 2] = [HostId::Vps, HostId::Mac];
pub const LOCAL_PI_HOME: &str = "/home/pi";

#[derive(Debug, Clone, Copy)]
pub struct HostConfig {
    pub id: HostId,
    pub ssh_target: &'static str,
    pub home: &'static str,
    pub gateway_repo: &'static str,
    /// Deployed TypeScript helper entrypoint. Rollback/audit only; native
    /// execution never uses this path.
    pub legacy_helper: &'static str,
    /// Deployed Deno binary. Rollback/audit only; native execution never uses it.
    pub legacy_deno: &'static str,
    pub codex: &'static [&'static str],
    pub socket: &'static str,
}

const VPS_CODEX: &[&str] = &[
    "/home/codex/.codex/packages/standalone/current/bin/codex",
    "/usr/local/bin/codex",
    "/home/codex/.local/bin/codex",
];
const MAC_CODEX: &[&str] = &[
    "/Users/nv/.local/bin/codex",
    "/Users/nv/.codex/packages/standalone/current/bin/codex",
    "/opt/homebrew/bin/codex",
    "/usr/local/bin/codex",
];

pub const HOSTS: [HostConfig; 2] = [
    HostConfig {
        id: HostId::Vps,
        ssh_target: "codex@ssh.vps.pavlovcik.com",
        home: "/home/codex",
        gateway_repo: "/home/codex/repos/ubiquity/ai.ubq.fi",
        legacy_helper: "/home/codex/.local/lib/codex-remote-watchdog/host-helper.ts",
        legacy_deno: "/usr/local/bin/deno",
        codex: VPS_CODEX,
        socket: "/home/codex/.codex/app-server-control/app-server-control.sock",
    },
    HostConfig {
        id: HostId::Mac,
        ssh_target: "nv@m1.local",
        home: "/Users/nv",
        gateway_repo: "/Users/nv/repos/ubiquity/ai.ubq.fi",
        legacy_helper: "/Users/nv/.local/lib/codex-remote-watchdog/host-helper.ts",
        legacy_deno: "/Users/nv/.deno/bin/deno",
        codex: MAC_CODEX,
        socket: "/Users/nv/.codex/app-server-control/app-server-control.sock",
    },
];

pub fn host_config(id: HostId) -> &'static HostConfig {
    match id {
        HostId::Vps => &HOSTS[0],
        HostId::Mac => &HOSTS[1],
    }
}

/// Internal execution location. `LocalPi` owns only the Pi's own profiles and
/// is never added to the supervised/model-facing `HostId` vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExecutionTarget {
    Remote(HostId),
    LocalPi,
}

impl ExecutionTarget {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Remote(host) => host.as_str(),
            Self::LocalPi => "pi",
        }
    }

    pub fn home(self) -> &'static str {
        match self {
            Self::Remote(host) => host_config(host).home,
            Self::LocalPi => LOCAL_PI_HOME,
        }
    }

    pub const fn native_target(self) -> NativeTarget {
        match self {
            Self::Remote(HostId::Mac) => NativeTarget::MacosArm64,
            Self::Remote(HostId::Vps) | Self::LocalPi => NativeTarget::LinuxArm64,
        }
    }
}

impl fmt::Display for ExecutionTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NativeTarget {
    LinuxArm64,
    MacosArm64,
}

impl NativeTarget {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxArm64 => "linux-arm64",
            Self::MacosArm64 => "macos-arm64",
        }
    }
}

pub const RELEASES_DIR: &str = ".local/lib/codex-remote-watchdog/releases";
pub const CONTROLLER_PROGRAM: &str = "run-controller";
pub const HELPER_PROGRAM: &str = "run-helper";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasePin {
    pub git_sha: String,
    pub policy_sha256: String,
    pub target: NativeTarget,
}

impl ReleasePin {
    pub fn new(
        git_sha: impl Into<String>,
        policy_sha256: impl Into<String>,
        target: NativeTarget,
    ) -> Result<Self, HostError> {
        let git_sha = git_sha.into();
        let policy_sha256 = policy_sha256.into();
        if !is_lower_hex(&git_sha, 40) {
            return Err(HostError::InvalidReleaseSha);
        }
        if !is_lower_hex(&policy_sha256, 64) {
            return Err(HostError::InvalidPolicyHash);
        }
        Ok(Self {
            git_sha,
            policy_sha256,
            target,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeRelease {
    pub pin: ReleasePin,
    pub root: PathBuf,
    pub controller: PathBuf,
    pub helper: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum HostError {
    #[error("release Git SHA must be a full lowercase 40-character SHA")]
    InvalidReleaseSha,
    #[error("policy hash must be a full lowercase 64-character SHA-256")]
    InvalidPolicyHash,
    #[error("release path escapes the fixed home")]
    PathEscape,
    #[error("release path component is a symlink: {0}")]
    Symlink(PathBuf),
    #[error("release path is not a directory: {0}")]
    NotDirectory(PathBuf),
    #[error("release entry is not a regular file: {0}")]
    NotFile(PathBuf),
    #[error("release I/O failed at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

fn io_error(path: &Path, source: io::Error) -> HostError {
    HostError::Io {
        path: path.to_path_buf(),
        source,
    }
}

pub fn release_root(home: impl AsRef<Path>, pin: &ReleasePin) -> PathBuf {
    home.as_ref()
        .join(RELEASES_DIR)
        .join(&pin.git_sha)
        .join(pin.target.as_str())
}

/// Resolve one pinned native release without following symlink components.
/// Hash bytes and file permissions are verified by the delivery/platform layer;
/// this function rejects path escape and non-regular release entries so a
/// mixed or symlinked release cannot become the native execution path.
pub fn resolve_native_release(
    home: impl AsRef<Path>,
    pin: &ReleasePin,
) -> Result<NativeRelease, HostError> {
    let home = home.as_ref();
    let root = release_root(home, pin);
    let controller = root.join(CONTROLLER_PROGRAM);
    let helper = root.join(HELPER_PROGRAM);
    reject_symlink_ancestry(home, &root)?;
    reject_symlink_ancestry(home, &controller)?;
    reject_symlink_ancestry(home, &helper)?;

    let canonical_home = fs::canonicalize(home).map_err(|error| io_error(home, error))?;
    for (path, expect_dir) in [(&root, true), (&controller, false), (&helper, false)] {
        let canonical = fs::canonicalize(path).map_err(|error| io_error(path, error))?;
        if !canonical.starts_with(&canonical_home) {
            return Err(HostError::PathEscape);
        }
        let metadata = fs::metadata(&canonical).map_err(|error| io_error(path, error))?;
        if expect_dir && !metadata.is_dir() {
            return Err(HostError::NotDirectory(path.clone()));
        }
        if !expect_dir && !metadata.is_file() {
            return Err(HostError::NotFile(path.clone()));
        }
    }
    Ok(NativeRelease {
        pin: pin.clone(),
        root,
        controller,
        helper,
    })
}

fn reject_symlink_ancestry(home: &Path, target: &Path) -> Result<(), HostError> {
    let relative = target
        .strip_prefix(home)
        .map_err(|_| HostError::PathEscape)?;
    let mut current = home.to_path_buf();
    for component in relative.components() {
        let Component::Normal(part) = component else {
            return Err(HostError::PathEscape);
        };
        current.push(part);
        let metadata = fs::symlink_metadata(&current).map_err(|error| io_error(&current, error))?;
        if metadata.file_type().is_symlink() {
            return Err(HostError::Symlink(current));
        }
    }
    Ok(())
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// The two active Codex credential/profile homes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileId {
    Primary,
    Pavlovcik,
}

impl ProfileId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Pavlovcik => "pavlovcik",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "primary" => Some(Self::Primary),
            "pavlovcik" => Some(Self::Pavlovcik),
            _ => None,
        }
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ProfileConfig {
    pub id: ProfileId,
    pub relative: &'static str,
    pub config_home: &'static str,
}

pub const PROFILES: [ProfileConfig; 2] = [
    ProfileConfig {
        id: ProfileId::Primary,
        relative: ".codex/auth.json",
        config_home: ".codex",
    },
    ProfileConfig {
        id: ProfileId::Pavlovcik,
        relative: ".codex-pavlovcik/auth.json",
        config_home: ".codex-pavlovcik",
    },
];

pub fn profile_config(id: ProfileId) -> &'static ProfileConfig {
    match id {
        ProfileId::Primary => &PROFILES[0],
        ProfileId::Pavlovcik => &PROFILES[1],
    }
}

pub fn profile_path(home: impl AsRef<Path>, id: ProfileId) -> PathBuf {
    home.as_ref().join(profile_config(id).relative)
}

pub fn profile_config_home(home: impl AsRef<Path>, id: ProfileId) -> PathBuf {
    home.as_ref().join(profile_config(id).config_home)
}

pub fn profile_socket(home: impl AsRef<Path>, id: ProfileId) -> PathBuf {
    profile_config_home(home, id)
        .join("app-server-control")
        .join("app-server-control.sock")
}

pub fn state_root(home: impl AsRef<Path>) -> PathBuf {
    home.as_ref()
        .join(".local")
        .join("state")
        .join("codex-remote-watchdog")
}

pub const DUE_SECONDS_VPS: u64 = 300;
pub const DUE_SECONDS_MAC: u64 = 300;
pub const REFRESH_ATTEMPT_INTERVAL_MS: i64 = 24 * 60 * 60 * 1_000;
pub const REFRESH_FRESH_WINDOW_MS: i64 = 20 * 60 * 60 * 1_000;
pub const PROCESS_DEADLINE_MS: u64 = 25_000;
pub const RPC_DEADLINE_MS: u64 = 12_000;
pub const VALIDATE_DEADLINE_MS: u64 = 15_000;
pub const SSH_DEADLINE_MS: u64 = 45_000;
pub const RECOVERY_COOLDOWN_MS: i64 = 30 * 60_000;
pub const DAEMON_RESTART_COOLDOWN_MS: i64 = 30 * 60_000;
pub const RELEASE_CHECK_COOLDOWN_MS: i64 = 60 * 60_000;
pub const UPDATE_COOLDOWN_MS: i64 = 60 * 60_000;
pub const VALIDATION_FRESHNESS_MS: i64 = 30 * 60_000;

pub fn due_ms(host: HostId) -> u64 {
    match host {
        HostId::Vps => DUE_SECONDS_VPS * 1_000,
        HostId::Mac => DUE_SECONDS_MAC * 1_000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_ubiquity_is_not_in_the_active_profile_set() {
        let active: Vec<_> = PROFILES.iter().map(|profile| profile.id.as_str()).collect();
        assert_eq!(active, ["primary", "pavlovcik"]);
        assert_eq!(ProfileId::parse("ubiquity"), None);
    }
}
