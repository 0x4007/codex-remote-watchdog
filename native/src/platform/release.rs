//! Immutable native release manifests, ABI verification, and atomic selection.
//!
//! Packaging is a build/operator step. Runtime re-parses actual ELF/Mach-O
//! metadata and verifies every byte; it never compiles, downloads, or rewrites a
//! release. Selection is an atomic symlink rename under a dedicated lock with an
//! exact predecessor and a retained rollback selector.

mod abi;
mod elf;
mod macho;

pub use abi::{AbiEvidence, VersionLibrary};

use crate::host::{
    resolve_native_release, ExecutionTarget, NativeRelease, NativeTarget, ReleasePin,
    CONTROLLER_PROGRAM, HELPER_PROGRAM,
};
use fd_lock::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const MANIFEST_FILE: &str = ".release.json";
pub const SCHEMA_VERSION: u32 = 2;
pub const CURRENT_LINK: &str = "current";
pub const PREVIOUS_LINK: &str = "previous";
pub const DELIVERY_LOCK: &str = ".delivery.lock";
pub const WATCHDOG_OPS_PROGRAM: &str = "watchdog-native-ops";
pub const NATIVE_CYCLE_PROGRAM: &str = "native-cycle";
pub const CANARY_PROGRAM: &str = "watchdog-platform-canary";
pub const BRIDGE_FILE: &str = "ops/gateway-repair-bridge.mjs";
pub const REQUIRED_ABI_BINARIES: [&str; 3] =
    [CONTROLLER_PROGRAM, HELPER_PROGRAM, WATCHDOG_OPS_PROGRAM];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildProvenance {
    pub rustc: String,
    pub compiler: String,
    pub linker: String,
}

impl BuildProvenance {
    pub fn new(
        rustc: impl Into<String>,
        compiler: impl Into<String>,
        linker: impl Into<String>,
    ) -> Self {
        Self {
            rustc: rustc.into(),
            compiler: compiler.into(),
            linker: linker.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseManifest {
    pub schema_version: u32,
    pub source_sha: String,
    pub tree_sha: String,
    pub platform: String,
    pub rustc: String,
    pub compiler: String,
    pub linker: String,
    pub cargo_lock_sha256: String,
    pub policy_sha256: String,
    pub abi_policy: String,
    pub abi_policy_sha256: String,
    pub binaries: Vec<ReleaseBinaryAbi>,
    pub files: Vec<ReleaseFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseBinaryAbi {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    pub abi: AbiEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseFile {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    pub executable: bool,
}

#[derive(Debug, Clone)]
pub struct VerifiedRelease {
    pub native: NativeRelease,
    pub manifest: ReleaseManifest,
    pub verified_policy_sha256: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ReleaseError {
    #[error("release layout is invalid: {0}")]
    Layout(String),
    #[error("release manifest is invalid: {0}")]
    Manifest(String),
    #[error("release file hash differs: {0}")]
    Hash(String),
    #[error("release contains a symlink or unexpected entry: {0}")]
    UnsafeEntry(String),
    #[error("release selector precondition changed")]
    SelectorConflict,
    #[error("release I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("release JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("release target is mixed")]
    MixedTarget,
    #[error("binary ABI does not match the release target: {0}")]
    WrongAbi(String),
}

pub fn verify_binary_abi(path: &Path, target: NativeTarget) -> Result<(), ReleaseError> {
    abi::inspect_binary_abi(path, target).map(|_| ())
}

pub fn inspect_binary_abi(path: &Path, target: NativeTarget) -> Result<AbiEvidence, ReleaseError> {
    abi::inspect_binary_abi(path, target)
}

pub fn abi_policy_sha256() -> String {
    sha256_bytes(abi::ABI_POLICY.as_bytes())
}

pub fn sha256_file(path: &Path) -> Result<String, ReleaseError> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(hex(&digest.finalize()))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(bytes);
    hex(&digest.finalize())
}

pub fn policy_hash(root: &Path) -> Result<String, ReleaseError> {
    let policy = root.join("policies");
    if !policy.is_dir() {
        return Err(ReleaseError::Manifest(
            "policies directory is absent".to_owned(),
        ));
    }
    let mut files = Vec::new();
    collect_files(&policy, &policy, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut digest = Sha256::new();
    for (relative, bytes) in files {
        digest.update((relative.len() as u64).to_be_bytes());
        digest.update(relative.as_bytes());
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(&bytes);
    }
    Ok(hex(&digest.finalize()))
}

fn collect_files(
    _root: &Path,
    current: &Path,
    files: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), ReleaseError> {
    let mut entries = fs::read_dir(current)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(ReleaseError::UnsafeEntry(path.display().to_string()));
        }
        if metadata.is_dir() {
            collect_files(_root, &path, files)?;
        } else if metadata.is_file() {
            let relative = path
                .strip_prefix(_root)
                .map_err(|_| ReleaseError::UnsafeEntry(path.display().to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            files.push((relative, fs::read(&path)?));
        } else {
            return Err(ReleaseError::UnsafeEntry(path.display().to_string()));
        }
    }
    Ok(())
}

pub fn build_manifest(
    root: &Path,
    pin: &ReleasePin,
    source_sha: &str,
    tree_sha: &str,
    provenance: &BuildProvenance,
    cargo_lock_sha256: &str,
) -> Result<ReleaseManifest, ReleaseError> {
    if !root.is_dir() {
        return Err(ReleaseError::Manifest("release root is absent".to_owned()));
    }
    let mut files = Vec::new();
    collect_manifest_files(root, root, &mut files)?;
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let binaries = inspect_binaries(root, &files, pin.target)?;
    let manifest = ReleaseManifest {
        schema_version: SCHEMA_VERSION,
        source_sha: source_sha.to_owned(),
        tree_sha: tree_sha.to_owned(),
        platform: pin.target.as_str().to_owned(),
        rustc: provenance.rustc.clone(),
        compiler: provenance.compiler.clone(),
        linker: provenance.linker.clone(),
        cargo_lock_sha256: cargo_lock_sha256.to_owned(),
        policy_sha256: policy_hash(root)?,
        abi_policy: abi::ABI_POLICY.to_owned(),
        abi_policy_sha256: abi_policy_sha256(),
        binaries,
        files,
    };
    validate_manifest(&manifest, pin)?;
    Ok(manifest)
}

fn collect_manifest_files(
    root: &Path,
    current: &Path,
    files: &mut Vec<ReleaseFile>,
) -> Result<(), ReleaseError> {
    let mut entries = fs::read_dir(current)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(ReleaseError::UnsafeEntry(path.display().to_string()));
        }
        if metadata.is_dir() {
            collect_manifest_files(root, &path, files)?;
        } else if metadata.is_file() {
            let relative = path
                .strip_prefix(root)
                .map_err(|_| ReleaseError::UnsafeEntry(path.display().to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            if relative == MANIFEST_FILE {
                continue;
            }
            files.push(ReleaseFile {
                path: relative,
                sha256: sha256_file(&path)?,
                bytes: metadata.len(),
                executable: metadata.permissions().mode() & 0o111 != 0,
            });
        } else {
            return Err(ReleaseError::UnsafeEntry(path.display().to_string()));
        }
    }
    Ok(())
}

fn inspect_binaries(
    root: &Path,
    files: &[ReleaseFile],
    target: NativeTarget,
) -> Result<Vec<ReleaseBinaryAbi>, ReleaseError> {
    let mut binaries = Vec::new();
    for file in files {
        if !has_native_magic(&root.join(&file.path))? {
            continue;
        }
        let abi = abi::inspect_binary_abi(&root.join(&file.path), target)?;
        if abi.architecture
            != match target {
                NativeTarget::LinuxArm64 => "aarch64",
                NativeTarget::MacosArm64 => "arm64",
            }
        {
            return Err(ReleaseError::WrongAbi(file.path.clone()));
        }
        binaries.push(ReleaseBinaryAbi {
            path: file.path.clone(),
            sha256: file.sha256.clone(),
            bytes: file.bytes,
            abi,
        });
    }
    for required in REQUIRED_ABI_BINARIES {
        if !binaries.iter().any(|binary| binary.path == required) {
            return Err(ReleaseError::Manifest(format!(
                "missing ABI evidence for {required}"
            )));
        }
    }
    if !files
        .iter()
        .any(|file| file.path == BRIDGE_FILE && file.bytes > 0)
    {
        return Err(ReleaseError::Manifest(
            "gateway-repair-bridge.mjs is absent or empty".to_owned(),
        ));
    }
    if !files
        .iter()
        .any(|file| file.path == NATIVE_CYCLE_PROGRAM && file.executable)
    {
        return Err(ReleaseError::Manifest(
            "native-cycle is absent or not executable".to_owned(),
        ));
    }
    Ok(binaries)
}

fn has_native_magic(path: &Path) -> Result<bool, ReleaseError> {
    let mut file = File::open(path)?;
    let mut magic = [0_u8; 4];
    let read = file.read(&mut magic)?;
    if read < 4 {
        return Ok(false);
    }
    Ok(magic == [0x7f, b'E', b'L', b'F']
        || magic == [0xcf, 0xfa, 0xed, 0xfe]
        || magic == [0xce, 0xfa, 0xed, 0xfe])
}

pub fn write_manifest(root: &Path, manifest: &ReleaseManifest) -> Result<(), ReleaseError> {
    let bytes = serde_json::to_vec_pretty(manifest)?;
    let temp = root.join(format!(".release.json.tmp-{}", std::process::id()));
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    fs::rename(&temp, root.join(MANIFEST_FILE))?;
    Ok(())
}

pub fn verify_release(home: &Path, pin: &ReleasePin) -> Result<VerifiedRelease, ReleaseError> {
    let native = resolve_native_release(home, pin)
        .map_err(|error| ReleaseError::Layout(error.to_string()))?;
    let manifest: ReleaseManifest =
        serde_json::from_slice(&fs::read(native.root.join(MANIFEST_FILE))?)?;
    validate_manifest(&manifest, pin)?;
    let actual_policy = policy_hash(&native.root)?;
    if actual_policy != manifest.policy_sha256 || actual_policy != pin.policy_sha256 {
        return Err(ReleaseError::Hash("policy directory".to_owned()));
    }
    for expected in &manifest.files {
        let path = native.root.join(&expected.path);
        if path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err(ReleaseError::UnsafeEntry(expected.path.clone()));
        }
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(ReleaseError::UnsafeEntry(expected.path.clone()));
        }
        if metadata.len() != expected.bytes
            || sha256_file(&path)? != expected.sha256
            || (expected.executable && metadata.permissions().mode() & 0o111 == 0)
        {
            return Err(ReleaseError::Hash(expected.path.clone()));
        }
    }
    let mut actual_files = Vec::new();
    collect_manifest_files(&native.root, &native.root, &mut actual_files)?;
    actual_files.sort_by(|a, b| a.path.cmp(&b.path));
    if actual_files != manifest.files {
        return Err(ReleaseError::Manifest(
            "release contents differ from the manifest".to_owned(),
        ));
    }
    for required in [CONTROLLER_PROGRAM, HELPER_PROGRAM, NATIVE_CYCLE_PROGRAM] {
        if !manifest.files.iter().any(|file| file.path == required) {
            return Err(ReleaseError::Manifest(format!("missing {required}")));
        }
    }
    if !manifest
        .files
        .iter()
        .any(|file| file.path == BRIDGE_FILE && file.bytes > 0)
    {
        return Err(ReleaseError::Manifest(
            "gateway-repair-bridge.mjs is absent or empty".to_owned(),
        ));
    }
    let actual_binaries = inspect_binaries(&native.root, &manifest.files, pin.target)?;
    if actual_binaries != manifest.binaries {
        return Err(ReleaseError::Manifest(
            "binary ABI evidence differs from the manifest".to_owned(),
        ));
    }
    Ok(VerifiedRelease {
        native,
        manifest,
        verified_policy_sha256: actual_policy,
    })
}

fn validate_manifest(manifest: &ReleaseManifest, pin: &ReleasePin) -> Result<(), ReleaseError> {
    if manifest.schema_version != SCHEMA_VERSION
        || manifest.source_sha != pin.git_sha
        || manifest.platform != pin.target.as_str()
        || manifest.policy_sha256 != pin.policy_sha256
        || manifest.abi_policy != abi::ABI_POLICY
        || manifest.abi_policy_sha256 != abi_policy_sha256()
    {
        return Err(ReleaseError::Manifest(
            "identity differs from release pin or ABI policy".to_owned(),
        ));
    }
    if !is_lower_hex(&manifest.source_sha, 40)
        || !is_lower_hex(&manifest.tree_sha, 40)
        || !is_lower_hex(&manifest.policy_sha256, 64)
        || !is_lower_hex(&manifest.cargo_lock_sha256, 64)
        || !is_lower_hex(&manifest.abi_policy_sha256, 64)
    {
        return Err(ReleaseError::Manifest("hash shape is invalid".to_owned()));
    }
    for value in [&manifest.rustc, &manifest.compiler, &manifest.linker] {
        if value.is_empty() || value.len() > 512 || value.contains('\n') {
            return Err(ReleaseError::Manifest(
                "build provenance is invalid".to_owned(),
            ));
        }
    }
    let mut seen_files = BTreeSet::new();
    for file in &manifest.files {
        if file.path.is_empty()
            || file.path.starts_with('/')
            || file.path.contains("..")
            || file.path.contains('\\')
            || !is_lower_hex(&file.sha256, 64)
            || !seen_files.insert(file.path.clone())
        {
            return Err(ReleaseError::Manifest(
                "release file entry is invalid".to_owned(),
            ));
        }
    }
    let mut seen_binaries = BTreeSet::new();
    for binary in &manifest.binaries {
        if !seen_binaries.insert(binary.path.clone())
            || !is_lower_hex(&binary.sha256, 64)
            || !manifest.files.iter().any(|file| {
                file.path == binary.path
                    && file.sha256 == binary.sha256
                    && file.bytes == binary.bytes
            })
        {
            return Err(ReleaseError::Manifest(
                "binary ABI entry is not bound to a file".to_owned(),
            ));
        }
        abi::validate_policy(&binary.abi, pin.target)?;
    }
    for required in REQUIRED_ABI_BINARIES {
        if !manifest
            .binaries
            .iter()
            .any(|binary| binary.path == required)
        {
            return Err(ReleaseError::Manifest(format!(
                "missing ABI evidence for {required}"
            )));
        }
    }
    if !manifest
        .files
        .iter()
        .any(|file| file.path == BRIDGE_FILE && file.bytes > 0)
    {
        return Err(ReleaseError::Manifest(
            "gateway-repair-bridge.mjs is absent or empty".to_owned(),
        ));
    }
    if !manifest
        .files
        .iter()
        .any(|file| file.path == NATIVE_CYCLE_PROGRAM && file.executable)
    {
        return Err(ReleaseError::Manifest(
            "native-cycle is absent or not executable".to_owned(),
        ));
    }
    Ok(())
}

pub fn select_release(
    home: &Path,
    pin: &ReleasePin,
    expected_current: Option<&Path>,
    expected_policy_hash: &str,
) -> Result<PathBuf, ReleaseError> {
    let verified = verify_release(home, pin)?;
    if verified.verified_policy_sha256 != expected_policy_hash {
        return Err(ReleaseError::Hash("expected policy".to_owned()));
    }
    let base = home.join(".local/lib/codex-remote-watchdog");
    fs::create_dir_all(&base)?;
    let lock_path = base.join(DELIVERY_LOCK);
    let mut lock = RwLock::new(
        OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(lock_path)?,
    );
    let _guard = lock.write().map_err(io::Error::other)?;
    let current = base.join(CURRENT_LINK);
    if current_target(&current)? != expected_current.map(Path::to_path_buf) {
        return Err(ReleaseError::SelectorConflict);
    }
    let previous = base.join(PREVIOUS_LINK);
    if let Some(target) = current_target(&current)? {
        atomic_symlink(&target, &previous)?;
    }
    atomic_symlink(&verified.native.root, &current)?;
    Ok(verified.native.root)
}

pub fn rollback_release(
    home: &Path,
    expected_current: Option<&Path>,
    expected_policy_hash: Option<&str>,
) -> Result<PathBuf, ReleaseError> {
    let base = home.join(".local/lib/codex-remote-watchdog");
    let lock_path = base.join(DELIVERY_LOCK);
    let mut lock = RwLock::new(
        OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(lock_path)?,
    );
    let _guard = lock.write().map_err(io::Error::other)?;
    let current = base.join(CURRENT_LINK);
    let previous = base.join(PREVIOUS_LINK);
    let current_value = current_target(&current)?;
    if current_value.as_deref() != expected_current {
        return Err(ReleaseError::SelectorConflict);
    }
    let previous_value = current_target(&previous)?.ok_or(ReleaseError::SelectorConflict)?;
    // Relative symlink values are rooted at the selector's parent, not the cwd.
    let previous_root = if previous_value.is_absolute() {
        previous_value
    } else {
        base.join(previous_value)
    };
    let manifest: ReleaseManifest =
        serde_json::from_slice(&fs::read(previous_root.join(MANIFEST_FILE))?)?;
    let target = match manifest.platform.as_str() {
        "linux-arm64" => NativeTarget::LinuxArm64,
        "macos-arm64" => NativeTarget::MacosArm64,
        _ => return Err(ReleaseError::MixedTarget),
    };
    let pin = ReleasePin::new(
        manifest.source_sha.clone(),
        manifest.policy_sha256.clone(),
        target,
    )
    .map_err(|_| ReleaseError::Manifest("rollback pin".to_owned()))?;
    if expected_policy_hash.is_some_and(|expected| expected != pin.policy_sha256) {
        return Err(ReleaseError::Hash("rollback policy".to_owned()));
    }
    let verified = verify_release(home, &pin)?;
    if previous_root != verified.native.root {
        return Err(ReleaseError::SelectorConflict);
    }
    if let Some(current_value) = current_value {
        atomic_symlink(&current_value, &previous)?;
    }
    atomic_symlink(&verified.native.root, &current)?;
    Ok(verified.native.root)
}

fn current_target(path: &Path) -> Result<Option<PathBuf>, ReleaseError> {
    match fs::read_link(path) {
        Ok(target) => Ok(Some(target)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn atomic_symlink(target: &Path, link: &Path) -> Result<(), ReleaseError> {
    let parent = link
        .parent()
        .ok_or_else(|| ReleaseError::SelectorConflict)?;
    let temp = parent.join(format!(
        ".{}.tmp-{}",
        link.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("link"),
        std::process::id()
    ));
    let _ = fs::remove_file(&temp);
    std::os::unix::fs::symlink(target, &temp)?;
    fs::rename(&temp, link)?;
    Ok(())
}

pub fn target_matches(target: ExecutionTarget, pin: &ReleasePin) -> bool {
    pin.target == target.native_target()
}

pub fn platform_target() -> NativeTarget {
    if cfg!(target_os = "macos") {
        NativeTarget::MacosArm64
    } else {
        NativeTarget::LinuxArm64
    }
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests;
