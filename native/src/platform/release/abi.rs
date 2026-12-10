//! Binary compatibility policy and evidence shared by packaging and verification.

use super::ReleaseError;
use crate::host::NativeTarget;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const ABI_POLICY: &str = "watchdog-native-abi-v1:linux-arm64=elf64-le-aarch64,interp=/lib/ld-linux-aarch64.so.1,max-glibc=2.36,system-needed-only,no-rpath;macos-arm64=macho64-arm64,platform=macos,minimum-os<=host,system-dylibs-only,no-rpath";
pub const LINUX_INTERPRETER: &str = "/lib/ld-linux-aarch64.so.1";
pub const LINUX_MAX_GLIBC: (u64, u64) = (2, 36);
pub const MACOS_BASELINE: (u64, u64) = (11, 0);
pub const MAX_BINARY_BYTES: u64 = 64 * 1024 * 1024;

pub const LINUX_SYSTEM_LIBRARIES: &[&str] = &[
    "libc.so.6",
    "libgcc_s.so.1",
    "libm.so.6",
    "libdl.so.2",
    "libpthread.so.0",
    "librt.so.1",
];
pub const MACOS_SYSTEM_PREFIXES: &[&str] = &["/usr/lib/", "/System/Library/Frameworks/"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionLibrary {
    pub library: String,
    pub versions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AbiEvidence {
    pub format: String,
    pub architecture: String,
    pub file_type: String,
    pub dynamic: bool,
    pub interpreter: Option<String>,
    pub needed: Vec<String>,
    pub version_libraries: Vec<VersionLibrary>,
    pub glibc_versions: Vec<String>,
    pub max_glibc: Option<String>,
    pub other_version_needs: Vec<String>,
    pub rpath: Vec<String>,
    pub runpath: Vec<String>,
    pub macos_platform: Option<String>,
    pub macos_minimum_os: Option<String>,
    pub macos_sdk: Option<String>,
    pub macos_dylibs: Vec<String>,
}

impl AbiEvidence {
    pub fn empty(target: NativeTarget) -> Self {
        let (format, architecture) = match target {
            NativeTarget::LinuxArm64 => ("elf", "aarch64"),
            NativeTarget::MacosArm64 => ("macho", "arm64"),
        };
        Self {
            format: format.to_owned(),
            architecture: architecture.to_owned(),
            file_type: "executable".to_owned(),
            dynamic: true,
            interpreter: None,
            needed: Vec::new(),
            version_libraries: Vec::new(),
            glibc_versions: Vec::new(),
            max_glibc: None,
            other_version_needs: Vec::new(),
            rpath: Vec::new(),
            runpath: Vec::new(),
            macos_platform: None,
            macos_minimum_os: None,
            macos_sdk: None,
            macos_dylibs: Vec::new(),
        }
    }
}

pub fn inspect_binary_abi(path: &Path, target: NativeTarget) -> Result<AbiEvidence, ReleaseError> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(ReleaseError::WrongAbi(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if metadata.len() > MAX_BINARY_BYTES {
        return Err(ReleaseError::WrongAbi(format!(
            "{} exceeds the bounded binary size",
            path.display()
        )));
    }
    let bytes = fs::read(path)?;
    let evidence = inspect_bytes(&bytes, target)?;
    validate_policy(&evidence, target)?;
    Ok(evidence)
}

pub fn inspect_bytes(bytes: &[u8], target: NativeTarget) -> Result<AbiEvidence, ReleaseError> {
    let is_elf = bytes.starts_with(b"\x7fELF");
    let is_macho = bytes.len() >= 4
        && (bytes[..4] == [0xcf, 0xfa, 0xed, 0xfe] || bytes[..4] == [0xce, 0xfa, 0xed, 0xfe]);
    match target {
        NativeTarget::LinuxArm64 if is_elf => super::elf::parse(bytes),
        NativeTarget::MacosArm64 if is_macho => super::macho::parse(bytes),
        NativeTarget::LinuxArm64 => Err(ReleaseError::WrongAbi(
            "expected a 64-bit little-endian AArch64 ELF executable".to_owned(),
        )),
        NativeTarget::MacosArm64 => Err(ReleaseError::WrongAbi(
            "expected a 64-bit little-endian arm64 Mach-O executable".to_owned(),
        )),
    }
}

pub fn validate_policy(evidence: &AbiEvidence, target: NativeTarget) -> Result<(), ReleaseError> {
    if evidence.architecture
        != match target {
            NativeTarget::LinuxArm64 => "aarch64",
            NativeTarget::MacosArm64 => "arm64",
        }
    {
        return Err(ReleaseError::WrongAbi(format!(
            "architecture {} does not match target",
            evidence.architecture
        )));
    }
    match target {
        NativeTarget::LinuxArm64 => validate_linux(evidence),
        NativeTarget::MacosArm64 => validate_macos(evidence),
    }
}

fn validate_linux(evidence: &AbiEvidence) -> Result<(), ReleaseError> {
    if evidence.format != "elf" || evidence.file_type != "pie-executable" {
        return Err(ReleaseError::WrongAbi(
            "Linux binary must be a dynamically loaded PIE ELF executable".to_owned(),
        ));
    }
    if !evidence.dynamic || evidence.interpreter.as_deref() != Some(LINUX_INTERPRETER) {
        return Err(ReleaseError::WrongAbi(format!(
            "Linux interpreter must be {LINUX_INTERPRETER}"
        )));
    }
    if evidence.needed.is_empty()
        || evidence
            .needed
            .iter()
            .any(|name| !LINUX_SYSTEM_LIBRARIES.contains(&name.as_str()) || name.contains('/'))
    {
        return Err(ReleaseError::WrongAbi(
            "Linux dependencies escape the fixed system set".to_owned(),
        ));
    }
    if !evidence.rpath.is_empty() || !evidence.runpath.is_empty() {
        return Err(ReleaseError::WrongAbi(
            "Linux RPATH/RUNPATH is not permitted".to_owned(),
        ));
    }
    if evidence.other_version_needs.iter().any(|name| {
        name == "GLIBC_PRIVATE" || !(name.starts_with("GCC_") || name.starts_with("GLIBCXX_"))
    }) {
        return Err(ReleaseError::WrongAbi(
            "unexpected or private version dependency".to_owned(),
        ));
    }
    if evidence.glibc_versions.is_empty() {
        return Err(ReleaseError::WrongAbi(
            "no GLIBC symbol-version evidence".to_owned(),
        ));
    }
    let max = evidence
        .max_glibc
        .as_deref()
        .and_then(parse_dotted)
        .ok_or_else(|| ReleaseError::WrongAbi("GLIBC maximum is unparseable".to_owned()))?;
    if (max.0, max.1) > LINUX_MAX_GLIBC {
        return Err(ReleaseError::WrongAbi(format!(
            "required GLIBC {}.{} exceeds 2.36",
            max.0, max.1
        )));
    }
    if let Some(host) = host_glibc() {
        if (max.0, max.1) > host {
            return Err(ReleaseError::WrongAbi(format!(
                "required GLIBC {}.{} exceeds this host's {}.{}",
                max.0, max.1, host.0, host.1
            )));
        }
    } else if cfg!(target_os = "linux") {
        return Err(ReleaseError::WrongAbi(
            "host GLIBC version could not be proven".to_owned(),
        ));
    }
    Ok(())
}

fn validate_macos(evidence: &AbiEvidence) -> Result<(), ReleaseError> {
    if evidence.format != "macho"
        || evidence.file_type != "executable"
        || evidence.macos_platform.as_deref() != Some("macos")
    {
        return Err(ReleaseError::WrongAbi(
            "Mac binary must be an arm64 macOS executable".to_owned(),
        ));
    }
    if !evidence.rpath.is_empty() || !evidence.runpath.is_empty() {
        return Err(ReleaseError::WrongAbi(
            "macOS RPATH/RUNPATH is not permitted".to_owned(),
        ));
    }
    if evidence.macos_dylibs.iter().any(|path| {
        !MACOS_SYSTEM_PREFIXES
            .iter()
            .any(|prefix| path.starts_with(prefix))
    }) {
        return Err(ReleaseError::WrongAbi(
            "macOS dependency escapes the system library locations".to_owned(),
        ));
    }
    let minimum = evidence
        .macos_minimum_os
        .as_deref()
        .and_then(parse_dotted)
        .ok_or_else(|| ReleaseError::WrongAbi("macOS minimum OS is unparseable".to_owned()))?;
    let host = host_macos().or_else(|| Some((MACOS_BASELINE.0, MACOS_BASELINE.1, 0)));
    if let Some(host) = host {
        if minimum > host {
            return Err(ReleaseError::WrongAbi(format!(
                "macOS minimum {}.{} exceeds selected host {}.{}",
                minimum.0, minimum.1, host.0, host.1
            )));
        }
    }
    Ok(())
}

pub fn parse_dotted(value: &str) -> Option<(u64, u64, u64)> {
    let mut parts = value.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn format_dotted((major, minor, patch): (u64, u64, u64)) -> String {
    if patch == 0 {
        format!("{major}.{minor}")
    } else {
        format!("{major}.{minor}.{patch}")
    }
}

pub fn max_glibc(versions: &[String]) -> Option<String> {
    versions
        .iter()
        .filter_map(|version| parse_dotted(version).map(|parsed| (parsed, version)))
        .max_by(|left, right| left.0.cmp(&right.0))
        .map(|(_, version)| version.clone())
}

pub fn sort_versions(versions: &mut Vec<String>) {
    versions.sort_by(|left, right| {
        parse_dotted(left)
            .cmp(&parse_dotted(right))
            .then_with(|| left.cmp(right))
    });
    versions.dedup();
}

#[cfg(target_os = "macos")]
fn host_macos() -> Option<(u64, u64, u64)> {
    use std::ffi::CStr;
    let name = b"kern.osproductversion\0";
    let mut length = 0_usize;
    let status = unsafe {
        libc::sysctlbyname(
            name.as_ptr().cast(),
            std::ptr::null_mut(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 || length == 0 || length > 64 {
        return None;
    }
    let mut buffer = vec![0_u8; length];
    let status = unsafe {
        libc::sysctlbyname(
            name.as_ptr().cast(),
            buffer.as_mut_ptr().cast(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return None;
    }
    let value = unsafe { CStr::from_ptr(buffer.as_ptr().cast()) }
        .to_str()
        .ok()?;
    parse_dotted(value)
}

#[cfg(not(target_os = "macos"))]
fn host_macos() -> Option<(u64, u64, u64)> {
    None
}

#[cfg(target_os = "linux")]
fn host_glibc() -> Option<(u64, u64)> {
    use std::ffi::CStr;
    let pointer = unsafe { libc::gnu_get_libc_version() };
    if pointer.is_null() {
        return None;
    }
    let value = unsafe { CStr::from_ptr(pointer) }.to_str().ok()?;
    let parsed = parse_dotted(value)?;
    Some((parsed.0, parsed.1))
}

#[cfg(not(target_os = "linux"))]
fn host_glibc() -> Option<(u64, u64)> {
    None
}
