//! Bounded 64-bit little-endian arm64 Mach-O parser for release ABI evidence.

use super::abi::{self, AbiEvidence};
use super::ReleaseError;

const HEADER: usize = 32;
const MAX_COMMANDS: usize = 4096;
const LC_VERSION_MIN_MACOSX: u32 = 0x24;
const LC_BUILD_VERSION: u32 = 0x32;
const LC_LOAD_DYLIB: u32 = 0x0c;
const LC_ID_DYLIB: u32 = 0x0d;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;
const LC_RPATH: u32 = 0x8000_001c;
const PLATFORM_MACOS: u32 = 1;
const MAX_DYLIB_PATH: usize = 1024;

struct Build {
    platform: u32,
    minimum: String,
    sdk: String,
}

pub(super) fn parse(bytes: &[u8]) -> Result<AbiEvidence, ReleaseError> {
    if bytes.len() < HEADER || bytes[..4] != [0xcf, 0xfa, 0xed, 0xfe] {
        return fail("header is absent, big-endian, or truncated");
    }
    let cputype = u32(bytes, 4)?;
    let filetype = u32(bytes, 12)?;
    if cputype != 0x0100_000c {
        return fail("CPU type must be arm64");
    }
    if filetype != 2 {
        return fail("only MH_EXECUTE is accepted");
    }
    let ncmds = u32(bytes, 16)? as usize;
    let sizeofcmds = u32(bytes, 20)? as usize;
    if ncmds == 0 || ncmds > MAX_COMMANDS {
        return fail("load-command count is invalid");
    }
    let end = HEADER
        .checked_add(sizeofcmds)
        .ok_or_else(|| abi_error("load-command size overflows"))?;
    if end > bytes.len() {
        return fail("load commands escape the file");
    }
    let mut offset = HEADER;
    let mut build = None;
    let mut dylibs = Vec::new();
    let mut rpath = Vec::new();
    for _ in 0..ncmds {
        let cmd = u32(bytes, offset)?;
        let cmdsize = u32(bytes, offset + 4)? as usize;
        if cmdsize < 8 || cmdsize % 4 != 0 {
            return fail("load-command size is invalid");
        }
        let next = offset
            .checked_add(cmdsize)
            .ok_or_else(|| abi_error("load-command offset overflows"))?;
        if next > end {
            return fail("load command escapes sizeofcmds");
        }
        match cmd {
            LC_BUILD_VERSION => {
                if cmdsize < 24 {
                    return fail("LC_BUILD_VERSION is truncated");
                }
                if build.is_some() {
                    return fail("multiple build-version commands");
                }
                build = Some(Build {
                    platform: u32(bytes, offset + 8)?,
                    minimum: version(u32(bytes, offset + 12)?),
                    sdk: version(u32(bytes, offset + 16)?),
                });
            }
            LC_VERSION_MIN_MACOSX => {
                if cmdsize < 16 {
                    return fail("LC_VERSION_MIN_MACOSX is truncated");
                }
                if build.is_none() {
                    build = Some(Build {
                        platform: PLATFORM_MACOS,
                        minimum: version(u32(bytes, offset + 8)?),
                        sdk: version(u32(bytes, offset + 12)?),
                    });
                }
            }
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LAZY_LOAD_DYLIB
            | LC_LOAD_UPWARD_DYLIB => {
                let path = lc_string(bytes, offset, cmdsize)?;
                if path.is_empty() || path.len() > MAX_DYLIB_PATH {
                    return fail("dylib path is invalid");
                }
                dylibs.push(path);
            }
            LC_RPATH => {
                let path = lc_string(bytes, offset, cmdsize)?;
                rpath.push(path);
            }
            LC_ID_DYLIB => {
                // IDs on executables are irrelevant; the string still has to be bounded.
                let _ = lc_string(bytes, offset, cmdsize)?;
            }
            _ => {}
        }
        offset = next;
    }
    if offset != end {
        return fail("load-command accounting differs");
    }
    let build = build.ok_or_else(|| abi_error("no macOS platform/minimum command"))?;
    if build.platform != PLATFORM_MACOS {
        return fail("platform is not macOS");
    }
    dylibs.sort();
    dylibs.dedup();
    let minimum = build.minimum;
    Ok(AbiEvidence {
        format: "macho".to_owned(),
        architecture: "arm64".to_owned(),
        file_type: "executable".to_owned(),
        dynamic: true,
        interpreter: None,
        needed: Vec::new(),
        version_libraries: Vec::new(),
        glibc_versions: Vec::new(),
        max_glibc: None,
        other_version_needs: Vec::new(),
        rpath,
        runpath: Vec::new(),
        macos_platform: Some("macos".to_owned()),
        macos_minimum_os: Some(minimum.clone()),
        macos_sdk: Some(build.sdk),
        macos_dylibs: dylibs,
    })
}

fn version(value: u32) -> String {
    abi::format_dotted((
        u64::from(value >> 16),
        u64::from((value >> 8) & 0xff),
        u64::from(value & 0xff),
    ))
}

fn lc_string(bytes: &[u8], offset: usize, cmdsize: usize) -> Result<String, ReleaseError> {
    if cmdsize < 12 {
        return fail("lc_str command is truncated");
    }
    let str_offset = u32(bytes, offset + 8)? as usize;
    if str_offset < 12 || str_offset >= cmdsize {
        return fail("lc_str offset escapes the command");
    }
    let start = offset
        .checked_add(str_offset)
        .ok_or_else(|| abi_error("lc_str offset overflows"))?;
    let end = offset
        .checked_add(cmdsize)
        .ok_or_else(|| abi_error("lc_str command overflows"))?;
    if end > bytes.len() || start >= end {
        return fail("lc_str escapes the file");
    }
    let tail = &bytes[start..end];
    let nul = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| abi_error("lc_str is unterminated"))?;
    if nul > MAX_DYLIB_PATH {
        return fail("lc_str exceeds the bound");
    }
    std::str::from_utf8(&tail[..nul])
        .map(str::to_owned)
        .map_err(|_| abi_error("lc_str is not UTF-8"))
}

fn u32(bytes: &[u8], at: usize) -> Result<u32, ReleaseError> {
    let end = at
        .checked_add(4)
        .ok_or_else(|| abi_error("u32 offset overflows"))?;
    if end > bytes.len() {
        return fail("u32 escapes the file");
    }
    Ok(u32::from_le_bytes(
        bytes[end - 4..end].try_into().expect("bounded"),
    ))
}

fn abi_error(detail: &str) -> ReleaseError {
    ReleaseError::WrongAbi(format!("Mach-O: {detail}"))
}

fn fail<T>(detail: &str) -> Result<T, ReleaseError> {
    Err(abi_error(detail))
}
