//! Bounded ELF64 little-endian AArch64 parser for release ABI evidence.

use super::abi::{self, AbiEvidence, VersionLibrary, LINUX_MAX_GLIBC};
use super::ReleaseError;
use std::collections::BTreeMap;

const ELF_HEADER: usize = 64;
const PROGRAM_HEADER: usize = 56;
const DYNAMIC_ENTRY: usize = 16;
const MAX_PROGRAM_HEADERS: usize = 1024;
const MAX_DYNAMIC_ENTRIES: usize = 65536;
const MAX_VERSION_NEEDS: usize = 1024;
const MAX_VERSION_AUX: usize = 128;
const MAX_NEEDED: usize = 64;
const MAX_STRING: usize = 4096;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;
const DT_VERNEED: u64 = 0x6fff_fffe;
const DT_VERNEEDNUM: u64 = 0x6fff_ffff;

struct Load {
    offset: u64,
    vaddr: u64,
    filesz: u64,
}

pub(super) fn parse(bytes: &[u8]) -> Result<AbiEvidence, ReleaseError> {
    if bytes.len() < ELF_HEADER || &bytes[..4] != b"\x7fELF" {
        return fail("header is absent or truncated");
    }
    if bytes[4] != 2 || bytes[5] != 1 {
        return fail("class/data must be ELF64 little-endian");
    }
    let e_type = u16(bytes, 16)?;
    let e_machine = u16(bytes, 18)?;
    let e_version = u32(bytes, 20)?;
    if e_version != 1 || e_machine != 183 {
        return fail("ELF version or AArch64 machine is wrong");
    }
    if e_type != 3 {
        return fail("only ET_DYN PIE executables are accepted");
    }
    let phoff = u64(bytes, 32)?;
    let phentsize = u16(bytes, 54)? as usize;
    let phnum = u16(bytes, 56)? as usize;
    if phentsize as u64 != PROGRAM_HEADER as u64 || phnum == 0 || phnum > MAX_PROGRAM_HEADERS {
        return fail("program header table is invalid");
    }
    let ph_end = checked(
        phoff as usize,
        phnum * PROGRAM_HEADER,
        bytes.len(),
        "program headers",
    )?;

    let mut loads = Vec::new();
    let mut interpreter = None;
    let mut dynamic = None;
    for index in 0..phnum {
        let at = phoff as usize + index * PROGRAM_HEADER;
        let p_type = u32(bytes, at)?;
        let p_offset = u64(bytes, at + 8)?;
        let p_vaddr = u64(bytes, at + 16)?;
        let p_filesz = u64(bytes, at + 32)?;
        checked(p_offset as usize, p_filesz as usize, bytes.len(), "segment")?;
        match p_type {
            PT_LOAD => loads.push(Load {
                offset: p_offset,
                vaddr: p_vaddr,
                filesz: p_filesz,
            }),
            PT_INTERP => {
                if interpreter.is_some() {
                    return fail("multiple PT_INTERP segments");
                }
                interpreter = Some(interp_string(bytes, p_offset as usize, p_filesz as usize)?);
            }
            PT_DYNAMIC => {
                if dynamic.is_some() {
                    return fail("multiple PT_DYNAMIC segments");
                }
                dynamic = Some((p_offset as usize, p_filesz as usize));
            }
            _ => {}
        }
    }
    let _ = ph_end;
    let (dyn_offset, dyn_size) = dynamic.ok_or_else(|| abi_error("PT_DYNAMIC is absent"))?;
    if dyn_size == 0 || dyn_size % DYNAMIC_ENTRY != 0 {
        return fail("dynamic table size is invalid");
    }
    let dyn_count = dyn_size / DYNAMIC_ENTRY;
    if dyn_count > MAX_DYNAMIC_ENTRIES {
        return fail("dynamic table is unbounded");
    }
    let mut strtab = None;
    let mut strsz = None;
    let mut needed_offsets = Vec::new();
    let mut rpath_offsets = Vec::new();
    let mut runpath_offsets = Vec::new();
    let mut verneed = None;
    let mut verneednum = None;
    for index in 0..dyn_count {
        let at = dyn_offset + index * DYNAMIC_ENTRY;
        let tag = u64(bytes, at)?;
        let value = u64(bytes, at + 8)?;
        if tag == DT_NULL {
            break;
        }
        match tag {
            DT_NEEDED => {
                if needed_offsets.len() >= MAX_NEEDED {
                    return fail("too many DT_NEEDED entries");
                }
                needed_offsets.push(value);
            }
            DT_STRTAB => strtab = Some(value),
            DT_STRSZ => strsz = Some(value),
            DT_RPATH => rpath_offsets.push(value),
            DT_RUNPATH => runpath_offsets.push(value),
            DT_VERNEED => verneed = Some(value),
            DT_VERNEEDNUM => verneednum = Some(value),
            _ => {}
        }
    }
    let strtab = strtab.ok_or_else(|| abi_error("DT_STRTAB is absent"))?;
    let strsz = strsz.ok_or_else(|| abi_error("DT_STRSZ is absent"))?;
    if strsz == 0 || strsz > 1024 * 1024 {
        return fail("dynamic string table is invalid");
    }
    let str_offset = vaddr_offset(&loads, strtab, strsz)?;
    let strings = Strings {
        bytes,
        offset: str_offset,
        size: strsz as usize,
    };
    let mut needed = Vec::new();
    for value in needed_offsets {
        needed.push(strings.read(value)?);
    }
    needed.sort();
    needed.dedup();
    let mut rpath = Vec::new();
    for value in rpath_offsets {
        rpath.push(strings.read(value)?);
    }
    let mut runpath = Vec::new();
    for value in runpath_offsets {
        runpath.push(strings.read(value)?);
    }
    let mut glibc = Vec::new();
    let mut other = Vec::new();
    let mut libraries: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(address) = verneed {
        let count = verneednum.ok_or_else(|| abi_error("DT_VERNEEDNUM is absent"))?;
        if count == 0 || count > MAX_VERSION_NEEDS as u64 {
            return fail("version-need count is invalid");
        }
        let start = vaddr_offset(&loads, address, 16)?;
        let mut offset = start;
        for need_index in 0..count {
            checked(offset, 16, bytes.len(), "version need")?;
            let version = u16(bytes, offset)?;
            let aux_count = u16(bytes, offset + 2)? as usize;
            let file_offset = u32(bytes, offset + 4)?;
            let aux_offset = u32(bytes, offset + 8)? as usize;
            let next = u32(bytes, offset + 12)? as usize;
            if version != 1 || aux_count > MAX_VERSION_AUX {
                return fail("version need header is invalid");
            }
            let library = strings.read(file_offset as u64)?;
            let mut aux = checked(offset, aux_offset, bytes.len(), "version aux")?;
            for aux_index in 0..aux_count {
                checked(aux, 16, bytes.len(), "version aux entry")?;
                let name_offset = u32(bytes, aux + 8)?;
                let aux_next = u32(bytes, aux + 12)? as usize;
                let name = strings.read(name_offset as u64)?;
                if name == "GLIBC_PRIVATE" {
                    return fail("GLIBC_PRIVATE is forbidden");
                }
                let entry = libraries.entry(library.clone()).or_default();
                if let Some(version) = name.strip_prefix("GLIBC_") {
                    if abi::parse_dotted(version).is_none() {
                        return fail("GLIBC version token is malformed");
                    }
                    glibc.push(version.to_owned());
                    entry.push(name.clone());
                } else {
                    other.push(name.clone());
                    entry.push(name.clone());
                }
                if aux_index + 1 < aux_count {
                    if aux_next == 0 {
                        return fail("version aux chain ended early");
                    }
                    aux = checked(aux, aux_next, bytes.len(), "version aux chain")?;
                }
            }
            if need_index + 1 < count {
                if next == 0 {
                    return fail("version need chain ended early");
                }
                offset = checked(offset, next, bytes.len(), "version need chain")?;
            }
        }
    }
    abi::sort_versions(&mut glibc);
    other.sort();
    other.dedup();
    for versions in libraries.values_mut() {
        abi::sort_versions(versions);
    }
    let max = abi::max_glibc(&glibc);
    if max
        .as_deref()
        .and_then(abi::parse_dotted)
        .is_some_and(|value| (value.0, value.1) > LINUX_MAX_GLIBC)
    {
        return fail("required GLIBC exceeds the policy ceiling");
    }
    let version_libraries = libraries
        .into_iter()
        .map(|(library, versions)| VersionLibrary { library, versions })
        .collect();
    Ok(AbiEvidence {
        format: "elf".to_owned(),
        architecture: "aarch64".to_owned(),
        file_type: "pie-executable".to_owned(),
        dynamic: true,
        interpreter,
        needed,
        version_libraries,
        glibc_versions: glibc,
        max_glibc: max,
        other_version_needs: other,
        rpath,
        runpath,
        macos_platform: None,
        macos_minimum_os: None,
        macos_sdk: None,
        macos_dylibs: Vec::new(),
    })
}

struct Strings<'a> {
    bytes: &'a [u8],
    offset: usize,
    size: usize,
}

impl Strings<'_> {
    fn read(&self, index: u64) -> Result<String, ReleaseError> {
        if index >= self.size as u64 {
            return fail("dynamic string offset escapes the table");
        }
        let start = checked(
            self.offset,
            index as usize,
            self.bytes.len(),
            "dynamic string",
        )?;
        let end_limit = checked(
            self.offset,
            self.size,
            self.bytes.len(),
            "dynamic string table",
        )?;
        let tail = &self.bytes[start..end_limit];
        let end = tail
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| abi_error("dynamic string is unterminated"))?;
        if end > MAX_STRING {
            return fail("dynamic string exceeds the bound");
        }
        let text = std::str::from_utf8(&tail[..end])
            .map_err(|_| abi_error("dynamic string is not UTF-8"))?;
        Ok(text.to_owned())
    }
}

fn vaddr_offset(loads: &[Load], address: u64, size: u64) -> Result<usize, ReleaseError> {
    for load in loads {
        let Some(end) = address.checked_add(size) else {
            return fail("virtual address overflows");
        };
        let Some(segment_end) = load.vaddr.checked_add(load.filesz) else {
            return fail("load segment overflows");
        };
        if address >= load.vaddr && end <= segment_end {
            let delta = address - load.vaddr;
            let offset = load
                .offset
                .checked_add(delta)
                .ok_or_else(|| abi_error("virtual-to-file offset overflows"))?;
            return Ok(offset as usize);
        }
    }
    fail("virtual address is not backed by a PT_LOAD segment")
}

fn interp_string(bytes: &[u8], offset: usize, size: usize) -> Result<String, ReleaseError> {
    let end = checked(offset, size, bytes.len(), "interpreter segment")?;
    let segment = &bytes[offset..end];
    let nul = segment
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| abi_error("interpreter is unterminated"))?;
    if nul == 0 || nul > MAX_STRING {
        return fail("interpreter string is invalid");
    }
    std::str::from_utf8(&segment[..nul])
        .map(str::to_owned)
        .map_err(|_| abi_error("interpreter is not UTF-8"))
}

fn checked(offset: usize, size: usize, limit: usize, label: &str) -> Result<usize, ReleaseError> {
    let end = offset
        .checked_add(size)
        .ok_or_else(|| abi_error(&format!("{label} offset overflows")))?;
    if end > limit {
        return fail(&format!("{label} escapes the file"));
    }
    Ok(end)
}

fn u16(bytes: &[u8], at: usize) -> Result<u16, ReleaseError> {
    let end = checked(at, 2, bytes.len(), "u16")?;
    Ok(u16::from_le_bytes([bytes[end - 2], bytes[end - 1]]))
}

fn u32(bytes: &[u8], at: usize) -> Result<u32, ReleaseError> {
    let end = checked(at, 4, bytes.len(), "u32")?;
    Ok(u32::from_le_bytes(
        bytes[end - 4..end].try_into().expect("bounded"),
    ))
}

fn u64(bytes: &[u8], at: usize) -> Result<u64, ReleaseError> {
    let end = checked(at, 8, bytes.len(), "u64")?;
    Ok(u64::from_le_bytes(
        bytes[end - 8..end].try_into().expect("bounded"),
    ))
}

fn abi_error(detail: &str) -> ReleaseError {
    ReleaseError::WrongAbi(format!("ELF: {detail}"))
}

fn fail<T>(detail: &str) -> Result<T, ReleaseError> {
    Err(abi_error(detail))
}
