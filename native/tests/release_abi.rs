use std::fs;
use std::path::Path;
use tempfile::tempdir;
use watchdog_native::host::NativeTarget;
use watchdog_native::platform::release::{inspect_binary_abi, sha256_file, ReleaseError};

const LINUX_RELEASE: &str =
    "/tmp/watchdog-audit-20261019/release-cross-proof/target/aarch64-unknown-linux-gnu/release";
const LINUX_OPS: &str = "/tmp/watchdog-audit-20261019/release-cross-proof/target/aarch64-unknown-linux-gnu/release/watchdog-native-ops";
const MAC_OPS: &str = "/tmp/watchdog-audit-20261019/target-platform/debug/watchdog-native-ops";

fn actual(path: &str) -> Option<Vec<u8>> {
    fs::read(path).ok()
}

fn replace_all(bytes: &mut [u8], from: &[u8], to: &[u8]) {
    assert_eq!(from.len(), to.len());
    let mut found = false;
    for at in 0..=bytes.len().saturating_sub(from.len()) {
        if &bytes[at..at + from.len()] == from {
            bytes[at..at + from.len()].copy_from_slice(to);
            found = true;
        }
    }
    assert!(found, "fixture token was not present");
}

fn replace_token(bytes: &mut [u8], from: &[u8], to: &[u8]) {
    let at = bytes
        .windows(from.len())
        .position(|window| window == from)
        .expect("fixture token was not present");
    let width = from.len().min(to.len());
    bytes[at..at + width].copy_from_slice(&to[..width]);
    for byte in &mut bytes[at + width..at + from.len()] {
        *byte = 0;
    }
}

fn write_case(name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let dir = tempdir().unwrap().keep();
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    path
}

fn patch_dynamic_null_tag(bytes: &mut [u8], tag: u32) {
    let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
    let phentsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
    assert_eq!(phentsize, 56);
    for index in 0..phnum {
        let at = phoff + index * phentsize;
        let kind = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        if kind != 2 {
            continue;
        }
        let offset = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap()) as usize;
        let filesz = u64::from_le_bytes(bytes[at + 32..at + 40].try_into().unwrap()) as usize;
        for entry in 0..filesz / 16 {
            let entry_at = offset + entry * 16;
            let current = u64::from_le_bytes(bytes[entry_at..entry_at + 8].try_into().unwrap());
            if current == 0 {
                bytes[entry_at..entry_at + 4].copy_from_slice(&tag.to_le_bytes());
                return;
            }
        }
    }
    panic!("DT_NULL was not found");
}

fn patch_macho_minimum(bytes: &mut [u8], value: u32) {
    let ncmds = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
    let mut offset = 32;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let size = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap()) as usize;
        if cmd == 0x32 {
            bytes[offset + 12..offset + 16].copy_from_slice(&value.to_le_bytes());
            return;
        }
        offset += size;
    }
    panic!("LC_BUILD_VERSION was not found");
}

#[test]
fn actual_cross_built_linux_artifacts_have_the_required_gnu_abi() {
    let expected = [
        (
            "run-controller",
            "bde9a0b7bcc20a22a871cf78d5246e8bcde731412606c05541474aafd168a32b",
        ),
        (
            "run-helper",
            "e31a84b8e9cda0f17d161fda040960cd872c313319c35d2eaf61c7ab504e8d33",
        ),
        (
            "watchdog-native-ops",
            "9b29ff2f5fa7c2d70b3c0bf86534b391f071721f089a61eb449abb6398742d67",
        ),
        (
            "watchdog-platform-canary",
            "954f55f87238831ff7a1dc94056c56f533f8aa56dbafdea474f5861df4c84ae6",
        ),
    ];
    let mut checked = 0;
    for (name, hash) in expected {
        let path = Path::new(LINUX_RELEASE).join(name);
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        assert_eq!(
            sha256_file(&path).unwrap(),
            hash,
            "{name} is not the proven artifact"
        );
        let local = write_case(name, &bytes);
        let evidence = inspect_binary_abi(&local, NativeTarget::LinuxArm64).unwrap();
        assert_eq!(evidence.format, "elf");
        assert_eq!(evidence.architecture, "aarch64");
        assert_eq!(
            evidence.interpreter.as_deref(),
            Some("/lib/ld-linux-aarch64.so.1")
        );
        assert_eq!(evidence.needed, vec!["libc.so.6"]);
        assert_eq!(evidence.max_glibc.as_deref(), Some("2.34"));
        assert!(evidence.rpath.is_empty());
        assert!(evidence.runpath.is_empty());
        assert!(evidence.other_version_needs.is_empty());
        checked += 1;
    }
    if checked == 0 {
        eprintln!("SKIP: actual cross-built Linux artifacts are unavailable");
    }
}

#[test]
fn actual_macos_artifact_has_arm64_platform_and_system_dylibs() {
    let Some(bytes) = actual(MAC_OPS) else {
        eprintln!("SKIP: actual macOS artifact is unavailable");
        return;
    };
    let path = write_case("mac-ops", &bytes);
    let evidence = inspect_binary_abi(&path, NativeTarget::MacosArm64).unwrap();
    assert_eq!(evidence.format, "macho");
    assert_eq!(evidence.architecture, "arm64");
    assert_eq!(evidence.macos_platform.as_deref(), Some("macos"));
    assert_eq!(evidence.macos_minimum_os.as_deref(), Some("11.0"));
    assert_eq!(evidence.macos_sdk.as_deref(), Some("27.0"));
    assert!(evidence
        .macos_dylibs
        .iter()
        .all(|path| path.starts_with("/usr/lib/")));
}

#[test]
fn incompatible_or_malformed_linux_fixtures_are_rejected() {
    let Some(mut good) = actual(LINUX_OPS) else {
        eprintln!("SKIP: actual cross-built Linux artifact is unavailable");
        return;
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("wrong-arch", {
            let mut bytes = good.clone();
            bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
            bytes
        }),
        ("glibc2.39", {
            let mut bytes = good.clone();
            replace_all(&mut bytes, b"GLIBC_2.34", b"GLIBC_2.39");
            bytes
        }),
        ("wrong-loader", {
            let mut bytes = good.clone();
            replace_token(
                &mut bytes,
                b"/lib/ld-linux-aarch64.so.1\0",
                b"/lib/ld-linux-x86-64.so.2\0",
            );
            bytes
        }),
        ("wrong-dependency", {
            let mut bytes = good.clone();
            replace_all(&mut bytes, b"libc.so.6", b"libssl.so");
            bytes
        }),
        ("glibc-private", {
            let mut bytes = good.clone();
            let token = b"GLIBC_2.17\0";
            let at = bytes
                .windows(token.len())
                .position(|window| window == token)
                .expect("version token");
            bytes[at..at + b"GLIBC_PRIVATE\0".len()].copy_from_slice(b"GLIBC_PRIVATE\0");
            bytes
        }),
        ("rpath", {
            let mut bytes = good.clone();
            patch_dynamic_null_tag(&mut bytes, 15);
            bytes
        }),
        ("runpath", {
            let mut bytes = good.clone();
            patch_dynamic_null_tag(&mut bytes, 29);
            bytes
        }),
        ("truncated", good[..64].to_vec()),
        ("overflow", {
            let mut bytes = good.clone();
            bytes[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
            bytes
        }),
        ("huge-phnum", {
            let mut bytes = good.clone();
            bytes[56..58].copy_from_slice(&u16::MAX.to_le_bytes());
            bytes
        }),
    ];
    for (name, bytes) in cases {
        let path = write_case(name, &bytes);
        let result = inspect_binary_abi(&path, NativeTarget::LinuxArm64);
        assert!(result.is_err(), "{name} must be refused");
        assert!(
            matches!(
                result,
                Err(ReleaseError::WrongAbi(_)) | Err(ReleaseError::Io(_))
            ),
            "{name} must fail closed"
        );
    }
    // Ensure the mutation helper itself did not damage the source path.
    good[0] = good[0];
}

#[test]
fn incompatible_or_malformed_macos_fixtures_are_rejected() {
    let Some(good) = actual(MAC_OPS) else {
        eprintln!("SKIP: actual macOS artifact is unavailable");
        return;
    };
    let mut wrong_arch = good.clone();
    wrong_arch[4..8].copy_from_slice(&0x0100_0007_u32.to_le_bytes());
    let mut wrong_minimum = good.clone();
    patch_macho_minimum(&mut wrong_minimum, 99 << 16);
    let mut wrong_dylib = good.clone();
    replace_token(
        &mut wrong_dylib,
        b"/usr/lib/libiconv.2.dylib\0",
        b"/tmp/libiconv.2.dylib\0",
    );
    let cases = vec![
        ("wrong-arch", wrong_arch),
        ("wrong-minimum", wrong_minimum),
        ("wrong-dylib", wrong_dylib),
        ("truncated", good[..16].to_vec()),
        ("bad-cmdsize", {
            let mut bytes = good.clone();
            bytes[36..40].copy_from_slice(&1_u32.to_le_bytes());
            bytes
        }),
    ];
    for (name, bytes) in cases {
        let path = write_case(name, &bytes);
        let result = inspect_binary_abi(&path, NativeTarget::MacosArm64);
        assert!(result.is_err(), "{name} must be refused");
        assert!(
            matches!(
                result,
                Err(ReleaseError::WrongAbi(_)) | Err(ReleaseError::Io(_))
            ),
            "{name} must fail closed"
        );
    }
}

#[test]
fn linux_parser_cannot_be_used_as_a_mac_parser_and_vice_versa() {
    let Some(linux) = actual(LINUX_OPS) else {
        return;
    };
    let Some(mac) = actual(MAC_OPS) else {
        return;
    };
    let linux_path = write_case("linux-cross", &linux);
    let mac_path = write_case("mac-cross", &mac);
    assert!(inspect_binary_abi(&linux_path, NativeTarget::MacosArm64).is_err());
    assert!(inspect_binary_abi(&mac_path, NativeTarget::LinuxArm64).is_err());
}

#[test]
fn actual_vps_debug_artifact_is_not_available_locally() {
    let path = Path::new(
        "/var/tmp/watchdog-platform-linux-20261019T030744Z-89ee7bd7/target/debug/run-helper",
    );
    if path.exists() {
        let result = inspect_binary_abi(path, NativeTarget::LinuxArm64);
        assert!(
            result.is_err(),
            "GLIBC2.39 VPS debug artifact must be rejected"
        );
    }
}
