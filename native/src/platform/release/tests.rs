use super::*;

fn minimal_macho() -> Vec<u8> {
    let mut bytes = vec![0_u8; 32 + 32];
    bytes[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    bytes[4..8].copy_from_slice(&0x0100_000c_u32.to_le_bytes());
    bytes[8..12].copy_from_slice(&0_u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&2_u32.to_le_bytes());
    bytes[16..20].copy_from_slice(&1_u32.to_le_bytes());
    bytes[20..24].copy_from_slice(&32_u32.to_le_bytes());
    bytes[32..36].copy_from_slice(&0x32_u32.to_le_bytes());
    bytes[36..40].copy_from_slice(&32_u32.to_le_bytes());
    bytes[40..44].copy_from_slice(&1_u32.to_le_bytes());
    bytes[44..48].copy_from_slice(&(11_u32 << 16).to_le_bytes());
    bytes[48..52].copy_from_slice(&(27_u32 << 16).to_le_bytes());
    bytes[52..56].copy_from_slice(&1_u32.to_le_bytes());
    bytes[56..60].copy_from_slice(&3_u32.to_le_bytes());
    bytes
}

fn fixture(root: &Path, sha: &str) -> ReleasePin {
    let initial =
        ReleasePin::new(sha.to_owned(), "0".repeat(64), NativeTarget::MacosArm64).unwrap();
    let release = root
        .join(".local/lib/codex-remote-watchdog/releases")
        .join(&initial.git_sha)
        .join("macos-arm64");
    fs::create_dir_all(release.join("policies/macos")).unwrap();
    fs::create_dir_all(release.join("ops")).unwrap();
    let binary = minimal_macho();
    for name in REQUIRED_ABI_BINARIES {
        fs::write(release.join(name), &binary).unwrap();
    }
    fs::write(release.join("native-cycle"), b"#!/bin/sh\nexit 0\n").unwrap();
    let mut permissions = fs::metadata(release.join("native-cycle"))
        .unwrap()
        .permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(release.join("native-cycle"), permissions).unwrap();
    fs::write(release.join("policies/macos/read.sb"), b"policy").unwrap();
    fs::write(release.join(BRIDGE_FILE), b"// synthetic bridge fixture\n").unwrap();
    for file in [CONTROLLER_PROGRAM, HELPER_PROGRAM, WATCHDOG_OPS_PROGRAM] {
        let mut permissions = fs::metadata(release.join(file)).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(release.join(file), permissions).unwrap();
    }
    let policy = policy_hash(&release).unwrap();
    let pin = ReleasePin::new(initial.git_sha, policy, NativeTarget::MacosArm64).unwrap();
    let manifest = build_manifest(
        &release,
        &pin,
        &pin.git_sha,
        &"b".repeat(40),
        &BuildProvenance::new(
            "rustc 1.86.0 (05f9846f8 2025-03-31)",
            "clang 21.0.0",
            "ld64",
        ),
        &"c".repeat(64),
    )
    .unwrap();
    write_manifest(&release, &manifest).unwrap();
    pin
}

#[test]
fn verification_binds_actual_abi_files_and_rejects_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let pin = fixture(dir.path(), &"a".repeat(40));
    verify_release(dir.path(), &pin).unwrap();
    let helper = dir
        .path()
        .join(".local/lib/codex-remote-watchdog/releases")
        .join(&pin.git_sha)
        .join("macos-arm64/run-helper");
    fs::write(&helper, minimal_macho()).unwrap();
    let mut changed = minimal_macho();
    changed[44..48].copy_from_slice(&(99_u32 << 16).to_le_bytes());
    fs::write(&helper, changed).unwrap();
    assert!(verify_release(dir.path(), &pin).is_err());
}

#[test]
fn binary_abi_parser_accepts_arm64_macho_and_rejects_elf_target() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("macho");
    fs::write(&path, minimal_macho()).unwrap();
    verify_binary_abi(&path, NativeTarget::MacosArm64).unwrap();
    assert!(verify_binary_abi(&path, NativeTarget::LinuxArm64).is_err());
}

#[test]
fn selection_and_rollback_reverify_immutable_abi_manifests() {
    let dir = tempfile::tempdir().unwrap();
    let first = fixture(dir.path(), &"a".repeat(40));
    let second = fixture(dir.path(), &"d".repeat(40));
    let first_root = verify_release(dir.path(), &first).unwrap().native.root;
    let second_root = verify_release(dir.path(), &second).unwrap().native.root;
    select_release(dir.path(), &first, None, &first.policy_sha256).unwrap();
    select_release(
        dir.path(),
        &second,
        Some(&first_root),
        &second.policy_sha256,
    )
    .unwrap();
    assert_eq!(
        rollback_release(dir.path(), Some(&second_root), Some(&first.policy_sha256)).unwrap(),
        first_root
    );
}

#[test]
fn rollback_resolves_relative_previous_at_selector_parent_and_publishes_verified_root() {
    for prefix in ["releases", "./releases"] {
        let dir = tempfile::tempdir().unwrap();
        let first = fixture(dir.path(), &"e".repeat(40));
        let second = fixture(dir.path(), &"f".repeat(40));
        let first_root = verify_release(dir.path(), &first).unwrap().native.root;
        let second_relative = Path::new("releases")
            .join(&second.git_sha)
            .join("macos-arm64");
        let first_relative = Path::new(prefix).join(&first.git_sha).join("macos-arm64");
        let base = dir.path().join(".local/lib/codex-remote-watchdog");
        std::os::unix::fs::symlink(&second_relative, base.join(CURRENT_LINK)).unwrap();
        std::os::unix::fs::symlink(&first_relative, base.join(PREVIOUS_LINK)).unwrap();

        let second_root = verify_release(dir.path(), &second).unwrap().native.root;
        assert!(matches!(
            rollback_release(dir.path(), Some(&second_root), Some(&first.policy_sha256)),
            Err(ReleaseError::SelectorConflict)
        ));
        assert_eq!(
            fs::read_link(base.join(CURRENT_LINK)).unwrap(),
            second_relative
        );
        assert_eq!(
            fs::read_link(base.join(PREVIOUS_LINK)).unwrap(),
            first_relative
        );

        let restored = rollback_release(
            dir.path(),
            Some(&second_relative),
            Some(&first.policy_sha256),
        )
        .unwrap();
        assert_eq!(restored.as_os_str(), first_root.as_os_str());
        assert_eq!(
            fs::read_link(base.join(CURRENT_LINK)).unwrap().as_os_str(),
            first_root.as_os_str()
        );
        assert_eq!(
            fs::read_link(base.join(PREVIOUS_LINK)).unwrap(),
            second_relative
        );
        assert_eq!(
            fs::read(base.join(CURRENT_LINK).join(HELPER_PROGRAM)).unwrap(),
            minimal_macho()
        );
    }
}
