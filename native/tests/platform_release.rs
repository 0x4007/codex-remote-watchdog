use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use tempfile::tempdir;
use watchdog_native::host::{NativeTarget, ReleasePin, CONTROLLER_PROGRAM, HELPER_PROGRAM};
use watchdog_native::platform::release::{
    build_manifest, policy_hash, rollback_release, select_release, verify_release, write_manifest,
    BuildProvenance, ReleaseError, BRIDGE_FILE, CURRENT_LINK, MANIFEST_FILE, PREVIOUS_LINK,
    WATCHDOG_OPS_PROGRAM,
};

fn minimal_macho() -> Vec<u8> {
    let mut bytes = vec![0_u8; 64];
    bytes[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    bytes[4..8].copy_from_slice(&0x0100_000c_u32.to_le_bytes());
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

fn make_release(home: &Path, sha: &str) -> ReleasePin {
    let root = home
        .join(".local/lib/codex-remote-watchdog/releases")
        .join(sha)
        .join("macos-arm64");
    fs::create_dir_all(root.join("policies/macos")).unwrap();
    fs::create_dir_all(root.join("ops")).unwrap();
    let binary = minimal_macho();
    for file in [CONTROLLER_PROGRAM, HELPER_PROGRAM, WATCHDOG_OPS_PROGRAM] {
        fs::write(root.join(file), &binary).unwrap();
        let mut permissions = fs::metadata(root.join(file)).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(root.join(file), permissions).unwrap();
    }
    fs::write(root.join("native-cycle"), b"#!/bin/sh\nexit 0\n").unwrap();
    let mut permissions = fs::metadata(root.join("native-cycle"))
        .unwrap()
        .permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(root.join("native-cycle"), permissions).unwrap();
    fs::write(root.join("policies/macos/read.sb"), b"policy").unwrap();
    fs::write(root.join(BRIDGE_FILE), b"// synthetic bridge\n").unwrap();
    let policy = policy_hash(&root).unwrap();
    let pin = ReleasePin::new(sha, policy, NativeTarget::MacosArm64).unwrap();
    let manifest = build_manifest(
        &root,
        &pin,
        sha,
        &"b".repeat(40),
        &BuildProvenance::new("rustc 1.86.0", "clang 21.0.0", "ld64"),
        &"c".repeat(64),
    )
    .unwrap();
    write_manifest(&root, &manifest).unwrap();
    pin
}

fn selectors(base: &Path) -> [(std::ffi::OsString, std::time::SystemTime); 2] {
    [CURRENT_LINK, PREVIOUS_LINK].map(|link| {
        let path = base.join(link);
        (
            fs::read_link(&path).unwrap().into_os_string(),
            fs::symlink_metadata(path).unwrap().modified().unwrap(),
        )
    })
}

#[test]
fn immutable_release_verify_select_and_rollback_bind_exact_abi_bytes() {
    let home = tempdir().unwrap();
    let first = make_release(home.path(), &"1".repeat(40));
    let second = make_release(home.path(), &"2".repeat(40));
    let first_root = verify_release(home.path(), &first).unwrap().native.root;
    let second_root = verify_release(home.path(), &second).unwrap().native.root;
    let base = home.path().join(".local/lib/codex-remote-watchdog");

    assert_eq!(
        select_release(home.path(), &first, None, &first.policy_sha256).unwrap(),
        first_root
    );
    assert_eq!(fs::read_link(base.join(CURRENT_LINK)).unwrap(), first_root);
    assert_eq!(
        select_release(
            home.path(),
            &second,
            Some(&first_root),
            &second.policy_sha256
        )
        .unwrap(),
        second_root
    );
    assert_eq!(
        rollback_release(home.path(), Some(&second_root), Some(&first.policy_sha256)).unwrap(),
        first_root
    );
    assert_eq!(fs::read_link(base.join(CURRENT_LINK)).unwrap(), first_root);
    assert_eq!(
        fs::read_link(base.join(PREVIOUS_LINK)).unwrap(),
        second_root
    );
    assert_eq!(
        fs::read(base.join(CURRENT_LINK).join(HELPER_PROGRAM)).unwrap(),
        minimal_macho()
    );

    let helper = second_root.join(HELPER_PROGRAM);
    let mut changed = minimal_macho();
    changed[44..48].copy_from_slice(&(99_u32 << 16).to_le_bytes());
    fs::write(&helper, changed).unwrap();
    assert!(verify_release(home.path(), &second).is_err());
    fs::write(&helper, minimal_macho()).unwrap();
    fs::write(second_root.join(BRIDGE_FILE), b"tampered bridge").unwrap();
    assert!(verify_release(home.path(), &second).is_err());
}

#[test]
fn rollback_refuses_copied_manifest_at_unverified_previous_target() {
    let home = tempdir().unwrap();
    let first = make_release(home.path(), &"4".repeat(40));
    let second = make_release(home.path(), &"5".repeat(40));
    let first_root = verify_release(home.path(), &first).unwrap().native.root;
    let second_root = verify_release(home.path(), &second).unwrap().native.root;
    let base = home.path().join(".local/lib/codex-remote-watchdog");
    select_release(home.path(), &first, None, &first.policy_sha256).unwrap();
    select_release(
        home.path(),
        &second,
        Some(&first_root),
        &second.policy_sha256,
    )
    .unwrap();

    let unchecked = base.join("rollback-copy");
    for file in [
        CONTROLLER_PROGRAM,
        HELPER_PROGRAM,
        WATCHDOG_OPS_PROGRAM,
        "native-cycle",
        BRIDGE_FILE,
        "policies/macos/read.sb",
        MANIFEST_FILE,
    ] {
        let destination = unchecked.join(file);
        fs::create_dir_all(destination.parent().unwrap()).unwrap();
        fs::copy(first_root.join(file), destination).unwrap();
    }
    fs::write(
        unchecked.join(HELPER_PROGRAM),
        b"unverified tampered helper",
    )
    .unwrap();
    assert_ne!(
        fs::read(unchecked.join(HELPER_PROGRAM)).unwrap(),
        fs::read(first_root.join(HELPER_PROGRAM)).unwrap()
    );
    assert_eq!(
        fs::read(unchecked.join(MANIFEST_FILE)).unwrap(),
        fs::read(first_root.join(MANIFEST_FILE)).unwrap()
    );
    assert_eq!(
        verify_release(home.path(), &first).unwrap().native.root,
        first_root
    );

    for target in [unchecked, PathBuf::from("rollback-copy")] {
        fs::remove_file(base.join(PREVIOUS_LINK)).unwrap();
        symlink(target, base.join(PREVIOUS_LINK)).unwrap();
        let before = selectors(&base);
        let result = rollback_release(home.path(), Some(&second_root), Some(&first.policy_sha256));
        assert!(
            matches!(result, Err(ReleaseError::SelectorConflict)),
            "unchecked previous target must be refused: {result:?}"
        );
        assert_eq!(selectors(&base), before);
    }
}

#[test]
fn rollback_refuses_alias_and_tampered_canonical_previous_without_selector_changes() {
    let home = tempdir().unwrap();
    let first = make_release(home.path(), &"6".repeat(40));
    let second = make_release(home.path(), &"7".repeat(40));
    let first_root = verify_release(home.path(), &first).unwrap().native.root;
    let second_root = verify_release(home.path(), &second).unwrap().native.root;
    let base = home.path().join(".local/lib/codex-remote-watchdog");
    select_release(home.path(), &first, None, &first.policy_sha256).unwrap();
    select_release(
        home.path(),
        &second,
        Some(&first_root),
        &second.policy_sha256,
    )
    .unwrap();
    let before = selectors(&base);
    assert!(matches!(
        rollback_release(home.path(), Some(&second_root), Some(&"0".repeat(64))),
        Err(ReleaseError::Hash(_))
    ));
    assert_eq!(selectors(&base), before);
    let alias = base.join("rollback-alias");
    symlink(&first_root, &alias).unwrap();

    for target in [&alias, &first_root] {
        fs::remove_file(base.join(PREVIOUS_LINK)).unwrap();
        symlink(target, base.join(PREVIOUS_LINK)).unwrap();
        let before = selectors(&base);
        if target == &first_root {
            fs::write(
                first_root.join(HELPER_PROGRAM),
                b"tampered canonical helper",
            )
            .unwrap();
        }
        let result = rollback_release(home.path(), Some(&second_root), Some(&first.policy_sha256));
        if target == &alias {
            assert!(matches!(result, Err(ReleaseError::SelectorConflict)));
        } else {
            assert!(matches!(result, Err(ReleaseError::Hash(_))));
        }
        assert_eq!(selectors(&base), before);
    }
}

#[test]
fn release_path_rejects_relative_pin_and_wrong_target() {
    assert!(ReleasePin::new("../escape", "b".repeat(64), NativeTarget::LinuxArm64).is_err());
    let pin = ReleasePin::new("a".repeat(40), "b".repeat(64), NativeTarget::MacosArm64).unwrap();
    let home = tempdir().unwrap();
    assert!(verify_release(home.path(), &pin).is_err());
    let _ = PathBuf::new();
}

#[test]
fn tampered_manifest_abi_evidence_or_policy_is_refused() {
    let home = tempdir().unwrap();
    let pin = make_release(home.path(), &"3".repeat(40));
    let release = home
        .path()
        .join(".local/lib/codex-remote-watchdog/releases")
        .join(&pin.git_sha)
        .join("macos-arm64");
    let manifest_path = release.join(".release.json");
    let original = fs::read(&manifest_path).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
    value["binaries"][0]["abi"]["macosMinimumOs"] = serde_json::Value::String("99.0".to_owned());
    fs::write(&manifest_path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    assert!(verify_release(home.path(), &pin).is_err());
    fs::write(&manifest_path, &original).unwrap();
    verify_release(home.path(), &pin).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
    value["abiPolicySha256"] = serde_json::Value::String("0".repeat(64));
    fs::write(&manifest_path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    assert!(verify_release(home.path(), &pin).is_err());
}
