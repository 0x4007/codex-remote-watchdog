use std::process::Command;

#[test]
fn dev_binaries_fail_closed_without_an_immutable_release_manifest() {
    let controller = Command::new(env!("CARGO_BIN_EXE_run-controller"))
        .output()
        .unwrap();
    assert_eq!(controller.status.code(), Some(78));
    assert!(controller.stdout.is_empty());

    let helper = Command::new(env!("CARGO_BIN_EXE_run-helper"))
        .arg("inspect")
        .output()
        .unwrap();
    assert_eq!(helper.status.code(), Some(78));
    assert!(helper.stdout.is_empty());
}

#[test]
fn helper_entrypoint_rejects_an_eighteenth_verb_before_launch() {
    let helper = Command::new(env!("CARGO_BIN_EXE_run-helper"))
        .arg("shell")
        .output()
        .unwrap();
    assert_eq!(helper.status.code(), Some(64));
    assert!(helper.stdout.is_empty());
}

#[test]
fn controller_entrypoint_rejects_flags_before_launch() {
    let controller = Command::new(env!("CARGO_BIN_EXE_run-controller"))
        .arg("--help")
        .output()
        .unwrap();
    assert_eq!(controller.status.code(), Some(64));
    assert!(controller.stdout.is_empty());
}
