use std::fs;
use std::os::unix::fs::PermissionsExt;
use tempfile::tempdir;
use watchdog_native::credentials::{
    account_hash, sha256_hex, user_hash, AccessBinding, AccessOwnerHost, SharedProfile,
};
use watchdog_native::state::{
    advance_host_state, due_hosts, fresh_state, load_watchdog_state, mark_decision_failure_alerted,
    record_decision_failure, record_repair_attempt, repair_attempt_due, repair_attempt_key,
    save_watchdog_state, watchdog_paths, FixedRepairFault, ReleaseCheckState, FIXED_REPAIR_FAULTS,
    REPAIR_ATTEMPT_COOLDOWN_MS,
};
use watchdog_native::HostId;

fn binding() -> AccessBinding {
    AccessBinding {
        owner_host: AccessOwnerHost::Mac,
        owner_profile: SharedProfile::Primary,
        source_sha256: sha256_hex("source"),
        leaf_sha256: sha256_hex("leaf"),
        account_id_hash: account_hash("account"),
        user_id_hash: user_hash("user"),
        extra: Default::default(),
    }
}

#[test]
fn schema1_roundtrip_preserves_counters_identity_and_unknown_fields() {
    let dir = tempdir().unwrap();
    let paths = watchdog_paths(dir.path());
    let mut state = fresh_state(1_000);
    state.updated_ms = 2_000;
    state.hosts.vps.consecutive_failures = 7;
    state.hosts.vps.consecutive_unobservable_failures = 2;
    state.hosts.vps.consecutive_relay_errored = 3;
    state.hosts.vps.gateway_outcome = Some("deferred".to_owned());
    state
        .hosts
        .mac
        .extra
        .insert("futureCounter".to_owned(), 42.into());
    state
        .pins
        .insert("primary".to_owned(), account_hash("account"));
    state
        .access_owners
        .get_or_insert_with(Default::default)
        .insert("mac:primary".to_owned(), binding());
    state
        .credential_alerts
        .insert("credential:primary:abc".to_owned(), 3_000);
    state
        .refresh_attempts
        .insert("vps:primary".to_owned(), 4_000);
    state.release = Some(ReleaseCheckState {
        checked_ms: 5_000,
        latest: Some("1.2.3".to_owned()),
        extra: Default::default(),
    });
    state
        .extra
        .insert("futureRoot".to_owned(), "preserve-me".into());

    save_watchdog_state(&paths, &state).unwrap();
    let loaded = load_watchdog_state(&paths, 9_999).unwrap();

    assert_eq!(loaded.updated_ms, 2_000);
    assert_eq!(loaded.hosts.vps.consecutive_failures, 7);
    assert_eq!(loaded.hosts.vps.consecutive_unobservable_failures, 2);
    assert_eq!(loaded.hosts.vps.consecutive_relay_errored, 3);
    assert_eq!(
        loaded.hosts.vps.gateway_outcome.as_deref(),
        Some("deferred")
    );
    assert_eq!(loaded.hosts.mac.extra["futureCounter"], 42);
    assert_eq!(loaded.extra["futureRoot"], "preserve-me");
    assert_eq!(loaded.access_owners.unwrap()["mac:primary"], binding());
    assert_eq!(loaded.credential_alerts["credential:primary:abc"], 3_000);
    assert_eq!(loaded.refresh_attempts["vps:primary"], 4_000);
    assert_eq!(loaded.release.unwrap().latest.as_deref(), Some("1.2.3"));

    let root_mode = fs::metadata(&paths.root).unwrap().permissions().mode() & 0o777;
    let file_mode = fs::metadata(&paths.state_file)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(root_mode, 0o700);
    assert_eq!(file_mode, 0o600);
}

#[test]
fn older_host_objects_gain_defaults_without_losing_unknown_data() {
    let dir = tempdir().unwrap();
    let paths = watchdog_paths(dir.path());
    fs::create_dir_all(&paths.root).unwrap();
    fs::write(
        &paths.state_file,
        r#"{
          "version": 1,
          "updatedMs": 123,
          "hosts": {
            "vps": {"nextDueMs": 10, "futureHostField": {"kept": true}},
            "mac": {}
          },
          "pins": {},
          "futureRoot": [1,2,3]
        }"#,
    )
    .unwrap();

    let loaded = load_watchdog_state(&paths, 500).unwrap();
    assert_eq!(loaded.hosts.vps.next_due_ms, 10);
    assert_eq!(loaded.hosts.vps.last_status, "pending");
    assert_eq!(loaded.hosts.vps.extra["futureHostField"]["kept"], true);
    assert_eq!(loaded.hosts.mac.next_due_ms, 500);
    assert_eq!(loaded.extra["futureRoot"], serde_json::json!([1, 2, 3]));
}

#[test]
fn due_and_next_slot_advance_are_wall_clock_bounded() {
    let mut state = fresh_state(0);
    state.hosts.vps.next_due_ms = 300_000;
    state.hosts.mac.next_due_ms = 600_000;
    assert_eq!(due_hosts(&state, 300_000), vec![HostId::Vps]);
    assert!(due_hosts(&state, 299_999).is_empty());

    let advanced = advance_host_state(
        &state.hosts.vps,
        300_001,
        HostId::Vps,
        "ok",
        Some("connected".to_owned()),
    );
    assert_eq!(advanced.next_due_ms, 600_000);
    assert_eq!(advanced.last_check_ms, Some(300_001));
    assert_eq!(advanced.consecutive_failures, 0);
}

#[test]
fn fresh_state_serializes_explicit_empty_ledger_maps() {
    let value = serde_json::to_value(fresh_state(10)).unwrap();
    assert_eq!(value["credentialAlerts"], serde_json::json!({}));
    assert_eq!(value["refreshAttempts"], serde_json::json!({}));
    assert!(value.get("repairAttempts").is_none());
}

#[test]
fn legacy_repair_agent_seeds_each_fixed_key_once_then_keys_are_isolated() {
    let dir = tempdir().unwrap();
    let paths = watchdog_paths(dir.path());
    fs::create_dir_all(&paths.root).unwrap();
    fs::write(
        &paths.state_file,
        r#"{
          "version": 1,
          "updatedMs": 900,
          "hosts": {"vps": {}, "mac": {}},
          "pins": {},
          "repairAgent": {"lastMs": 1000, "runner": "mac", "outcome": "deferred"},
          "credentialAlerts": {},
          "refreshAttempts": {}
        }"#,
    )
    .unwrap();

    let now = 1000 + REPAIR_ATTEMPT_COOLDOWN_MS - 1;
    let mut loaded = load_watchdog_state(&paths, now).unwrap();
    let attempts = loaded.repair_attempts.as_ref().unwrap();
    assert_eq!(attempts.len(), 10);
    for host in [HostId::Vps, HostId::Mac] {
        for fault in FIXED_REPAIR_FAULTS {
            let entry = &attempts[&repair_attempt_key(host, fault)];
            assert_eq!(entry.last_ms, 1000);
            assert_eq!(entry.runner, "mac");
            assert_eq!(entry.outcome, "deferred");
            assert!(!repair_attempt_due(&loaded, host, fault, now));
        }
    }

    let later = now + 2;
    record_repair_attempt(
        &mut loaded,
        HostId::Vps,
        FixedRepairFault::RelayErrored,
        later,
        "vps",
        "applied",
    );
    assert!(!repair_attempt_due(
        &loaded,
        HostId::Vps,
        FixedRepairFault::RelayErrored,
        later + 1
    ));
    assert!(repair_attempt_due(
        &loaded,
        HostId::Vps,
        FixedRepairFault::HelperError,
        later + 1
    ));
    assert!(repair_attempt_due(
        &loaded,
        HostId::Mac,
        FixedRepairFault::RelayErrored,
        later + 1
    ));
    assert_eq!(
        loaded.repair_attempts.as_ref().unwrap()
            [&repair_attempt_key(HostId::Mac, FixedRepairFault::RelayErrored)]
            .last_ms,
        1000
    );
    assert!(
        loaded.repair_agent.is_some(),
        "legacy audit record retained"
    );

    save_watchdog_state(&paths, &loaded).unwrap();
    let reloaded = load_watchdog_state(&paths, later + 2).unwrap();
    assert_eq!(
        reloaded.repair_attempts.as_ref().unwrap()
            [&repair_attempt_key(HostId::Vps, FixedRepairFault::RelayErrored)]
            .last_ms,
        later
    );
    assert_eq!(
        reloaded.repair_attempts.as_ref().unwrap()
            [&repair_attempt_key(HostId::Mac, FixedRepairFault::RelayErrored)]
            .last_ms,
        1000
    );
}

#[test]
fn decision_failure_run_roundtrips_with_the_repair_attempt() {
    let dir = tempdir().unwrap();
    let paths = watchdog_paths(dir.path());
    let mut state = fresh_state(1_000);
    assert_eq!(
        record_decision_failure(&mut state, HostId::Vps, FixedRepairFault::RelayErrored),
        1
    );
    assert_eq!(
        record_decision_failure(&mut state, HostId::Vps, FixedRepairFault::RelayErrored),
        2
    );
    mark_decision_failure_alerted(&mut state, HostId::Vps, FixedRepairFault::RelayErrored);

    save_watchdog_state(&paths, &state).unwrap();
    let loaded = load_watchdog_state(&paths, 2_000).unwrap();
    let attempt = &loaded.repair_attempts.as_ref().unwrap()
        [&repair_attempt_key(HostId::Vps, FixedRepairFault::RelayErrored)];
    assert_eq!(attempt.consecutive_decision_failures, 2);
    assert!(attempt.decision_failure_alerted);
}

#[test]
fn present_repair_attempts_map_is_not_reseeded_or_extended() {
    let dir = tempdir().unwrap();
    let paths = watchdog_paths(dir.path());
    fs::create_dir_all(&paths.root).unwrap();
    fs::write(
        &paths.state_file,
        r#"{
          "version": 1,
          "hosts": {"vps": {}, "mac": {}},
          "pins": {},
          "repairAgent": {"lastMs": 1000, "runner": "mac", "outcome": "deferred"},
          "repairAttempts": {
            "vps:relay-errored": {"lastMs": 2000, "runner": "vps", "outcome": "failed"}
          }
        }"#,
    )
    .unwrap();
    let loaded = load_watchdog_state(&paths, 3000).unwrap();
    let attempts = loaded.repair_attempts.as_ref().unwrap();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts["vps:relay-errored"].last_ms, 2000);
}

#[test]
fn gateway_grace_and_sharing_receipts_are_additive_optional_state() {
    let dir = tempdir().unwrap();
    let paths = watchdog_paths(dir.path());
    let mut state = fresh_state(1_000);
    state.hosts.vps.gateway_outage_since_ms = Some(1_500);
    state.hosts.vps.gateway_outage_alerted = Some(true);
    state
        .sharing_receipts
        .get_or_insert_with(Default::default)
        .insert(
            "vps:primary".to_owned(),
            watchdog_native::state::SharingReceipt {
                share_outcome: "applied".to_owned(),
                share_ms: 2_000,
                owner: Some("mac:primary".to_owned()),
                pool_outcome: Some("deferred".to_owned()),
                pool_ms: Some(2_100),
                pool_reason: Some("helper_unavailable".to_owned()),
                extra: Default::default(),
            },
        );
    save_watchdog_state(&paths, &state).unwrap();
    let loaded = load_watchdog_state(&paths, 3_000).unwrap();
    assert_eq!(loaded.hosts.vps.gateway_outage_since_ms, Some(1_500));
    assert_eq!(loaded.hosts.vps.gateway_outage_alerted, Some(true));
    let receipt = &loaded.sharing_receipts.as_ref().unwrap()["vps:primary"];
    assert_eq!(receipt.share_outcome, "applied");
    assert_eq!(receipt.pool_outcome.as_deref(), Some("deferred"));

    let fresh = serde_json::to_value(fresh_state(10)).unwrap();
    assert!(fresh["hosts"]["vps"].get("gatewayOutageSinceMs").is_none());
    assert!(fresh["hosts"]["vps"].get("gatewayOutageAlerted").is_none());
    assert!(fresh.get("sharingReceipts").is_none());
}

#[test]
fn exclusive_lock_rejects_a_second_owner_and_releases_its_descriptor() {
    use watchdog_native::state::{FileStateStore, WatchdogLock};
    let dir = tempdir().unwrap();
    let store = FileStateStore {
        paths: watchdog_paths(dir.path()),
    };
    let first = store.acquire_lock(10_000).unwrap();
    assert!(matches!(first, WatchdogLock::Held { .. }));
    let second = store.acquire_lock(10_000).unwrap();
    assert!(second.is_busy());
    drop(second);
    drop(first);
    let third = store.acquire_lock(10_000).unwrap();
    assert!(matches!(third, WatchdogLock::Held { .. }));
    drop(third);
    assert!(!store.paths.lock_dir.exists());
}

#[test]
fn validation_cache_keeps_only_the_newest_eight_generations() {
    use watchdog_native::protocol::ValidationClass;
    use watchdog_native::state::{
        read_validation_cache, write_validation_cache, ValidationCache, ValidationCacheEntry,
    };
    let dir = tempdir().unwrap();
    let mut cache = ValidationCache::new();
    for index in 0..10 {
        cache.insert(
            format!("sha-{index}"),
            ValidationCacheEntry {
                sha256: format!("sha-{index}"),
                class: ValidationClass::Valid,
                http_status: Some(200),
                detail: None,
                checked_ms: index as i64,
            },
        );
    }
    write_validation_cache(dir.path(), &cache).unwrap();
    let loaded = read_validation_cache(dir.path()).unwrap();
    assert_eq!(loaded.len(), 8);
    assert!(!loaded.contains_key("sha-0"));
    assert!(!loaded.contains_key("sha-1"));
    assert!(loaded.contains_key("sha-9"));
    let file_mode = fs::metadata(dir.path().join("validation.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(file_mode, 0o600);
}

#[test]
fn desired_cooldown_admission_is_true_true_true_false_at_one_wall_time() {
    use watchdog_native::state::{record_repair_attempt, repair_attempt_due};
    let now = 1_800_000_000_000;
    let mut state = fresh_state(now);
    assert!(repair_attempt_due(
        &state,
        HostId::Vps,
        FixedRepairFault::HelperError,
        now
    ));
    record_repair_attempt(
        &mut state,
        HostId::Vps,
        FixedRepairFault::HelperError,
        now,
        "vps",
        "applied",
    );
    assert!(repair_attempt_due(
        &state,
        HostId::Mac,
        FixedRepairFault::HelperError,
        now
    ));
    record_repair_attempt(
        &mut state,
        HostId::Mac,
        FixedRepairFault::HelperError,
        now,
        "mac",
        "applied",
    );
    assert!(repair_attempt_due(
        &state,
        HostId::Vps,
        FixedRepairFault::RelayErrored,
        now
    ));
    record_repair_attempt(
        &mut state,
        HostId::Vps,
        FixedRepairFault::RelayErrored,
        now,
        "vps",
        "deferred",
    );
    assert!(!repair_attempt_due(
        &state,
        HostId::Vps,
        FixedRepairFault::HelperError,
        now
    ));
}

#[test]
fn cycle_lock_fixture_child() {
    let Ok(root) = std::env::var("WATCHDOG_LOCK_FIXTURE_ROOT") else {
        return;
    };
    let id = std::env::var("WATCHDOG_LOCK_FIXTURE_ID").unwrap();
    let root = std::path::Path::new(&root);
    fs::write(root.join(format!("ready-{id}")), b"ready").unwrap();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while !root.join("go").exists() {
        assert!(
            std::time::Instant::now() < until,
            "fixture barrier timed out"
        );
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    let store = watchdog_native::state::FileStateStore {
        paths: watchdog_paths(root),
    };
    let guard = store.acquire_lock(1_800_000_000_000).unwrap();
    fs::write(
        root.join(format!("result-{id}")),
        if guard.is_busy() { b"busy" } else { b"held" },
    )
    .unwrap();
    while !guard.is_busy() && !root.join("release").exists() {
        assert!(
            std::time::Instant::now() < until,
            "fixture release timed out"
        );
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    drop(guard);
}

struct LockChildren(Vec<std::process::Child>);
impl Drop for LockChildren {
    fn drop(&mut self) {
        for child in &mut self.0 {
            if child.try_wait().unwrap().is_none() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
}

fn wait_for_fixture_files(root: &std::path::Path, prefix: &str, count: usize) {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let found = fs::read_dir(root)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(prefix))
            .count();
        if found == count {
            return;
        }
        assert!(
            std::time::Instant::now() < until,
            "fixture child timeout: {prefix}"
        );
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

#[test]
fn cycle_lock_real_process_contenders_share_one_admission_and_release_on_exit() {
    let dir = tempdir().unwrap();
    let mut children = LockChildren(Vec::new());
    for id in 0..4 {
        children.0.push(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "cycle_lock_fixture_child", "--nocapture"])
                .env("WATCHDOG_LOCK_FIXTURE_ROOT", dir.path())
                .env("WATCHDOG_LOCK_FIXTURE_ID", id.to_string())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
    }
    wait_for_fixture_files(dir.path(), "ready-", 4);
    fs::write(dir.path().join("go"), b"go").unwrap();
    wait_for_fixture_files(dir.path(), "result-", 4);
    let winners: Vec<_> = (0..4)
        .filter(|id| fs::read(dir.path().join(format!("result-{id}"))).unwrap() == b"held")
        .collect();
    assert_eq!(winners.len(), 1);
    let store = watchdog_native::state::FileStateStore {
        paths: watchdog_paths(dir.path()),
    };
    assert!(store.acquire_lock(1_800_000_000_000).unwrap().is_busy());
    children.0[winners[0]].kill().unwrap();
    children.0[winners[0]].wait().unwrap();
    let next = store.acquire_lock(1_800_000_000_000).unwrap();
    assert!(
        !next.is_busy(),
        "owner process death must release lock without stale deletion"
    );
    drop(next);
    assert!(
        store.paths.root.join("cycle.lock").is_file(),
        "lock inode must remain stable after release"
    );
    fs::write(dir.path().join("release"), b"release").unwrap();
}

#[test]
fn cycle_lock_legacy_marker_is_never_reclaimed_even_when_old() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempdir().unwrap();
    let store = watchdog_native::state::FileStateStore {
        paths: watchdog_paths(dir.path()),
    };
    fs::create_dir_all(&store.paths.lock_dir).unwrap();
    fs::write(store.paths.lock_dir.join("pid"), b"legacy-namespace-pid").unwrap();
    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1);
    fs::File::open(&store.paths.lock_dir)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(old))
        .unwrap();
    let before = fs::metadata(&store.paths.lock_dir).unwrap().ino();
    assert!(store.acquire_lock(1_800_000_000_000).unwrap().is_busy());
    assert_eq!(fs::metadata(&store.paths.lock_dir).unwrap().ino(), before);
    assert_eq!(
        fs::read(store.paths.lock_dir.join("pid")).unwrap(),
        b"legacy-namespace-pid"
    );
}

#[test]
fn cycle_lock_old_guard_never_deletes_a_replacement_inode() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempdir().unwrap();
    let store = watchdog_native::state::FileStateStore {
        paths: watchdog_paths(dir.path()),
    };
    let first = store.acquire_lock(1_800_000_000_000).unwrap();
    let path = store.paths.root.join("cycle.lock");
    fs::rename(&path, store.paths.root.join("old-generation")).unwrap();
    let replacement = store.acquire_lock(1_800_000_000_000).unwrap();
    let inode = fs::metadata(&path).unwrap().ino();
    drop(first);
    assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
    assert!(store.acquire_lock(1_800_000_000_000).unwrap().is_busy());
    drop(replacement);
}

#[test]
fn cycle_lock_refuses_symlinks_nonregular_and_nonprivate_files() {
    let dir = tempdir().unwrap();
    let store = watchdog_native::state::FileStateStore {
        paths: watchdog_paths(dir.path()),
    };
    fs::create_dir_all(&store.paths.root).unwrap();
    let path = store.paths.root.join("cycle.lock");
    let other = dir.path().join("other");
    fs::write(&other, b"other").unwrap();
    std::os::unix::fs::symlink(&other, &path).unwrap();
    assert!(store.acquire_lock(0).is_err());
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(store.acquire_lock(0).is_err());
    fs::remove_dir(&path).unwrap();
    fs::write(&path, b"lock").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store.acquire_lock(0).is_err());
}
