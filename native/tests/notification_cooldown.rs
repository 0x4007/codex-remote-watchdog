use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::tempdir;
use watchdog_native::notifications::{
    credential_issue_key, fault_issue_key, DeliveryOutcome, NotificationCooldown,
    NOTIFICATION_COOLDOWN_MS,
};

#[tokio::test]
async fn successful_send_holds_six_hours_and_exact_boundary_sends_again() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("notification-cooldowns.json");
    let cooldown = NotificationCooldown::new(&file, None);
    let now = 1_000_000;
    let outcome = cooldown
        .deliver_with_cooldown("fault:vps:relay", now, || async { Ok::<(), ()>(()) })
        .await
        .unwrap();
    assert_eq!(outcome, DeliveryOutcome::Sent);

    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let outcome = cooldown
        .deliver_with_cooldown("fault:vps:relay", now + 1_000, move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok::<(), ()>(())
            }
        })
        .await
        .unwrap();
    assert_eq!(outcome, DeliveryOutcome::Cooldown);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let outcome = cooldown
        .deliver_with_cooldown(
            "fault:vps:relay",
            now + NOTIFICATION_COOLDOWN_MS,
            || async { Ok::<(), ()>(()) },
        )
        .await
        .unwrap();
    assert_eq!(outcome, DeliveryOutcome::Sent);
}

#[tokio::test]
async fn failed_send_consumes_no_window_and_retry_is_independent() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("notification-cooldowns.json");
    let cooldown = NotificationCooldown::new(&file, None);
    let failed = cooldown
        .deliver_with_cooldown("fault:mac:gateway", 10_000, || async {
            Err::<(), &'static str>("transport down")
        })
        .await
        .unwrap();
    assert_eq!(failed, DeliveryOutcome::Failed("transport down"));

    let sent = cooldown
        .deliver_with_cooldown("fault:mac:gateway", 11_000, || async { Ok::<(), ()>(()) })
        .await
        .unwrap();
    assert_eq!(sent, DeliveryOutcome::Sent);

    let other = cooldown
        .deliver_with_cooldown("fault:vps:relay", 11_000, || async { Ok::<(), ()>(()) })
        .await
        .unwrap();
    assert_eq!(other, DeliveryOutcome::Sent);
}

#[tokio::test]
async fn legacy_credential_alert_receipt_is_migrated_at_its_original_time() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("notification-cooldowns.json");
    let state_file = dir.path().join("state.json");
    fs::write(
        &state_file,
        r#"{"version":1,"credentialAlerts":{"mac:primary:abc123":900000}}"#,
    )
    .unwrap();
    let cooldown = NotificationCooldown::new(&file, Some(state_file));
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let outcome = cooldown
        .deliver_with_cooldown("credential:mac:primary:abc123", 1_000_000, move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok::<(), ()>(())
            }
        })
        .await
        .unwrap();
    assert_eq!(outcome, DeliveryOutcome::Cooldown);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let persisted: serde_json::Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
    assert_eq!(
        persisted["deliveredAt"]["credential:mac:primary:abc123"],
        900000
    );
}

#[tokio::test]
async fn corrupt_ledger_refuses_delivery_before_send() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("notification-cooldowns.json");
    fs::write(&file, b"not-json").unwrap();
    let cooldown = NotificationCooldown::new(&file, None);
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let result = cooldown
        .deliver_with_cooldown("fault:vps:relay", 10_000, move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok::<(), ()>(())
            }
        })
        .await;
    assert!(result.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn seed_merges_receipts_without_moving_time_backwards() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("notification-cooldowns.json");
    let cooldown = NotificationCooldown::new(&file, None);
    cooldown
        .seed(&BTreeMap::from([("fault:vps:relay".to_owned(), 20_000)]))
        .unwrap();
    cooldown
        .seed(&BTreeMap::from([("fault:vps:relay".to_owned(), 10_000)]))
        .unwrap();
    let persisted: serde_json::Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
    assert_eq!(persisted["deliveredAt"]["fault:vps:relay"], 20_000);
}

#[test]
fn issue_keys_group_identity_and_fixed_fault_category() {
    assert_eq!(
        fault_issue_key("vps", "relay=errored helper=2"),
        "fault:vps:relay"
    );
    assert_eq!(
        credential_issue_key(
            &["mac/primary".to_owned(), "vps/primary".to_owned()],
            Some("abc")
        ),
        "credential:mac,vps:abc"
    );
    assert_eq!(
        credential_issue_key(&["mac/pavlovcik".to_owned()], None),
        "credential:mac:profile:pavlovcik"
    );
}

#[test]
fn repair_and_credential_payloads_keep_fixed_safe_text() {
    use watchdog_native::notifications::{
        build_credential_alert, build_repair_alert, CredentialAlertKind,
    };
    let repair = build_repair_alert(
        "vps",
        "relay=errored helper=2",
        "restart-daemon refused: no proven stale credential",
        Some(0.62),
    );
    assert_eq!(repair.issue_key, "fault:vps:relay");
    assert!(repair.message.contains("Model confidence: 0.62"));
    assert!(!repair.message.contains("access_token"));

    let login = build_credential_alert(
        &["mac/primary".to_owned(), "vps/primary".to_owned()],
        Some("abc123"),
        "host-local access credential is invalid or expired",
        Some("Automated repairs were already attempted"),
        None,
    );
    assert_eq!(login.issue_key, "credential:mac,vps:abc123");
    assert!(login.title.contains("sign in required"));

    let refresh = build_credential_alert(
        &["mac/primary".to_owned()],
        Some("abc123"),
        "proactive refresh failed",
        None,
        Some(CredentialAlertKind::RefreshUnverified),
    );
    assert!(refresh.title.contains("refresh not verified"));
    assert!(refresh.message.contains("The last access check succeeded"));

    let sharing = build_credential_alert(
        &["vps/primary".to_owned()],
        None,
        "access-only owner sharing was not verified",
        None,
        Some(CredentialAlertKind::SharingUnverified),
    );
    assert_eq!(sharing.issue_key, "credential:vps:profile:primary");
    assert!(sharing.title.contains("access sharing not verified"));
}

#[test]
fn update_failure_alert_is_actionable_safe_and_stable_per_host() {
    use watchdog_native::notifications::{
        build_update_failure_alert, UpdateFailure, UpdateFailureKind,
    };
    let request = build_update_failure_alert(
        "vps",
        "0.163.0",
        "0.166.0",
        "0.163.0",
        UpdateFailure {
            kind: UpdateFailureKind::NonZeroExit,
            exit_code: Some(7),
        },
        5 * 60_000,
    );
    assert_eq!(request.issue_key, "update:vps");
    assert_eq!(request.title, "codex watchdog: vps Codex update failed");
    for expected in [
        "Installed before: 0.163.0",
        "Latest stable: 0.166.0",
        "Observed after: 0.163.0",
        "the updater exited unsuccessfully",
        "Exit code: 7",
        "does not consume a successful hourly update window",
        "Next automatic attempt: about 5 minute(s)",
        "inspect `codex update` on the host",
    ] {
        assert!(
            request.message.contains(expected),
            "missing {expected}: {}",
            request.message
        );
    }
    assert!(!request.message.contains("access_token"));
    assert!(!request.message.contains("stderr"));
}

#[tokio::test]
async fn gateway_decision_failure_alert_is_safe_and_unique_per_durable_attempt() {
    use watchdog_native::notifications::{
        build_gateway_decision_failure_alert, GatewayDecisionFailure, GatewayDecisionFailureKind,
    };
    use watchdog_native::runtime::RuntimeError;
    let attempt = 1_800_000_000_000;
    let failed = GatewayDecisionFailure {
        kind: GatewayDecisionFailureKind::HttpError,
        http_status: Some(402),
        truncated: true,
    };
    let request = build_gateway_decision_failure_alert("mac", failed, attempt);
    assert_eq!(request.issue_key, format!("gateway-decision:mac:{attempt}"));
    for expected in [
        "Host: mac",
        "Model: ~liquid/d1-ultra-latest",
        "Failure: http_error",
        "HTTP status: 402",
        "Truncated: true",
        "repair routing deferred",
        "no repair verb executed",
        "2027-01-15T09:00:00Z",
        "available credit",
    ] {
        assert!(
            request.message.contains(expected),
            "missing {expected}: {}",
            request.message
        );
    }
    let missing = build_gateway_decision_failure_alert(
        "mac",
        GatewayDecisionFailure::from_runtime(RuntimeError::MissingApiKey),
        attempt,
    );
    assert!(missing.message.contains("Failure: missing_key"));
    assert!(missing.message.contains("HTTP status: not observed"));
    assert!(missing.message.contains("Configure UOS_AI_TOKEN"));
    assert_ne!(
        GatewayDecisionFailure::from_runtime(RuntimeError::Denied).kind,
        GatewayDecisionFailureKind::MissingKey
    );
    let directory = tempdir().unwrap();
    let cooldown = NotificationCooldown::new(directory.path().join("receipts.json"), None);
    // An old generic fault must not swallow this provider failure.
    cooldown
        .deliver_with_cooldown("fault:mac:relay", attempt - 1000, || async {
            Ok::<(), ()>(())
        })
        .await
        .unwrap();
    assert_eq!(
        cooldown
            .deliver_with_cooldown(&request.issue_key, attempt, || async { Ok::<(), ()>(()) })
            .await
            .unwrap(),
        DeliveryOutcome::Sent
    );
    assert_eq!(
        cooldown
            .deliver_with_cooldown(&request.issue_key, attempt + 1, || async {
                Ok::<(), ()>(())
            })
            .await
            .unwrap(),
        DeliveryOutcome::Cooldown
    );
    let next = build_gateway_decision_failure_alert(
        "mac",
        failed,
        attempt + watchdog_native::state::REPAIR_ATTEMPT_COOLDOWN_MS,
    );
    assert_ne!(request.issue_key, next.issue_key);
    assert_eq!(
        cooldown
            .deliver_with_cooldown(
                &next.issue_key,
                attempt + watchdog_native::state::REPAIR_ATTEMPT_COOLDOWN_MS,
                || async { Ok::<(), ()>(()) }
            )
            .await
            .unwrap(),
        DeliveryOutcome::Sent
    );
}
