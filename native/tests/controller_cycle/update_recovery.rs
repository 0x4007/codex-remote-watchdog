//! Failed Codex updates retry promptly and never masquerade as successful hourly windows.

use super::*;
use watchdog_native::state::ReleaseCheckState;

fn update_state(now: i64) -> FakeState {
    let mut initial = fresh_state(now);
    initial.hosts.vps.next_due_ms = now;
    initial.hosts.mac.next_due_ms = now + 86_400_000;
    initial.release = Some(ReleaseCheckState {
        checked_ms: now,
        latest: Some("0.164.0".to_owned()),
        extra: Map::new(),
    });
    FakeState::with_cooldown(initial)
}

fn update_cycle() -> HelperRun {
    let mut cycle = healthy_cycle();
    let report = cycle
        .envelope
        .as_mut()
        .unwrap()
        .fields
        .get_mut("report")
        .unwrap();
    report["codexVersion"] = json!("0.163.0");
    report["appServerVersion"] = json!("0.163.0");
    cycle
}

fn update_result(ok: bool, after: &str, changed: bool, exit_code: i64) -> HelperRun {
    let mut run = envelope_run(
        "update",
        Some(ok),
        json!({
            "after": after,
            "changed": changed,
            "exitCode": exit_code,
            "timedOut": false
        }),
        None,
    );
    run.envelope.as_mut().unwrap().detail =
        Some("access_token must never reach an alert".to_owned());
    run
}

#[tokio::test]
async fn zero_exit_without_advance_alerts_then_retries_and_resets_after_real_success() {
    let now = 1_800_100_000_000;
    let state = update_state(now);
    let clock = FakeClock::new(now);
    let mut first_runtime = FakeRuntime::new();
    first_runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        update_cycle(),
    );
    first_runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "update",
        update_result(true, "0.163.0", false, 0),
    );

    let first = run_cycle(&state, &mut first_runtime, &clock).await.unwrap();
    assert_eq!(first_runtime.helper_calls("update").len(), 1);
    assert_eq!(first.notifications_sent, 1);
    assert_eq!(first_runtime.notify_requests.len(), 1);
    let alert = &first_runtime.notify_requests[0];
    assert_eq!(alert.issue_key, "update:vps");
    assert!(alert.message.contains("installed version remained behind"));
    assert!(alert.message.contains("about 5 minute(s)"));
    assert!(!alert.message.contains("access_token"));
    assert!(first.events.iter().any(|event| {
        event.action == "host-update"
            && event.host.as_deref() == Some("vps")
            && event.result.as_deref() == Some("update-failed")
    }));
    let first_state = state.snapshot();
    assert_eq!(first_state.hosts.vps.update_failures, 1);
    assert_eq!(first_state.hosts.vps.last_update_ms, Some(now));

    clock.set(now + 5 * 60_000);
    let mut second_runtime = FakeRuntime::new();
    second_runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        update_cycle(),
    );
    second_runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "update",
        update_result(true, "0.164.0", true, 0),
    );
    let second = run_cycle(&state, &mut second_runtime, &clock)
        .await
        .unwrap();
    assert_eq!(second_runtime.helper_calls("update").len(), 1);
    assert_eq!(second.notifications_sent, 0);
    assert!(second_runtime.notify_requests.is_empty());
    assert!(second.events.iter().any(|event| {
        event.action == "host-update"
            && event.host.as_deref() == Some("vps")
            && event.result.as_deref() == Some("updated")
    }));
    let second_state = state.snapshot();
    assert_eq!(second_state.hosts.vps.update_failures, 0);
    assert_eq!(
        second_state.hosts.vps.last_update_ms,
        Some(now + 5 * 60_000)
    );
}

#[tokio::test]
async fn failed_updater_alert_reports_the_child_exit_not_the_helper_wrapper_exit() {
    let now = 1_800_200_000_000;
    let state = update_state(now);
    let clock = FakeClock::new(now);
    let mut runtime = FakeRuntime::new();
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "cycle",
        update_cycle(),
    );
    runtime.push(
        ExecutionTarget::Remote(HostId::Vps),
        "update",
        update_result(false, "0.163.0", false, 7),
    );

    let summary = run_cycle(&state, &mut runtime, &clock).await.unwrap();
    assert_eq!(summary.notifications_sent, 1);
    assert!(runtime.notify_requests[0].message.contains("Exit code: 7"));
    assert!(runtime.notify_requests[0]
        .message
        .contains("the updater exited unsuccessfully"));
}
