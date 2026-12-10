//! Native controller entry. Supervisor mode owns the trusted broker; worker
//! mode runs the controller engine after the platform has confined the process.

use std::future::Future;
use std::io::Write;
use watchdog_native::controller::{run_cycle, ControllerError, CycleEvent, CycleSummary};
use watchdog_native::host::ExecutionTarget;
use watchdog_native::platform::broker::{BrokerRuntime, Supervisor};
use watchdog_native::platform::launch::{
    bootstrap_worker, inherited_channel, is_worker_process, prepare, run_confined,
    supervisor_identity,
};
use watchdog_native::platform::{controller_entry_arguments, PlatformError, PlatformRole};
use watchdog_native::runtime::{RuntimeError, SystemClock};
use watchdog_native::state::{watchdog_paths, FileStateStore};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let exit = if is_worker_process() {
        worker_main()
    } else {
        supervisor_main(args)
    };
    std::process::exit(exit);
}

fn supervisor_main(args: Vec<String>) -> i32 {
    if controller_entry_arguments(&args).is_err() {
        return PlatformError::InvalidEntrypoint.exit_code();
    }
    let Ok((release, policy_root)) = supervisor_identity() else {
        eprintln!("platform=unresolved stage=release-identity");
        return PlatformError::Unresolved.exit_code();
    };
    let target = ExecutionTarget::LocalPi;
    let grant =
        match watchdog_native::platform::worker_grant(target, PlatformRole::Controller, None) {
            Ok(grant) => grant,
            Err(error) => {
                eprintln!("platform=invalid stage=grant");
                return error.exit_code();
            }
        };
    let executable = match std::env::current_exe().and_then(std::fs::canonicalize) {
        Ok(path) => path,
        Err(_) => {
            eprintln!("platform=unresolved stage=current-exe");
            return PlatformError::Unresolved.exit_code();
        }
    };
    let launch = match prepare(&grant, &executable, &release.root, &policy_root, &[], None) {
        Ok(launch) => launch,
        Err(error) => {
            eprintln!("platform=unresolved stage=prepare");
            return error.exit_code();
        }
    };
    let supervisor = match Supervisor::production(grant, release) {
        Ok(supervisor) => supervisor,
        Err(_) => return PlatformError::Unresolved.exit_code(),
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => return 1,
    };
    let result = runtime.block_on(run_confined(supervisor, launch));
    let scope = watchdog_native::platform::resource::read_self_scope();
    eprintln!(
        "{}",
        watchdog_native::platform::resource::format_report(&scope)
    );
    match result {
        Ok(output) => {
            let _ = std::io::stdout().write_all(&output.stdout);
            let _ = std::io::stderr().write_all(&output.stderr);
            output.code.unwrap_or(1)
        }
        Err(error) => {
            eprintln!("platform=unresolved stage=confined-run error={error:?}");
            PlatformError::Unresolved.exit_code()
        }
    }
}

fn worker_main() -> i32 {
    // Tokio's Unix signal driver creates an internal CLOEXEC socket pair while
    // the current-thread runtime is built. Build it inside the already-entered
    // bwrap namespace and before the unchanged worker filter denies new sockets.
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => return 1,
    };
    #[cfg(target_os = "linux")]
    if watchdog_native::platform::linux::install_worker_seccomp().is_err() {
        return PlatformError::Unresolved.exit_code();
    }
    runtime.block_on(async {
        let channel = match inherited_channel() {
            Ok(channel) => channel,
            Err(_) => return PlatformError::Unresolved.exit_code(),
        };
        let mut effects = BrokerRuntime::new(channel);
        let (_identity, target) =
            match bootstrap_worker(&mut effects, PlatformRole::Controller, &[]).await {
                Ok(identity) => identity,
                Err(_) => return PlatformError::Unresolved.exit_code(),
            };
        let paths = watchdog_paths(target.home());
        let state = FileStateStore { paths };
        let clock = SystemClock::new();
        run_worker_cycle(
            run_cycle(&state, &mut effects, &clock),
            &mut std::io::stdout(),
        )
        .await
    })
}

// Keep the awaited engine result, output and exit handling together: a successful
// cycle must not discard the safe events before the supervisor forwards stdout.
async fn run_worker_cycle(
    cycle: impl Future<Output = Result<CycleSummary, ControllerError>>,
    output: &mut impl Write,
) -> i32 {
    match cycle.await {
        Ok(summary) => {
            for event in &summary.events {
                if write_event(output, event).is_err() {
                    return 1;
                }
            }
            if output.flush().is_err() {
                return 1;
            }
            0
        }
        Err(
            ControllerError::Unresolved
            | ControllerError::Denied
            | ControllerError::Runtime(RuntimeError::Unresolved | RuntimeError::Denied),
        ) => PlatformError::Unresolved.exit_code(),
        Err(ControllerError::InvalidState) => 65,
        Err(_) => 1,
    }
}

fn write_event(output: &mut impl Write, event: &CycleEvent) -> std::io::Result<()> {
    let mut line = format!("watchdog action={}", log_value(&event.action));
    let result = event.result.as_deref().map(|value| {
        if event.action == "gateway-auth"
            && !matches!(
                value,
                "ok" | "unknown" | "auth_drift" | "auth_failed" | "not_applicable"
            )
        {
            "unknown"
        } else {
            value
        }
    });
    for (key, value) in [("host", event.host.as_deref()), ("result", result)] {
        if let Some(value) = value {
            line.push_str(&format!(" {key}={}", log_value(value)));
        }
    }
    // Only closed routing metadata is published. Other event fields and detail
    // may contain host-supplied text; never copy them into the journal.
    for (key, value) in &event.fields {
        let safe = match key.as_str() {
            "model" => value == watchdog_native::router::REPAIR_DECISION_MODEL,
            "chosen" | "op" => watchdog_native::router::RepairAction::parse(value).is_some(),
            "source" => matches!(value.as_str(), "rule" | "model" | "defer"),
            "failure" => {
                watchdog_native::notifications::GatewayDecisionFailureKind::parse(value).is_some()
            }
            "http_status" => value
                .parse::<u16>()
                .is_ok_and(|status| (100..600).contains(&status)),
            "truncated" => matches!(value.as_str(), "true" | "false"),
            "outcome" => matches!(
                value.as_str(),
                "deferred" | "refresh_unverified_not_actionable"
            ),
            "retry_at_ms" => value.parse::<i64>().is_ok_and(|at| at > 0),
            "confidence" => {
                value == "rule" || value.parse::<f64>().is_ok_and(|n| (0.0..=1.0).contains(&n))
            }
            "relay" => matches!(
                value.as_str(),
                "connected" | "disconnected" | "errored" | "unknown"
            ),
            _ => false,
        };
        if safe && value.len() <= 64 {
            line.push_str(&format!(" {key}={}", log_value(value)));
        }
    }
    writeln!(output, "{line}")
}

fn log_value(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:/,-".contains(&byte))
    {
        value.to_owned()
    } else {
        serde_json::Value::String(value.to_owned()).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::ready;

    #[tokio::test]
    async fn worker_cycle_emits_decision_events_once_without_other_summary_data() {
        let mut summary = CycleSummary::idle(0, "private-summary-canary", Vec::new());
        summary.events = vec![
            CycleEvent::new("elephant")
                .host("vps")
                .result("routed")
                .field("chosen", "host_recover")
                .field("confidence", "0.93")
                .field("model", "~liquid/d1-ultra-latest"),
            CycleEvent::new("elephant")
                .host("mac")
                .result("low-confidence")
                .field("confidence", "0.59")
                .field("model", "~liquid/d1-ultra-latest"),
            CycleEvent::new("elephant")
                .host("vps")
                .result("http-error")
                .field("model", "~liquid/d1-ultra-latest")
                .detail("private-helper-detail-canary")
                .field("access_token", "private-token-canary")
                .field("chosen", "private-choice-canary")
                .field("confidence", "0".repeat(1000)),
            CycleEvent::new("gateway-auth")
                .host("vps")
                .result("private-unrecognized-result-canary"),
        ];
        let mut output = Vec::new();
        assert_eq!(run_worker_cycle(ready(Ok(summary)), &mut output).await, 0);
        let text = String::from_utf8(output).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].starts_with("watchdog action=elephant host=vps result=routed "));
        assert!(lines[0].contains("confidence=0.93 model="));
        assert!(lines[1].contains("result=low-confidence confidence=0.59"));
        assert!(lines[2].contains("result=http-error"));
        assert!(!text.contains("private-helper-detail-canary"));
        assert!(!text.contains("private-token-canary"));
        assert!(!text.contains("private-choice-canary"));
        assert!(!text.contains("private-summary-canary"));
        assert_eq!(
            lines[3],
            "watchdog action=gateway-auth host=vps result=unknown"
        );
        assert!(!text.contains("private-unrecognized-result-canary"));
        assert!(lines.iter().all(|line| line.len() < 160));
    }

    #[test]
    fn quiet_refresh_journal_keeps_only_closed_outcome() {
        let mut output = Vec::new();
        for outcome in [
            "refresh_unverified_not_actionable",
            "deferred",
            "private-outcome-canary",
        ] {
            write_event(
                &mut output,
                &CycleEvent::new("refresh-profile")
                    .host("pi")
                    .result("deferred")
                    .field("outcome", outcome)
                    .field("profile", "private-profile-canary")
                    .detail("private-helper-detail-canary"),
            )
            .unwrap();
        }
        let text = String::from_utf8(output).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines, [
            "watchdog action=refresh-profile host=pi result=deferred outcome=refresh_unverified_not_actionable",
            "watchdog action=refresh-profile host=pi result=deferred outcome=deferred",
            "watchdog action=refresh-profile host=pi result=deferred",
        ]);
        assert!(!text.contains("private-"));
    }

    #[test]
    fn provider_failure_journal_keeps_only_closed_metadata() {
        let event = CycleEvent::new("gateway-decision")
            .host("mac")
            .result("failed")
            .field("model", "~liquid/d1-ultra-latest")
            .field("failure", "http_error")
            .field("http_status", "402")
            .field("truncated", "true")
            .field("outcome", "deferred")
            .field("retry_at_ms", "1800003600000")
            .field("body", "private-provider-body-canary")
            .detail("private-token-canary");
        let mut output = Vec::new();
        write_event(&mut output, &event).unwrap();
        let text = String::from_utf8(output).unwrap();
        for expected in [
            "http_status=402",
            "failure=http_error",
            "truncated=true",
            "outcome=deferred",
            "retry_at_ms=1800003600000",
        ] {
            assert!(text.contains(expected));
        }
        assert!(!text.contains("canary"));
        let invalid = CycleEvent::new("gateway-decision")
            .field("failure", "private-class-canary")
            .field("http_status", "999")
            .field("truncated", "private-canary")
            .field("retry_at_ms", "-1");
        let mut output = Vec::new();
        write_event(&mut output, &invalid).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "watchdog action=gateway-decision\n"
        );
    }

    #[tokio::test]
    async fn worker_cycle_keeps_error_exit_codes_and_fails_closed_on_output_error() {
        for (error, code) in [
            (
                ControllerError::Denied,
                PlatformError::Unresolved.exit_code(),
            ),
            (ControllerError::InvalidState, 65),
            (ControllerError::Persistence, 1),
        ] {
            let mut output = Vec::new();
            assert_eq!(run_worker_cycle(ready(Err(error)), &mut output).await, code);
            assert!(output.is_empty());
        }
        struct BrokenOutput;
        impl Write for BrokenOutput {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "fixture",
                ))
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let summary =
            CycleSummary::idle(0, "ok", vec![CycleEvent::new("cycle").result("lock-held")]);
        assert_eq!(
            run_worker_cycle(ready(Ok(summary)), &mut BrokenOutput).await,
            1
        );
    }
}

#[cfg(test)]
mod encoding_tests {
    #[test]
    fn journal_values_cannot_inject_extra_lines() {
        assert_eq!(
            super::log_value("line\n\"quoted\"\t"),
            "\"line\\n\\\"quoted\\\"\\t\""
        );
    }
}
