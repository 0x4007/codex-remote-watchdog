//! Test-only adapter from the existing Rust engines to the C++ recording port.

use std::{env, error::Error, path::PathBuf};
use watchdog_native::controller::run_cycle;
use watchdog_native::helper::{run_scope, HelperRequest, HelperScope};
use watchdog_native::host::ExecutionTarget;
use watchdog_native::platform::broker::BrokerRuntime;
use watchdog_native::platform::launch::inherited_channel;
use watchdog_native::runtime::Clock;
use watchdog_native::state::{watchdog_paths, FileStateStore};
use watchdog_native::verb::{verb_needs, HelperInvocation};

struct FixtureClock;

impl Clock for FixtureClock {
    fn wall_ms(&self) -> i64 {
        1_000
    }

    fn monotonic_ms(&self) -> u64 {
        0
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let mode = args.next().ok_or("missing fixture mode")?;
    if !matches!(mode.as_str(), "helper" | "controller") || args.next().is_some() {
        return Err("invalid fixture mode".into());
    }
    let home = PathBuf::from(env::var_os("HOME").ok_or("missing fixture home")?);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut effects = BrokerRuntime::new(inherited_channel()?);
        let clock = FixtureClock;
        if mode == "helper" {
            let invocation = HelperInvocation::Cycle;
            let scope = HelperScope::fixture(
                ExecutionTarget::LocalPi,
                &home,
                invocation.clone(),
                verb_needs(invocation.verb()).iter().copied(),
            );
            let request = HelperRequest::new(invocation, None)?;
            let result = run_scope(&scope, request, &mut effects, &clock).await?;
            println!("{}", serde_json::json!({"op": result.op, "ok": result.ok}));
        } else {
            let state = FileStateStore {
                paths: watchdog_paths(&home),
            };
            let result = run_cycle(&state, &mut effects, &clock).await?;
            println!(
                "{}",
                serde_json::json!({
                    "overallStatus": result.overall_status,
                    "sharesApplied": result.shares_applied,
                    "repairsAttempted": result.repairs_attempted,
                    "notificationsSent": result.notifications_sent,
                })
            );
        }
        Ok(())
    })
}
