//! Native helper entry. Supervisor mode validates the exact argv/stdin, owns the
//! trusted broker, and launches a confined worker. Worker mode obtains identity
//! and target from that private channel and calls the frozen helper dispatch.

use std::io::{Read, Write};
use watchdog_native::helper::{dispatch, HelperRequest};
use watchdog_native::platform::broker::{BrokerRuntime, Supervisor};
use watchdog_native::platform::launch::{
    bootstrap_worker, execution_target_from_environment, helper_context, inherited_channel,
    is_worker_process, prepare, run_confined, supervisor_identity,
};
use watchdog_native::platform::{helper_entry_arguments, PlatformError, PlatformRole};
use watchdog_native::runtime::{SystemClock, MAX_HELPER_STDIN_BYTES};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let exit = if is_worker_process() {
        worker_main(args)
    } else {
        supervisor_main(args)
    };
    std::process::exit(exit);
}

fn supervisor_main(args: Vec<String>) -> i32 {
    let invocation = match helper_entry_arguments(&args) {
        Ok(invocation) => invocation,
        Err(error) => return error.exit_code(),
    };
    let stdin = match read_stdin() {
        Ok(stdin) => stdin,
        Err(_) => return 65,
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => return 1,
    };
    runtime.block_on(async move {
        let Ok((release, policy_root)) = supervisor_identity() else {
            eprintln!("platform=unresolved stage=release-identity");
            return PlatformError::Unresolved.exit_code();
        };
        let target = execution_target_from_environment();
        let grant = match watchdog_native::platform::worker_grant(
            target,
            PlatformRole::Helper,
            Some(invocation.clone()),
        ) {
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
        let launch = match prepare(
            &grant,
            &executable,
            &release.root,
            &policy_root,
            &invocation.remote_args(),
            stdin,
        ) {
            Ok(launch) => launch,
            Err(error) => {
                eprintln!("platform=unresolved stage=prepare");
                return error.exit_code();
            }
        };
        let supervisor = match Supervisor::production(grant, release) {
            Ok(supervisor) => supervisor,
            Err(_) => {
                eprintln!("platform=unresolved stage=supervisor");
                return PlatformError::Unresolved.exit_code();
            }
        };
        match run_confined(supervisor, launch).await {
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
    })
}

fn worker_main(args: Vec<String>) -> i32 {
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
    let invocation = match helper_entry_arguments(&args) {
        Ok(invocation) => invocation,
        Err(error) => return error.exit_code(),
    };
    let stdin = match read_stdin() {
        Ok(stdin) => stdin,
        Err(_) => return 65,
    };
    runtime.block_on(async move {
        let channel = match inherited_channel() {
            Ok(channel) => channel,
            Err(_) => return PlatformError::Unresolved.exit_code(),
        };
        let mut effects = BrokerRuntime::new(channel);
        let (identity, target) = match bootstrap_worker(
            &mut effects,
            PlatformRole::Helper,
            &invocation.remote_args(),
        )
        .await
        {
            Ok(identity) => identity,
            Err(_) => return PlatformError::Unresolved.exit_code(),
        };
        let context = match helper_context(identity, target, invocation.clone()) {
            Ok(context) => context,
            Err(error) => return error.exit_code(),
        };
        let request = match HelperRequest::new(invocation, stdin) {
            Ok(request) => request,
            Err(_) => return 65,
        };
        let clock = SystemClock::new();
        match dispatch(&context, request, &mut effects, &clock).await {
            Ok(envelope) => {
                let mut stdout = std::io::stdout().lock();
                if serde_json::to_writer(&mut stdout, &envelope).is_err()
                    || stdout.write_all(b"\n").is_err()
                {
                    return 1;
                }
                0
            }
            Err(watchdog_native::helper::HelperError::Unresolved) => {
                PlatformError::Unresolved.exit_code()
            }
            Err(watchdog_native::helper::HelperError::Denied) => {
                PlatformError::Unresolved.exit_code()
            }
            Err(watchdog_native::helper::HelperError::InvalidRequest) => 65,
            Err(_) => 1,
        }
    })
}

fn read_stdin() -> Result<Option<Vec<u8>>, ()> {
    let stdin = std::io::stdin();
    let mut limited = stdin.lock().take((MAX_HELPER_STDIN_BYTES + 1) as u64);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes).map_err(|_| ())?;
    if bytes.is_empty() {
        Ok(None)
    } else if bytes.len() > MAX_HELPER_STDIN_BYTES {
        Err(())
    } else {
        Ok(Some(bytes))
    }
}
