//! Fabricated platform permission canary. It performs exactly one operation and
//! prints a started marker so a launch failure is never counted as a denial.
//! This binary is test evidence, not a production entrypoint.

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;
use watchdog_native::runtime::RuntimePort;

const BROKER_BOOTSTRAP_ARG: &str = "broker-bootstrap";

fn worker_marker() -> bool {
    std::env::var_os("WATCHDOG_PLATFORM_WORKER").is_some_and(|value| value == "1")
}

fn broker_dispatch_requested(args: &[String], worker_marker: bool) -> bool {
    worker_marker
        && args
            .first()
            .is_some_and(|value| value == BROKER_BOOTSTRAP_ARG)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if broker_dispatch_requested(&args, worker_marker()) {
        std::process::exit(broker_bootstrap());
    }
    #[cfg(target_os = "linux")]
    let seccomp_requested =
        std::env::var_os("WATCHDOG_CANARY_SECCOMP").is_some_and(|value| value == "1");
    #[cfg(target_os = "linux")]
    let mut runtime = if seccomp_requested {
        // Tokio's signal driver creates its internal CLOEXEC Unix socket pair
        // here. Build the current-thread runtime inside the already-entered
        // namespace envelope and before the unchanged filter denies new sockets.
        match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => Some(runtime),
            Err(error) => {
                eprintln!("runtime_build_failed error={error}");
                std::process::exit(65);
            }
        }
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    if seccomp_requested && watchdog_native::platform::linux::install_worker_seccomp().is_err() {
        eprintln!("seccomp_install_failed");
        std::process::exit(65);
    }
    let Some(operation) = args.first().map(String::as_str) else {
        std::process::exit(64);
    };
    let mut errno = 0;
    let result = match operation {
        "read" => {
            let Some(path) = args.get(1) else {
                std::process::exit(64);
            };
            let result = std::fs::File::open(path).and_then(|mut file| {
                let mut buffer = [0_u8; 64];
                file.read(&mut buffer)
            });
            result
                .map(|read| read as i32)
                .unwrap_or_else(|error| failure(error, &mut errno))
        }
        "write" => {
            let Some(path) = args.get(1) else {
                std::process::exit(64);
            };
            let result = std::fs::File::create(path).and_then(|mut file| file.write_all(b"canary"));
            result
                .map(|()| 0)
                .unwrap_or_else(|error| failure(error, &mut errno))
        }
        "exec" => {
            let Some(path) = args.get(1) else {
                std::process::exit(64);
            };
            let result = std::process::Command::new(path).status();
            result
                .map(|status| status.code().unwrap_or(1))
                .unwrap_or_else(|error| failure(error, &mut errno))
        }
        "tokio" => {
            #[cfg(target_os = "linux")]
            {
                let Some(runtime) = runtime.as_mut() else {
                    eprintln!("runtime_unavailable");
                    std::process::exit(65);
                };
                runtime.block_on(async {
                    tokio::task::yield_now().await;
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                });
                0
            }
            #[cfg(not(target_os = "linux"))]
            {
                eprintln!("tokio_canary_requires_linux");
                std::process::exit(64)
            }
        }
        #[cfg(target_os = "linux")]
        "socketpair" => {
            let mut fds = [-1; 2];
            let result = unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    0,
                    fds.as_mut_ptr(),
                )
            };
            if result == 0 {
                unsafe {
                    libc::close(fds[0]);
                    libc::close(fds[1]);
                }
                0
            } else {
                errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(1);
                -1
            }
        }
        #[cfg(not(target_os = "linux"))]
        "socketpair" => {
            eprintln!("socketpair_canary_requires_linux");
            std::process::exit(64);
        }
        #[cfg(target_os = "linux")]
        "socket" => {
            let result =
                unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            if result < 0 {
                errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(1);
                -1
            } else {
                unsafe {
                    libc::close(result);
                }
                0
            }
        }
        #[cfg(not(target_os = "linux"))]
        "socket" => {
            eprintln!("socket_canary_requires_linux");
            std::process::exit(64);
        }
        "connect" => {
            let Some(path) = args.get(1) else {
                std::process::exit(64);
            };
            let result = UnixStream::connect(path);
            result
                .map(|_| 0)
                .unwrap_or_else(|error| failure(error, &mut errno))
        }
        "fd" => {
            let Some(raw) = args.get(1).and_then(|value| value.parse::<i32>().ok()) else {
                std::process::exit(64);
            };
            // SAFETY: the supervisor installed this exact inherited descriptor.
            let mut stream = unsafe { UnixStream::from_raw_fd(raw) };
            let result = stream.write_all(b"ping").and_then(|()| {
                let mut reply = [0_u8; 4];
                stream.read_exact(&mut reply)?;
                if reply == *b"pong" {
                    Ok(4)
                } else {
                    Err(std::io::Error::other("bad reply"))
                }
            });
            let result = result
                .map(|written| written as i32)
                .unwrap_or_else(|error| failure(error, &mut errno));
            let _ = stream.shutdown(Shutdown::Both);
            result
        }
        _ => std::process::exit(64),
    };
    println!("started=1 operation={operation} result={result} errno={errno}");
    std::process::exit(if result >= 0 { 0 } else { 1 });
}

fn broker_bootstrap() -> i32 {
    // Test-only worker composition: enter the same FD3/nonce broker boundary
    // as production, then make one real post-bootstrap request/reply.
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => return 65,
    };
    #[cfg(target_os = "linux")]
    if watchdog_native::platform::linux::install_worker_seccomp().is_err() {
        eprintln!("broker_bootstrap_seccomp_failed");
        return 65;
    }
    runtime.block_on(async {
        let channel = match watchdog_native::platform::launch::inherited_channel() {
            Ok(channel) => channel,
            Err(_) => {
                eprintln!("broker_channel_failed");
                return 65;
            }
        };
        let mut effects = watchdog_native::platform::broker::BrokerRuntime::new(channel);
        let expected_args = vec!["inspect".to_owned()];
        if watchdog_native::platform::launch::bootstrap_worker(
            &mut effects,
            watchdog_native::platform::PlatformRole::Helper,
            &expected_args,
        )
        .await
        .is_err()
        {
            eprintln!("broker_bootstrap_failed");
            return 65;
        }
        match effects
            .fixed_operation(watchdog_native::runtime::FixedOperation::GatewayListenerRead)
            .await
        {
            Err(watchdog_native::runtime::RuntimeError::Denied) => {
                println!("started=1 broker=bootstrap request=denied");
                0
            }
            _ => {
                eprintln!("broker_request_unexpected");
                65
            }
        }
    })
}

fn failure(error: std::io::Error, errno: &mut i32) -> i32 {
    *errno = error.raw_os_error().unwrap_or(1);
    -1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(value: &str) -> Vec<String> {
        vec![value.to_owned()]
    }

    #[test]
    fn broker_dispatch_requires_the_explicit_fixture_argument_and_marker() {
        assert!(broker_dispatch_requested(&args(BROKER_BOOTSTRAP_ARG), true));
        assert!(!broker_dispatch_requested(
            &args(BROKER_BOOTSTRAP_ARG),
            false
        ));
        assert!(!broker_dispatch_requested(&args("read"), true));
        assert!(!broker_dispatch_requested(&args("write"), true));
        assert!(!broker_dispatch_requested(&args("socket"), true));
        assert!(!broker_dispatch_requested(&args("socketpair"), true));
        assert!(!broker_dispatch_requested(&[], true));
    }
}
