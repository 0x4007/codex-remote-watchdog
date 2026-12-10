use std::path::PathBuf;
use std::time::Duration;
use watchdog_native::process::{run_bounded, ProcessSpec};

fn spec(program: &str, args: &[&str], timeout_ms: u64) -> ProcessSpec {
    ProcessSpec {
        program: PathBuf::from(program),
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        timeout: Duration::from_millis(timeout_ms),
        stdin: None,
        max_output_bytes: 1024,
        env: None,
    }
}

#[tokio::test]
async fn actual_child_stdin_stdout_and_nonzero_status_are_observed() {
    let mut cat = spec("/bin/cat", &[], 2_000);
    cat.stdin = Some(b"fixture bytes".to_vec());
    let output = run_bounded(&cat).await.unwrap();
    assert_eq!(output.code, Some(0));
    assert!(!output.timed_out);
    assert_eq!(output.stdout, b"fixture bytes");

    let false_child = run_bounded(&spec("/usr/bin/false", &[], 2_000))
        .await
        .unwrap();
    assert_ne!(false_child.code, Some(0));
}

#[tokio::test]
async fn actual_child_deadline_kills_and_reaps() {
    let output = run_bounded(&spec("/bin/sleep", &["1"], 50)).await.unwrap();
    assert!(output.timed_out);
    assert!(output.duration_ms < 1_000);
}

#[tokio::test]
async fn actual_child_output_is_bounded_while_excess_is_drained() {
    let mut cat = spec("/bin/cat", &[], 2_000);
    cat.stdin = Some(vec![b'x'; 4096]);
    cat.max_output_bytes = 16;
    let output = run_bounded(&cat).await.unwrap();
    assert_eq!(output.code, Some(0));
    assert_eq!(output.stdout.len(), 16);
    assert!(output.stdout_truncated);
}

#[tokio::test]
async fn total_deadline_kills_owned_group_and_background_descendant() {
    let fixture = spec("/bin/sh", &["-c", "/bin/sleep 1 & wait"], 50);
    let output = run_bounded(&fixture).await.unwrap();
    assert!(output.timed_out);
    assert!(output.duration_ms < 500, "elapsed {}ms", output.duration_ms);
}

#[tokio::test]
async fn successful_parent_exit_cleans_descendant_holding_pipe_handles() {
    let fixture = spec("/bin/sh", &["-c", "/bin/sleep 1 &"], 2_000);
    let output = run_bounded(&fixture).await.unwrap();
    assert_eq!(output.code, Some(0));
    assert!(!output.timed_out);
    assert!(output.duration_ms < 500, "elapsed {}ms", output.duration_ms);
}

#[tokio::test]
async fn stderr_cap_applies_to_a_successful_child() {
    let mut fixture = spec(
        "/bin/sh",
        &["-c", "/usr/bin/head -c 4096 /dev/zero >&2"],
        2_000,
    );
    fixture.max_output_bytes = 16;
    let output = run_bounded(&fixture).await.unwrap();
    assert_eq!(output.code, Some(0));
    assert_eq!(output.stderr.len(), 16);
    assert!(output.stderr_truncated);
}

#[tokio::test]
async fn exactly_one_inherited_descriptor_is_installed_at_the_worker_fd() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use watchdog_native::process::run_bounded_with_fd;

    let (mut peer, local) = UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let responder = std::thread::spawn(move || {
        let mut ping = [0_u8; 4];
        peer.read_exact(&mut ping).unwrap();
        assert_eq!(&ping, b"ping");
        peer.write_all(b"pong").unwrap();
    });
    let canary = env!("CARGO_BIN_EXE_watchdog-platform-canary");
    let fixture = spec(canary, &["fd", "3"], 2_000);
    let output = run_bounded_with_fd(&fixture, local.into(), 3)
        .await
        .unwrap();
    assert_eq!(output.code, Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("started=1"));
    responder.join().unwrap();
}
