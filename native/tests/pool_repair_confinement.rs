#![cfg(target_os = "macos")]
//! Native bound Primary selection through the real confined engine.
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use watchdog_native::credentials::{
    account_hash, auth_bytes, project_access, sha256_hex, user_hash, write_access_binding,
    AccessBinding, AccessEnvelope, AccessOperation, AccessOwnerHost, SharedProfile, ACCESS_SHARING,
};
use watchdog_native::helper::{run_scope, HelperRequest, HelperScope};
use watchdog_native::host::{
    host_config, profile_config_home, profile_path, state_root, ExecutionTarget, HostId,
    NativeRelease, ReleasePin,
};
use watchdog_native::platform::broker::{
    BrokerRuntime, FixedFixturePhase, FixedFixtureStep, Supervisor,
};
use watchdog_native::platform::launch::{
    bootstrap_worker, inherited_channel, prepare, run_confined,
};
use watchdog_native::platform::transport::{Endpoints, Transport};
use watchdog_native::platform::{grant_for_fixture, worker_grant, PlatformRole};
use watchdog_native::process::ProcessOutput;
use watchdog_native::runtime::{Clock, FixedOperation};
use watchdog_native::verb::{HelperInvocation, VerbNeed};
use watchdog_native::ProfileId;
const NOW: i64 = 1_900_000_000_000;
struct FixtureClock;
impl Clock for FixtureClock {
    fn wall_ms(&self) -> i64 {
        NOW
    }
    fn monotonic_ms(&self) -> u64 {
        0
    }
}

#[test]
fn pool_repair_child() {
    if std::env::var_os("WATCHDOG_PLATFORM_WORKER").is_none() {
        return;
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        println!("stage=started");
        let home = PathBuf::from(std::env::var("HOME").unwrap());
        let input: Value =
            serde_json::from_slice(&fs::read(state_root(&home).join("fixture.json")).unwrap())
                .unwrap();
        let other = profile_path(&home, ProfileId::Pavlovcik);
        assert!(fs::read(&other).is_err());
        assert!(fs::write(&other, b"forbidden").is_err());
        println!("otherRead=denied otherWrite=denied");
        println!(
            "primaryReadable={}",
            fs::read(profile_path(&home, ProfileId::Primary)).is_ok()
        );
        let mut effects = BrokerRuntime::new(inherited_channel().unwrap());
        let (_, target) = bootstrap_worker(
            &mut effects,
            PlatformRole::Helper,
            &["gateway-pool-repair".to_owned()],
        )
        .await
        .unwrap();
        println!("bootstrap=verified");
        let needs: Vec<VerbNeed> = serde_json::from_value(input["needs"].clone()).unwrap();
        let scope = HelperScope::fixture(target, &home, HelperInvocation::GatewayPoolRepair, needs);
        let request = HelperRequest::new(
            HelperInvocation::GatewayPoolRepair,
            Some(serde_json::to_vec(&input["envelope"]).unwrap()),
        )
        .unwrap();
        let result = run_scope(&scope, request, &mut effects, &FixtureClock)
            .await
            .unwrap();
        let bytes = serde_json::to_vec(&result).unwrap();
        let receipt = state_root(&home).join("fixture-result.json");
        fs::write(&receipt, &bytes).unwrap();
        fs::set_permissions(&receipt, fs::Permissions::from_mode(0o600)).unwrap();
        println!("helperEnvelope={}", String::from_utf8(bytes).unwrap());
    });
    std::process::exit(0);
}

async fn confined(remove_read: bool) {
    let temp = tempfile::Builder::new().prefix("p3").tempdir().unwrap();
    let home = temp.path().join("h");
    let state = state_root(&home);
    fs::create_dir_all(&state).unwrap();
    let claims = json!({"exp":(NOW+86_400_000)/1000,"https://api.openai.com/auth":{
        "chatgpt_account_id":"fabricated-account","chatgpt_user_id":"fabricated-user"}});
    let token = format!(
        "e30.{}.fabricated",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
    );
    let native = serde_json::to_vec(
        &json!({"auth_mode":"chatgpt","tokens":{"access_token":token,
        "account_id":"fabricated-account","refresh_token":"FABRICATED-NEVER-TRANSFER"}}),
    )
    .unwrap();
    let auth = project_access(&native, NOW).unwrap();
    let leaf = auth_bytes(&auth).unwrap();
    for (profile, bytes) in [(ProfileId::Primary, &leaf), (ProfileId::Pavlovcik, &native)] {
        let path = profile_path(&home, profile);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }
    let binding = AccessBinding {
        owner_host: AccessOwnerHost::Vps,
        owner_profile: SharedProfile::Primary,
        source_sha256: sha256_hex(&native),
        leaf_sha256: sha256_hex(&leaf),
        account_id_hash: account_hash("fabricated-account"),
        user_id_hash: user_hash("fabricated-user"),
        extra: Default::default(),
    };
    write_access_binding(&home, ProfileId::Primary, &binding, false).unwrap();
    let envelope = AccessEnvelope {
        sharing: ACCESS_SHARING.to_owned(),
        op: AccessOperation::GatewayPoolRepair,
        binding,
        auth: None,
        handover: None,
    };
    let target = ExecutionTarget::Remote(HostId::Mac);
    let production = worker_grant(
        target,
        PlatformRole::Helper,
        Some(HelperInvocation::GatewayPoolRepair),
    )
    .unwrap();
    let remap = |path: &Path| home.join(path.strip_prefix(production.home()).unwrap());
    let mut reads: Vec<_> = production
        .read_roots()
        .iter()
        .map(|path| remap(path))
        .collect();
    if remove_read {
        let primary = profile_config_home(&home, ProfileId::Primary);
        let before = reads.len();
        reads.retain(|path| path != &primary);
        assert_eq!(before - reads.len(), 1);
    }
    let grant = grant_for_fixture(
        home.clone(),
        target,
        PlatformRole::Helper,
        HelperInvocation::GatewayPoolRepair,
        reads,
        production
            .write_roots()
            .iter()
            .map(|path| remap(path))
            .collect(),
    );
    assert_eq!(grant.needs(), production.needs());
    assert_eq!(grant.endpoints(), production.endpoints());
    assert_eq!(grant.fixed_operations(), production.fixed_operations());
    assert_eq!(grant.rpc_profiles(), production.rpc_profiles());
    fs::write(
        state.join("fixture.json"),
        serde_json::to_vec(&json!({"needs":production.needs(),"envelope":envelope})).unwrap(),
    )
    .unwrap();
    let gateway = home.join(
        Path::new(host_config(HostId::Mac).gateway_repo)
            .strip_prefix(host_config(HostId::Mac).home)
            .unwrap(),
    );
    let release = gateway.join(".data/releases").join("a".repeat(40));
    fs::create_dir_all(&release).unwrap();
    fs::write(gateway.join(".data/kv-bun.sqlite3"), b"synthetic kv").unwrap();
    std::os::unix::fs::symlink(
        Path::new("releases").join("a".repeat(40)),
        gateway.join(".data/current"),
    )
    .unwrap();
    let bun_bytes = b"synthetic never-executed Bun";
    let bun_sha = sha256_hex(bun_bytes);
    let bun = gateway.join(format!(
        ".data/runtimes/bun/darwin-arm64/1.4.0-{bun_sha}/bun"
    ));
    fs::create_dir_all(bun.parent().unwrap()).unwrap();
    fs::write(&bun, bun_bytes).unwrap();
    fs::write(
        release.join(".uos-release.json"),
        serde_json::to_vec(&json!({"schema":3,
        "git_sha":"a".repeat(40),"platform":"darwin","architecture":"arm64","native_kv":{},
        "runtime":{"version":"1.4.0","binarySha256":bun_sha}}))
        .unwrap(),
    )
    .unwrap();
    fs::create_dir_all(gateway.join("ops")).unwrap();
    fs::write(gateway.join("ops/runtime-bunfig.toml"), b"").unwrap();
    let root = temp.path().join("release");
    fs::create_dir_all(root.join("ops")).unwrap();
    fs::write(
        root.join("ops/gateway-repair-bridge.mjs"),
        b"synthetic immutable bridge",
    )
    .unwrap();
    let release = NativeRelease {
        pin: ReleasePin::new("b".repeat(40), "c".repeat(64), target.native_target()).unwrap(),
        controller: root.join("run-controller"),
        helper: root.join("run-helper"),
        root: root.clone(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) =
                tokio::select! {s=listener.accept()=>s.unwrap(),_=&mut stop_rx=>return};
            let mut bytes = vec![0; 8192];
            let n = stream.read(&mut bytes).await.unwrap();
            let text = String::from_utf8(bytes[..n].to_vec()).unwrap();
            assert!(text
                .to_ascii_lowercase()
                .contains("authorization: bearer fixture-admin"));
            let path = text.split_whitespace().nth(1).unwrap().to_owned();
            assert!([
                "/health/upstream",
                "/admin/providers/capacity",
                "/admin/providers/codex/overage-usage"
            ]
            .contains(&path.as_str()));
            seen.lock().unwrap().push(path);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
        }
    });
    let operation = FixedOperation::ExternalOnlyGatewayPoolRepair {
        profile: ProfileId::Primary,
        timeout_ms: 120_000,
    };
    let (supervisor, calls) = Supervisor::fixture_with_fixed_effects(
        grant.clone(),
        release,
        Transport::new(Endpoints::fixture(format!("http://{address}"))).unwrap(),
        vec![FixedFixtureStep {
            operation: operation.clone(),
            phase: FixedFixturePhase::Main,
            output: ProcessOutput {
                code: Some(0),
                timed_out: false,
                stdout: b"fixture bridge applied".to_vec(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 1,
            },
        }],
    )
    .unwrap();
    let mut launch = prepare(
        &grant,
        &std::env::current_exe().unwrap(),
        &root,
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/macos"),
        &[
            "--exact".to_owned(),
            "pool_repair_child".to_owned(),
            "--nocapture".to_owned(),
        ],
        None,
    )
    .unwrap();
    launch.set_fixture_deadline(Duration::from_secs(10));
    let result = run_confined(supervisor, launch).await;
    let _ = stop_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    let output = result.unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.code,
        Some(0),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for marker in [
        "stage=started",
        "bootstrap=verified",
        "otherRead=denied otherWrite=denied",
    ] {
        assert!(stdout.contains(marker), "{stdout}");
    }
    let actual: Value =
        serde_json::from_slice(&fs::read(state.join("fixture-result.json")).unwrap()).unwrap();
    assert_eq!(
        fs::metadata(state.join("fixture-result.json"))
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );
    if remove_read {
        assert!(stdout.contains("primaryReadable=false"));
        assert_eq!(actual["repair"]["attempted"], false);
        assert_eq!(actual["detail"], "no bound external consumer");
        assert!(calls.calls().is_empty());
        assert_eq!(calls.remaining(), 1);
    } else {
        assert!(stdout.contains("primaryReadable=true"));
        assert_eq!(actual["repair"]["attempted"], true);
        assert_eq!(actual["repair"]["ok"], true);
        calls.assert_consumed().unwrap();
        let trace = calls.calls();
        assert_eq!(trace.len(), 1);
        assert_eq!(trace[0].operation, operation);
        assert_eq!(trace[0].program, fs::canonicalize(&bun).unwrap());
        assert!(trace[0].args.contains(
            &profile_path(&home, ProfileId::Primary)
                .to_string_lossy()
                .into_owned()
        ));
        assert!(trace[0].args.contains(
            &root
                .join("ops/gateway-repair-bridge.mjs")
                .to_string_lossy()
                .into_owned()
        ));
        assert_eq!(
            trace[0].env.as_ref().unwrap()["HOME"],
            home.to_string_lossy()
        );
    }
    for (profile, bytes) in [(ProfileId::Primary, &leaf), (ProfileId::Pavlovcik, &native)] {
        assert_eq!(fs::read(profile_path(&home, profile)).unwrap(), *bytes);
    }
    let rebound = TcpListener::bind(address).await.unwrap();
    drop(rebound);
    eprintln!("pool_repair_confined remove_read={remove_read} fixed_calls={} http_reads={} receipt_readback=true",calls.calls().len(),requests.lock().unwrap().len());
}
#[tokio::test(flavor = "current_thread")]
async fn pool_repair_reads_only_the_primary_consumer_under_real_confinement() {
    confined(false).await;
    confined(true).await;
}
