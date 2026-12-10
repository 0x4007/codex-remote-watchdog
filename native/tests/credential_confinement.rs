//! Real confined access-only adoption and missing-store import.
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio_tungstenite::tungstenite::Message;
use watchdog_native::credentials::{
    account_hash, auth_bytes, project_access, sha256_hex, user_hash, write_access_binding,
    AccessBinding, AccessEnvelope, AccessOperation, AccessOwnerHost, OwnerHandover, SharedProfile,
    ACCESS_SHARING,
};
use watchdog_native::helper::{run_scope, HelperRequest, HelperScope};
use watchdog_native::host::{
    profile_config_home, profile_path, profile_socket, state_root, ExecutionTarget, HostId,
    NativeRelease, ReleasePin,
};
use watchdog_native::platform::broker::{BrokerRuntime, Supervisor};
use watchdog_native::platform::launch::{
    bootstrap_worker, inherited_channel, prepare, run_confined,
};
use watchdog_native::platform::transport::{Endpoints, Transport};
use watchdog_native::platform::{grant_for_fixture, worker_grant, PlatformRole, WorkerGrant};
use watchdog_native::runtime::{Clock, RuntimePort};
use watchdog_native::verb::{verb_needs, HelperInvocation};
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
fn target() -> ExecutionTarget {
    ExecutionTarget::Remote(if cfg!(target_os = "macos") {
        HostId::Mac
    } else {
        HostId::Vps
    })
}
fn owner_host() -> AccessOwnerHost {
    match target() {
        ExecutionTarget::Remote(HostId::Vps) => AccessOwnerHost::Vps,
        ExecutionTarget::Remote(HostId::Mac) => AccessOwnerHost::Mac,
        ExecutionTarget::LocalPi => AccessOwnerHost::Pi,
    }
}
fn envelope(adopt: bool) -> (AccessEnvelope, Vec<u8>) {
    let claims = json!({"exp":(NOW+86_400_000)/1000,"https://api.openai.com/auth":{"chatgpt_account_id":"fabricated-account","chatgpt_user_id":"fabricated-user"}});
    let token = format!(
        "e30.{}.fabricated",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
    );
    let native = serde_json::to_vec(&json!({"auth_mode":"chatgpt","tokens":{"access_token":token,"account_id":"fabricated-account","refresh_token":"FABRICATED-NEVER-TRANSFER"}})).unwrap();
    let auth = project_access(&native, NOW).unwrap();
    let leaf = auth_bytes(&auth).unwrap();
    (
        AccessEnvelope {
            binding: AccessBinding {
                owner_host: AccessOwnerHost::Vps,
                owner_profile: SharedProfile::Primary,
                source_sha256: sha256_hex(&native),
                leaf_sha256: sha256_hex(&leaf),
                account_id_hash: account_hash("fabricated-account"),
                user_id_hash: user_hash("fabricated-user"),
                extra: Default::default(),
            },
            sharing: ACCESS_SHARING.to_owned(),
            op: if adopt {
                AccessOperation::Adopt
            } else {
                AccessOperation::Import
            },
            auth: Some(auth),
            handover: None,
        },
        leaf,
    )
}
fn mapped_grant(home: &Path, invocation: HelperInvocation, removal: &str) -> WorkerGrant {
    let production =
        worker_grant(target(), PlatformRole::Helper, Some(invocation.clone())).unwrap();
    let remap = |root: &Path| home.join(root.strip_prefix(production.home()).unwrap());
    let mut reads: Vec<_> = production
        .read_roots()
        .iter()
        .map(|root| remap(root))
        .collect();
    let writes = production
        .write_roots()
        .iter()
        .map(|root| remap(root))
        .collect();
    if removal == "read" {
        let root = profile_config_home(home, ProfileId::Primary);
        assert_eq!(reads.iter().filter(|path| *path == &root).count(), 1);
        reads.retain(|path| path != &root);
    }
    let mut grant = grant_for_fixture(
        home.to_owned(),
        target(),
        PlatformRole::Helper,
        invocation,
        reads,
        writes,
    );
    assert_eq!(grant.target(), production.target());
    assert_eq!(grant.role(), production.role());
    assert_eq!(grant.invocation(), production.invocation());
    assert_eq!(grant.needs(), production.needs());
    assert_eq!(grant.endpoints(), production.endpoints());
    assert_eq!(grant.fixed_operations(), production.fixed_operations());
    assert_eq!(grant.rpc_profiles(), production.rpc_profiles());
    assert_eq!(grant.metadata_profiles(), production.metadata_profiles());
    let before = grant.clone();
    if removal == "rpc" {
        let mut expected = before.rpc_profiles().clone();
        assert!(expected.remove(&ProfileId::Primary));
        assert!(grant.remove_rpc_for_fixture(ProfileId::Primary));
        assert!(!grant.remove_rpc_for_fixture(ProfileId::Primary));
        assert_eq!(grant.rpc_profiles(), &expected);
    }
    if removal == "endpoint" {
        let endpoint = watchdog_native::platform::EndpointKind::Usage;
        let mut expected = before.endpoints().clone();
        assert!(expected.remove(&endpoint));
        assert!(grant.remove_endpoint_for_fixture(endpoint));
        assert!(!grant.remove_endpoint_for_fixture(endpoint));
        assert_eq!(grant.endpoints(), &expected);
    }
    assert_eq!(grant.needs(), before.needs());
    assert_eq!(grant.invocation(), before.invocation());
    assert_eq!(grant.fixed_operations(), before.fixed_operations());
    assert_eq!(grant.metadata_profiles(), before.metadata_profiles());
    assert_eq!(grant.read_roots(), before.read_roots());
    assert_eq!(grant.write_roots(), before.write_roots());
    if removal != "rpc" {
        assert_eq!(grant.rpc_profiles(), before.rpc_profiles());
    }
    if removal != "endpoint" {
        assert_eq!(grant.endpoints(), before.endpoints());
    }
    grant
}
#[test]
fn m04_credential_child() {
    if std::env::var_os("WATCHDOG_PLATFORM_WORKER").is_none() {
        return;
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    #[cfg(target_os = "linux")]
    {
        watchdog_native::platform::linux::install_worker_seccomp().unwrap();
        println!("seccompInstalled=true");
    }
    rt.block_on(async {
        println!("stage=started");
        let home = PathBuf::from(std::env::var("HOME").unwrap());
        let input: Value =
            serde_json::from_slice(&fs::read(state_root(&home).join("fixture.json")).unwrap())
                .unwrap();
        let args: Vec<String> = serde_json::from_value(input["args"].clone()).unwrap();
        let invocation = HelperInvocation::parse(&args).unwrap();
        let mut effects = BrokerRuntime::new(inherited_channel().unwrap());
        let (_, execution_target) = bootstrap_worker(&mut effects, PlatformRole::Helper, &args)
            .await
            .unwrap();
        println!("bootstrap=verified");
        if input["rawCandidate"] == true {
            let envelope: AccessEnvelope =
                serde_json::from_value(input["envelope"].clone()).unwrap();
            let profile = ProfileId::parse(input["candidateProfile"].as_str().unwrap()).unwrap();
            let result = effects
                .network(watchdog_native::runtime::NetworkRequest::UsageCandidate {
                    profile,
                    envelope,
                })
                .await;
            println!("candidateDenied={}", result.is_err());
            return;
        }
        if input["removal"] == "rpc" {
            println!(
                "selectedMetadataPresent={}",
                effects.socket_state(ProfileId::Primary).await.unwrap()
            );
        }
        if input["removal"] == "read" {
            println!(
                "selectedMetadataDenied={}",
                effects.socket_state(ProfileId::Primary).await.is_err()
            );
        }
        let scope = HelperScope::fixture(
            execution_target,
            &home,
            invocation.clone(),
            verb_needs(invocation.verb()).iter().copied(),
        );
        let request = HelperRequest::new(
            invocation,
            Some(serde_json::to_vec(&input["envelope"]).unwrap()),
        )
        .unwrap();
        let result = run_scope(&scope, request, &mut effects, &FixtureClock)
            .await
            .unwrap();
        println!("helperEnvelope={}", serde_json::to_string(&result).unwrap());
        if input["adopt"] == true && result.ok == Some(true) {
            let other = profile_path(&home, ProfileId::Pavlovcik);
            println!("otherReadDenied={}", fs::read(&other).is_err());
            println!(
                "otherWriteDenied={}",
                fs::write(&other, b"forbidden").is_err()
            );
            println!(
                "otherMetadataDenied={}",
                effects.socket_state(ProfileId::Pavlovcik).await.is_err()
            );
            println!(
                "otherRpcDenied={}",
                effects.rpc(ProfileId::Pavlovcik).await.is_err()
            );
        }
        if let Some(address) = input["httpAddress"].as_str() {
            let address = address.parse().unwrap();
            println!(
                "directTcpDenied={}",
                std::net::TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err()
            );
        }
    });
    std::process::exit(0);
}
struct ExternalSocket {
    directory: PathBuf,
    socket: PathBuf,
    identity: (u64, u64),
}
impl ExternalSocket {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(80_000);
        loop {
            let marker = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let directory = PathBuf::from(format!("/tmp/codex-daemon-{marker}"));
            match fs::create_dir(&directory) {
                Ok(()) => {
                    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
                    let metadata = fs::symlink_metadata(&directory).unwrap();
                    eprintln!(
                        "externalCreated={} dev={} ino={} uid={} mode={:o}",
                        directory.display(),
                        metadata.dev(),
                        metadata.ino(),
                        metadata.uid(),
                        metadata.mode() & 0o777
                    );
                    return Self {
                        socket: directory.join("0123456789abcdef0123456789abcdef"),
                        identity: (metadata.dev(), metadata.ino()),
                        directory,
                    };
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("exclusive fixture: {error}"),
            }
        }
    }
}
impl Drop for ExternalSocket {
    fn drop(&mut self) {
        let owned = fs::symlink_metadata(&self.directory).is_ok_and(|m| {
            (m.dev(), m.ino()) == self.identity
                && m.uid() == unsafe { libc::geteuid() }
                && m.is_dir()
        });
        if owned {
            let _ = fs::remove_file(&self.socket);
            let _ = fs::remove_dir(&self.directory);
        }
        eprintln!(
            "externalCleaned={} owned={} absent={}",
            self.directory.display(),
            owned,
            !self.directory.exists()
        );
    }
}
async fn ws_server(
    listener: UnixListener,
    home: PathBuf,
    profile: ProfileId,
    calls: Arc<Mutex<Vec<String>>>,
    accepts: Arc<AtomicUsize>,
) {
    let (socket, _) = listener.accept().await.unwrap();
    accepts.fetch_add(1, Ordering::SeqCst);
    let mut ws = tokio_tungstenite::accept_async(socket).await.unwrap();
    while let Some(Ok(message)) = ws.next().await {
        if message.is_close() {
            break;
        }
        let Ok(text) = message.to_text() else {
            continue;
        };
        let value: Value = serde_json::from_str(text).unwrap();
        let method = value["method"].as_str().unwrap();
        calls.lock().unwrap().push(method.to_owned());
        if method == "initialized" {
            continue;
        }
        let result = match method {
            "initialize" => json!({"codexHome":profile_config_home(&home, profile)}),
            "account/login/start" => {
                assert_eq!(value["params"]["type"], "chatgptAuthTokens");
                json!({"type":"chatgptAuthTokens"})
            }
            "account/read" => json!({"account":{"type":"chatgpt"}}),
            "remoteControl/enable" => Value::Null,
            "remoteControl/status/read" => json!({"status":"connected"}),
            "account/rateLimits/read" => {
                json!({"rateLimits":{},"rateLimitsByLimitId":{"fixture":{}}})
            }
            other => panic!("unrequested adoption method {other}"),
        };
        ws.send(Message::Text(
            json!({"id":value["id"],"result":result}).to_string().into(),
        ))
        .await
        .unwrap();
        if method == "account/login/start" {
            ws.send(Message::Text(
                json!({"method":"account/updated","params":{"authMode":"chatgptAuthTokens"}})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        }
    }
}
async fn confined(adopt: bool, removal: &str) {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    let _fixture_guard = LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let fixture = tempfile::Builder::new().prefix("m4c").tempdir().unwrap();
    let home = fixture.path().join("h");
    let state = state_root(&home);
    fs::create_dir_all(&state).unwrap();
    let selected_profile = ProfileId::Primary;
    let positive = removal == "none" || removal == "primary" || removal == "handover";
    let http_failure = removal.starts_with("http-");
    let profile_home = profile_config_home(&home, selected_profile);
    fs::create_dir_all(&profile_home).unwrap();
    fs::write(
        profile_home.join("config.toml"),
        "cli_auth_credentials_store = \"file\"\n",
    )
    .unwrap();
    let (mut envelope, leaf) = envelope(adopt);
    envelope.binding.owner_profile = SharedProfile::Primary;
    let auth = profile_path(&home, selected_profile);
    let raw_candidate = removal.starts_with("raw-");
    let mut invocation = if adopt {
        HelperInvocation::Adopt
    } else {
        HelperInvocation::Import {
            profile: ProfileId::Primary,
            expected_sha256: None,
            account_hash: envelope.binding.account_id_hash.clone(),
        }
    };
    let candidate_profile = if removal == "raw-profile" {
        ProfileId::Pavlovcik
    } else {
        ProfileId::Primary
    };
    match removal {
        "raw-verb" => {
            invocation = HelperInvocation::Validate {
                profile: ProfileId::Primary,
            }
        }
        "raw-account" => {
            if let HelperInvocation::Import { account_hash, .. } = &mut invocation {
                *account_hash = "e".repeat(16);
            }
        }
        "raw-sha" => {
            if let HelperInvocation::Import {
                expected_sha256, ..
            } = &mut invocation
            {
                *expected_sha256 = Some("e".repeat(64));
            }
        }
        "raw-user" => envelope.binding.user_id_hash = "e".repeat(16),
        "raw-leaf" => envelope.binding.leaf_sha256 = "e".repeat(64),
        "raw-refresh" => {
            envelope.auth.as_mut().unwrap().tokens.refresh_token = "FORBIDDEN-REFRESH".to_owned()
        }
        "raw-id" => {
            envelope.auth.as_mut().unwrap().tokens.id_token = "FORBIDDEN-DONOR-ID".to_owned()
        }
        "raw-config" => fs::write(
            profile_home.join("config.toml"),
            "cli_auth_credentials_store = \"keyring\"\n",
        )
        .unwrap(),
        _ => {}
    }
    if removal == "raw-native" || removal == "raw-cas" {
        let bytes = if removal == "raw-native" {
            serde_json::to_vec(&json!({"auth_mode":"chatgpt","tokens":{"access_token":envelope.auth.as_ref().unwrap().tokens.access_token,"account_id":"fabricated-account","refresh_token":"NATIVE-DO-NOT-REPLACE"}})).unwrap()
        } else {
            leaf.clone()
        };
        fs::write(&auth, &bytes).unwrap();
        fs::set_permissions(&auth, fs::Permissions::from_mode(0o600)).unwrap();
        if let HelperInvocation::Import {
            expected_sha256, ..
        } = &mut invocation
        {
            *expected_sha256 = Some(if removal == "raw-cas" {
                "e".repeat(64)
            } else {
                sha256_hex(&bytes)
            });
        }
        if removal == "raw-cas" {
            write_access_binding(&home, selected_profile, &envelope.binding, false).unwrap();
        }
    }
    if removal == "handover" {
        let bytes = serde_json::to_vec(&json!({"auth_mode":"chatgpt","tokens":{"access_token":envelope.auth.as_ref().unwrap().tokens.access_token,"account_id":"fabricated-account","refresh_token":"NATIVE-OWNER-TO-DEMOTE"}})).unwrap();
        envelope.binding.owner_host = AccessOwnerHost::Pi;
        fs::write(&auth, &bytes).unwrap();
        fs::set_permissions(&auth, fs::Permissions::from_mode(0o600)).unwrap();
        let previous_sha256 = sha256_hex(&bytes);
        if let HelperInvocation::Import {
            expected_sha256, ..
        } = &mut invocation
        {
            *expected_sha256 = Some(previous_sha256.clone());
        }
        envelope.handover = Some(OwnerHandover {
            previous_owner_host: owner_host(),
            previous_owner_profile: SharedProfile::Primary,
            previous_sha256,
        });
    }
    let before_auth = fs::read(&auth).ok();
    let accepts = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut server = None;
    let mut external = None;
    let other_auth = profile_path(&home, ProfileId::Pavlovcik);
    fs::create_dir_all(other_auth.parent().unwrap()).unwrap();
    fs::write(&other_auth, b"UNRELATED-SYNTHETIC").unwrap();
    let other_socket = profile_socket(&home, ProfileId::Pavlovcik);
    fs::create_dir_all(other_socket.parent().unwrap()).unwrap();
    let _unrelated_listener = UnixListener::bind(&other_socket).unwrap();
    if adopt {
        fs::write(&auth, &leaf).unwrap();
        fs::set_permissions(&auth, fs::Permissions::from_mode(0o600)).unwrap();
        write_access_binding(&home, selected_profile, &envelope.binding, false).unwrap();
        let pid_dir = profile_home.join("app-server-daemon");
        fs::create_dir_all(&pid_dir).unwrap();
        let pid_path = pid_dir.join("app-server.pid");
        fs::write(&pid_path, json!({"pid":std::process::id()}).to_string()).unwrap();
        fs::set_permissions(pid_path, fs::Permissions::from_mode(0o600)).unwrap();
        let selected = profile_socket(&home, selected_profile);
        fs::create_dir_all(selected.parent().unwrap()).unwrap();
        let socket = ExternalSocket::new();
        assert_ne!(
            socket.directory.file_name().unwrap().to_string_lossy(),
            format!("codex-daemon-{}", std::process::id())
        );
        let listener = UnixListener::bind(&socket.socket).unwrap();
        symlink(&socket.socket, selected).unwrap();
        server = Some(tokio::spawn(ws_server(
            listener,
            home.clone(),
            selected_profile,
            calls.clone(),
            accepts.clone(),
        )));
        external = Some(socket);
    }
    let http_attempts = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut http_server = None;
    let mut address = None;
    let base = if adopt {
        "http://127.0.0.1:1".to_owned()
    } else {
        if before_auth.is_none() {
            assert!(!auth.exists());
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        address = Some(addr.to_string());
        let requests = requests.clone();
        let attempts = http_attempts.clone();
        let candidate_path = auth.clone();
        let token = envelope.auth.as_ref().unwrap().tokens.access_token.clone();
        let response_mode = removal.to_owned();
        http_server = Some(tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            attempts.fetch_add(1, Ordering::SeqCst);
            let mut bytes = Vec::new();
            loop {
                let mut buffer = [0; 1024];
                let read = stream.read(&mut buffer).await.unwrap();
                if read == 0 {
                    return;
                }
                bytes.extend_from_slice(&buffer[..read]);
                assert!(bytes.len() < 8192);
                if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8(bytes).unwrap();
            assert!(!candidate_path.exists() || response_mode == "handover");
            assert!(text.starts_with("GET /usage HTTP/1.1\r\n"));
            assert!(text
                .to_ascii_lowercase()
                .contains("chatgpt-account-id: fabricated-account\r\n"));
            assert!(text.contains(&format!("Bearer {token}")));
            requests.lock().unwrap().push(text);
            eprintln!("httpCandidateBeforeCreation=true headerAccountDerived=true");
            let body = if response_mode == "http-malformed" {
                "not-json".to_owned()
            } else if response_mode == "http-truncated" {
                "x".repeat(262_145)
            } else {
                r#"{"plan_type":"plus","rate_limit":{}}"#.to_owned()
            };
            let status = if response_mode == "http-401" {
                "401 Unauthorized"
            } else if response_mode == "http-redirect" {
                "302 Found"
            } else {
                "200 OK"
            };
            let reply = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nLocation: /forbidden-redirect\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body);
            let _ = stream.write_all(reply.as_bytes()).await;
        }));
        format!("http://{addr}")
    };
    fs::write(state.join("fixture.json"), serde_json::to_vec(&json!({"args":invocation.remote_args(),"envelope":envelope,"adopt":adopt,"httpAddress":address,"rawCandidate":raw_candidate,"candidateProfile":candidate_profile.as_str(),"removal":removal})).unwrap()).unwrap();
    let grant = mapped_grant(&home, invocation, removal);
    let release_root = fixture.path().join("r");
    fs::create_dir_all(&release_root).unwrap();
    let release = NativeRelease {
        pin: ReleasePin::new("a".repeat(40), "b".repeat(64), target().native_target()).unwrap(),
        root: release_root.clone(),
        controller: release_root.join("run-controller"),
        helper: release_root.join("run-helper"),
    };
    let (supervisor, handle) = Supervisor::fixture_with_fixed_effects(
        grant.clone(),
        release,
        Transport::new(Endpoints::fixture(base)).unwrap(),
        Vec::new(),
    )
    .unwrap();
    let mut launch = prepare(
        &grant,
        &std::env::current_exe().unwrap(),
        &release_root,
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("policies/macos"),
        &[
            "--exact".to_owned(),
            "m04_credential_child".to_owned(),
            "--nocapture".to_owned(),
        ],
        None,
    )
    .unwrap();
    launch.set_fixture_deadline(Duration::from_secs(10));
    let outcome =
        tokio::time::timeout(Duration::from_secs(15), run_confined(supervisor, launch)).await;
    if let Some(task) = server {
        task.abort();
        let _ = task.await;
    }
    if let Some(task) = http_server {
        task.abort();
        let _ = task.await;
    }
    let result = outcome.unwrap().unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    eprintln!("stdout={stdout}\nstderr={stderr}");
    assert_eq!(result.code, Some(0));
    assert!(!result.timed_out);
    assert!(!result.stdout_truncated);
    assert!(stdout.contains("stage=started"));
    assert!(stdout.contains("bootstrap=verified"));
    if raw_candidate {
        assert!(stdout.contains("candidateDenied=true"));
        assert_eq!(http_attempts.load(Ordering::SeqCst), 0);
        assert_eq!(fs::read(&auth).ok(), before_auth);
        return;
    }
    let helper: Value = serde_json::from_str(
        stdout
            .lines()
            .find_map(|line| line.strip_prefix("helperEnvelope="))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(helper["ok"], positive, "{helper}");
    eprintln!(
        "fixtureMode={removal} selectedProfile={} rpcAccepts={} httpAttempts={} fixedCalls={}",
        selected_profile.as_str(),
        accepts.load(Ordering::SeqCst),
        http_attempts.load(Ordering::SeqCst),
        handle.calls().len()
    );
    if removal == "rpc" {
        assert!(stdout.contains("selectedMetadataPresent=true"));
    }
    if removal == "read" {
        assert!(stdout.contains("selectedMetadataDenied=true"));
    }
    assert!(handle.calls().is_empty());
    handle.assert_consumed().unwrap();
    if adopt && positive {
        assert_eq!(helper["nativeAuthenticatedRead"], true);
        assert_eq!(fs::read(&auth).unwrap(), leaf);
        let mut expected = vec![
            "initialize",
            "initialized",
            "account/login/start",
            "account/read",
            "account/rateLimits/read",
        ];
        if selected_profile == ProfileId::Primary {
            expected.extend(["remoteControl/enable", "remoteControl/status/read"]);
        }
        assert_eq!(calls.lock().unwrap().as_slice(), expected);
        for marker in [
            "otherReadDenied=true",
            "otherWriteDenied=true",
            "otherMetadataDenied=true",
            "otherRpcDenied=true",
        ] {
            assert!(stdout.contains(marker), "{marker}");
        }
        assert_eq!(fs::read(&other_auth).unwrap(), b"UNRELATED-SYNTHETIC");
    } else if !adopt && positive {
        assert_eq!(http_attempts.load(Ordering::SeqCst), 1);
        assert_eq!(requests.lock().unwrap().len(), 1);
        assert_eq!(fs::read(&auth).unwrap(), leaf);
        assert_eq!(
            fs::metadata(&auth).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(stdout.contains("directTcpDenied=true"));
    } else {
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(accepts.load(Ordering::SeqCst), 0);
        assert_eq!(
            http_attempts.load(Ordering::SeqCst),
            if http_failure { 1 } else { 0 }
        );
        if !adopt {
            assert!(!auth.exists());
            assert!(!state.join("access-primary.json").exists());
        }
    }
    if adopt && positive {
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(25), _unrelated_listener.accept())
                .await
                .is_err()
        );
    }
    drop(external);
}
#[tokio::test]
async fn m04_confined_primary_adoption_and_unrelated_denial() {
    confined(true, "none").await;
}
#[tokio::test]
async fn m04_confined_missing_store_import_uses_candidate_identity() {
    confined(false, "none").await;
}

#[tokio::test]
async fn m04_confined_managed_owner_handover_uses_candidate_identity() {
    confined(false, "handover").await;
}

#[tokio::test]
async fn m04_confined_adoption_rpc_removal() {
    confined(true, "rpc").await;
}
#[tokio::test]
async fn m04_confined_import_endpoint_removal() {
    confined(false, "endpoint").await;
}
#[tokio::test]
async fn m04_confined_candidate_scope_refusals() {
    for removal in [
        "raw-verb",
        "raw-profile",
        "raw-account",
        "raw-sha",
        "raw-user",
        "raw-leaf",
        "raw-refresh",
        "raw-id",
        "raw-config",
        "raw-native",
        "raw-cas",
    ] {
        confined(false, removal).await;
    }
}
#[tokio::test]
async fn m04_confined_candidate_http_uncertainty_never_promotes() {
    for mode in [
        "http-401",
        "http-redirect",
        "http-malformed",
        "http-truncated",
    ] {
        confined(false, mode).await;
    }
}
