use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::fs;
use std::future::Future;
use std::path::Path;
use std::time::Duration;
use tempfile::{Builder, TempDir};
use tokio::net::{UnixListener, UnixStream};
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use watchdog_native::helper::{run_scope, HelperRequest, HelperScope};
use watchdog_native::host::ExecutionTarget;
use watchdog_native::process::ProcessOutput;
use watchdog_native::protocol::ProbeStatus;
use watchdog_native::rpc::{RpcDeadlines, RpcSession, WS_MAX_MESSAGE_BYTES};
use watchdog_native::runtime::{
    Clock, FixedOperation, HelperRun, HttpReply, NetworkRequest, RuntimeError, RuntimePort,
    VersionReadKind,
};
use watchdog_native::verb::{HelperInvocation, VerbNeed};

struct FakeClock;
impl Clock for FakeClock {
    fn wall_ms(&self) -> i64 {
        1_800_000_000_000
    }
    fn monotonic_ms(&self) -> u64 {
        5
    }
}

struct ProbeRuntime {
    session: Option<RpcSession>,
    socket_present: bool,
    socket_error: Option<RuntimeError>,
}

impl RuntimePort for ProbeRuntime {
    fn run_helper(
        &mut self,
        _target: ExecutionTarget,
        _invocation: HelperInvocation,
        _stdin: Option<Vec<u8>>,
        _deadline: Duration,
    ) -> impl Future<Output = Result<HelperRun, RuntimeError>> + Send {
        async { Err(RuntimeError::Unresolved) }
    }

    fn network(
        &mut self,
        _request: NetworkRequest,
    ) -> impl Future<Output = Result<HttpReply, RuntimeError>> + Send {
        async { Err(RuntimeError::Unresolved) }
    }

    fn rpc(
        &mut self,
        _profile: watchdog_native::ProfileId,
    ) -> impl Future<Output = Result<RpcSession, RuntimeError>> + Send {
        let session = self.session.take();
        async move { session.ok_or(RuntimeError::Unresolved) }
    }

    fn socket_state(
        &mut self,
        _profile: watchdog_native::ProfileId,
    ) -> impl Future<Output = Result<bool, RuntimeError>> + Send {
        let result = match self.socket_error {
            Some(error) => Err(error),
            None => Ok(self.socket_present),
        };
        async move { result }
    }

    fn fixed_operation(
        &mut self,
        operation: FixedOperation,
    ) -> impl Future<Output = Result<ProcessOutput, RuntimeError>> + Send {
        let result = match operation {
            FixedOperation::VersionRead {
                kind: VersionReadKind::Cli,
            } => ProcessOutput {
                code: Some(0),
                timed_out: false,
                stdout: b"codex-cli 1.2.3\n".to_vec(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 1,
            },
            FixedOperation::VersionRead {
                kind: VersionReadKind::ManagedPackage,
            } => ProcessOutput {
                code: Some(0),
                timed_out: false,
                stdout: br#"{"managedCodexVersion":"1.2.3"}"#.to_vec(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 1,
            },
            _ => return async { Err(RuntimeError::Unresolved) }.boxed_send(),
        };
        async move { Ok(result) }.boxed_send()
    }
}

// RPIT futures are distinct concrete types per future expression; this test
// helper keeps both branches in one future without adding a production port.
trait BoxedSend: Sized {
    fn boxed_send<'a>(
        self,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<ProcessOutput, RuntimeError>> + Send + 'a>>
    where
        Self: Future<Output = Result<ProcessOutput, RuntimeError>> + Send + 'a,
    {
        Box::pin(self)
    }
}
impl<F> BoxedSend for F where F: Future<Output = Result<ProcessOutput, RuntimeError>> + Send {}

async fn next_text(ws: &mut WebSocketStream<UnixStream>) -> String {
    loop {
        match ws.next().await.unwrap().unwrap() {
            Message::Text(text) => return text.to_string(),
            Message::Ping(payload) => ws.send(Message::Pong(payload)).await.unwrap(),
            Message::Pong(_) | Message::Frame(_) => {}
            Message::Binary(_) => panic!("unexpected binary"),
            Message::Close(_) => panic!("server closed"),
        }
    }
}

async fn probe_server(listener: UnixListener, codex_home: String) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut ws = accept_hdr_async_with_config(
        stream,
        |_request: &Request, response: Response| Ok(response),
        Some(
            WebSocketConfig::default()
                .max_message_size(Some(WS_MAX_MESSAGE_BYTES))
                .max_frame_size(Some(WS_MAX_MESSAGE_BYTES)),
        ),
    )
    .await
    .unwrap();
    let initialize: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(initialize["method"], "initialize");
    assert_eq!(initialize["id"], 1);
    ws.send(Message::Text(
        json!({"id":1,"result":{"codexHome":codex_home,"userAgent":"codex/1.2.3"}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let initialized: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(initialized["method"], "initialized");
    let catalog: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(catalog["method"], "model/list");
    ws.send(Message::Text(
        json!({"id":2,"result":{"data":[{"id":"deepseek-flash"},{"model":"other"}],"nextCursor":null}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let status: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(status["method"], "remoteControl/status/read");
    ws.send(Message::Text(
        json!({"id":3,"result":{"status":"connected","environmentId":"fixture"}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let account: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(account["method"], "account/read");
    assert_eq!(account["params"]["refreshToken"], false);
    ws.send(Message::Text(
        json!({"id":4,"result":{"chatgpt":{"planType":"plus"}}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let limits: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(limits["method"], "account/rateLimits/read");
    ws.send(Message::Text(
        json!({"id":5,"result":{"limitId":"codex","primary":{"usedPercent":12.5}}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let threads: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(threads["method"], "thread/list");
    ws.send(Message::Text(
        json!({"id":6,"result":{"data":[{"status":{"type":"active"}},{"status":{"type":"idle"}}]}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let _ = ws.next().await;
}

fn write_config(home: &Path) {
    fs::create_dir_all(home.join(".codex")).unwrap();
    fs::create_dir_all(home.join(".local/bin")).unwrap();
    fs::write(home.join(".local/bin/codex"), b"fixture").unwrap();
    fs::write(
        home.join(".codex/config.toml"),
        "model_provider = \"uos\"\nmodel = \"deepseek-flash\"\n\n[model_providers.uos]\nbase_url = \"http://127.0.0.1:7999/v1\"\nmodel_catalog_url = \"http://127.0.0.1:7999/v1/models\"\n\n[features]\napi_key_model_discovery = true\n",
    )
    .unwrap();
}

#[tokio::test]
async fn probe_performs_the_real_upgrade_initialize_read_only_round_trip() {
    let temp: TempDir = Builder::new().prefix("hp").tempdir_in("/tmp").unwrap();
    write_config(temp.path());
    let socket_path = temp
        .path()
        .join(".codex/app-server-control/app-server-control.sock");
    fs::create_dir_all(socket_path.parent().unwrap()).unwrap();
    let listener = UnixListener::bind(&socket_path).unwrap();
    let server = tokio::spawn(probe_server(
        listener,
        temp.path().join(".codex").to_string_lossy().into_owned(),
    ));
    let stream = UnixStream::connect(&socket_path).await.unwrap();
    let session = RpcSession::from_stream(stream, RpcDeadlines::default())
        .await
        .unwrap();
    let mut runtime = ProbeRuntime {
        session: Some(session),
        socket_present: true,
        socket_error: None,
    };
    let invocation = HelperInvocation::Probe;
    let scope = HelperScope::fixture(
        ExecutionTarget::LocalPi,
        temp.path(),
        invocation.clone(),
        [VerbNeed::CodexCredentialsRead],
    );
    let result = run_scope(
        &scope,
        HelperRequest::new(invocation, None).unwrap(),
        &mut runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(result.ok, Some(true), "{result:?}");
    let report: watchdog_native::protocol::ProbeReport =
        serde_json::from_value(result.fields["report"].clone()).unwrap();
    assert_eq!(report.status, ProbeStatus::Ok);
    assert_eq!(report.app_server_version.as_deref(), Some("1.2.3"));
    assert_eq!(
        report
            .managed_codex_version
            .as_ref()
            .and_then(|value| value.as_deref()),
        Some("1.2.3")
    );
    assert_eq!(
        report
            .catalog
            .as_ref()
            .and_then(|value| value.as_ref())
            .map(|catalog| catalog.status),
        Some(watchdog_native::protocol::CatalogStatus::Ok)
    );
    assert_eq!(report.remote_control.as_ref().unwrap().status, "connected");
    assert_eq!(
        report.account.as_ref().unwrap().plan_type.as_deref(),
        Some("plus")
    );
    assert_eq!(
        report.rate_limits.as_ref().unwrap().primary_used_percent,
        Some(12.5)
    );
    assert_eq!(report.threads.as_ref().unwrap().total, 2);
    assert_eq!(report.threads.as_ref().unwrap().active, 1);
    server.await.unwrap();
}

async fn adopt_server(listener: UnixListener, codex_home: String) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut ws = accept_hdr_async_with_config(
        stream,
        |_request: &Request, response: Response| Ok(response),
        Some(WebSocketConfig::default()),
    )
    .await
    .unwrap();
    let initialize: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(initialize["method"], "initialize");
    ws.send(Message::Text(
        json!({"id":1,"result":{"codexHome":codex_home}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&next_text(&mut ws).await).unwrap()["method"],
        "initialized"
    );
    let login: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(login["method"], "account/login/start");
    assert_eq!(login["params"]["type"], "chatgptAuthTokens");
    ws.send(Message::Text(
        json!({"id":2,"result":{"type":"chatgptAuthTokens"}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let account: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(account["method"], "account/read");
    ws.send(Message::Text(
        json!({"method":"account/updated","params":{"authMode":"chatgptAuthTokens"}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    ws.send(Message::Text(
        json!({"id":3,"result":{"chatgpt":{"planType":"plus"}}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let limits: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(limits["method"], "account/rateLimits/read");
    assert_eq!(limits["params"]["excludeResetCreditDetails"], true);
    ws.send(Message::Text(
        json!({"id":4,"result":{"rateLimits":{},"rateLimitsByLimitId":{"codex":{}}}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let enable: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(enable["method"], "remoteControl/enable");
    ws.send(Message::Text(
        json!({"id":5,"result":{}}).to_string().into(),
    ))
    .await
    .unwrap();
    let status: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(status["method"], "remoteControl/status/read");
    ws.send(Message::Text(
        json!({"id":6,"result":{"status":"connected"}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let _ = ws.next().await;
}

fn claims(expires_ms: i64) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let payload = json!({
        "exp": expires_ms / 1000,
        "https://api.openai.com/auth": {
            "chatgpt_account_id": "fabricated-account",
            "chatgpt_user_id": "fabricated-user"
        }
    });
    format!(
        "e30.{}.fabricated",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
    )
}

fn native_store() -> Value {
    json!({
        "auth_mode": "chatgpt",
        "tokens": {
            "access_token": claims(2_000_000_000_000),
            "account_id": "fabricated-account",
            "refresh_token": "FABRICATED-NONFUNCTIONAL-REFRESH"
        },
        "last_refresh": "2027-01-15T07:00:00.000Z"
    })
}

#[tokio::test]
async fn access_only_adopt_proves_login_account_update_rate_read_and_relay() {
    use watchdog_native::credentials::{
        account_hash, auth_bytes, inspect_access_binding, project_access, sha256_hex, user_hash,
        write_access_binding, AccessBinding, AccessEnvelope, AccessOperation, AccessOwnerHost,
        SharedProfile, ACCESS_SHARING,
    };
    let temp: TempDir = Builder::new().prefix("ha").tempdir_in("/tmp").unwrap();
    write_config(temp.path());
    let source = serde_json::to_vec(&native_store()).unwrap();
    let auth = project_access(&source, 1_900_000_000_000).unwrap();
    let leaf = auth_bytes(&auth).unwrap();
    let binding = AccessBinding {
        owner_host: AccessOwnerHost::Vps,
        owner_profile: SharedProfile::Primary,
        source_sha256: sha256_hex(&source),
        leaf_sha256: sha256_hex(&leaf),
        account_id_hash: account_hash("fabricated-account"),
        user_id_hash: user_hash("fabricated-user"),
        extra: Default::default(),
    };
    let profile_path = temp.path().join(".codex/auth.json");
    fs::write(&profile_path, &leaf).unwrap();
    write_access_binding(
        temp.path(),
        watchdog_native::ProfileId::Primary,
        &binding,
        false,
    )
    .unwrap();
    assert!(
        inspect_access_binding(temp.path(), watchdog_native::ProfileId::Primary, &leaf).is_some()
    );
    let envelope = AccessEnvelope {
        binding,
        sharing: ACCESS_SHARING.to_owned(),
        op: AccessOperation::Adopt,
        auth: Some(auth),
        handover: None,
    };
    let socket_path = temp
        .path()
        .join(".codex/app-server-control/app-server-control.sock");
    fs::create_dir_all(socket_path.parent().unwrap()).unwrap();
    let listener = UnixListener::bind(&socket_path).unwrap();
    let server = tokio::spawn(adopt_server(
        listener,
        temp.path().join(".codex").to_string_lossy().into_owned(),
    ));
    let stream = UnixStream::connect(&socket_path).await.unwrap();
    let session = RpcSession::from_stream(stream, RpcDeadlines::default())
        .await
        .unwrap();
    let mut runtime = ProbeRuntime {
        session: Some(session),
        socket_present: true,
        socket_error: None,
    };
    let invocation = HelperInvocation::Adopt;
    let scope = HelperScope::fixture(
        ExecutionTarget::Remote(watchdog_native::HostId::Vps),
        temp.path(),
        invocation.clone(),
        watchdog_native::verb::verb_needs(invocation.verb())
            .iter()
            .copied(),
    );
    let result = run_scope(
        &scope,
        HelperRequest::new(invocation, Some(serde_json::to_vec(&envelope).unwrap())).unwrap(),
        &mut runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(result.ok, Some(true), "{result:?}");
    assert_eq!(result.fields["result"], "external-access");
    assert_eq!(result.fields["loginType"], "chatgptAuthTokens");
    assert_eq!(result.fields["authMode"], "chatgptAuthTokens");
    assert_eq!(result.fields["nativeAuthenticatedRead"], true);
    assert_eq!(fs::read(&profile_path).unwrap(), leaf);
    server.await.unwrap();
}

async fn refresh_server(listener: UnixListener, codex_home: String, auth_path: std::path::PathBuf) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut ws = accept_hdr_async_with_config(
        stream,
        |_request: &Request, response: Response| Ok(response),
        Some(WebSocketConfig::default()),
    )
    .await
    .unwrap();
    let initialize: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(initialize["method"], "initialize");
    ws.send(Message::Text(
        json!({"id":1,"result":{"codexHome":codex_home}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&next_text(&mut ws).await).unwrap()["method"],
        "initialized"
    );
    let read: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(read["method"], "account/read");
    assert_eq!(read["params"]["refreshToken"], false);
    ws.send(Message::Text(
        json!({"id":2,"result":{"chatgpt":{"planType":"plus"}}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let refresh: Value = serde_json::from_str(&next_text(&mut ws).await).unwrap();
    assert_eq!(refresh["method"], "account/read");
    assert_eq!(refresh["params"]["refreshToken"], true);
    let mut rotated = native_store();
    rotated["last_refresh"] = Value::String("2026-01-15T07:00:00.000Z".to_owned());
    rotated["tokens"]["refresh_token"] = Value::String("ROTATED-FABRICATED-REFRESH".to_owned());
    fs::write(&auth_path, serde_json::to_vec(&rotated).unwrap()).unwrap();
    ws.send(Message::Text(
        json!({"id":3,"result":{"chatgpt":{"planType":"plus"}}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let _ = ws.next().await;
}

#[tokio::test]
async fn refresh_profile_uses_the_native_owner_and_observes_a_new_generation() {
    let temp: TempDir = Builder::new().prefix("hr").tempdir_in("/tmp").unwrap();
    write_config(temp.path());
    let auth_path = temp.path().join(".codex/auth.json");
    let mut stale = native_store();
    stale["last_refresh"] = Value::String("2026-01-15T07:00:00.000Z".to_owned());
    fs::write(&auth_path, serde_json::to_vec(&stale).unwrap()).unwrap();
    let socket_path = temp
        .path()
        .join(".codex/app-server-control/app-server-control.sock");
    fs::create_dir_all(socket_path.parent().unwrap()).unwrap();
    let listener = UnixListener::bind(&socket_path).unwrap();
    let server = tokio::spawn(refresh_server(
        listener,
        temp.path().join(".codex").to_string_lossy().into_owned(),
        auth_path,
    ));
    let stream = UnixStream::connect(&socket_path).await.unwrap();
    let session = RpcSession::from_stream(stream, RpcDeadlines::default())
        .await
        .unwrap();
    let mut runtime = ProbeRuntime {
        session: Some(session),
        socket_present: true,
        socket_error: None,
    };
    let invocation = HelperInvocation::RefreshProfile {
        profile: watchdog_native::ProfileId::Primary,
    };
    let scope = HelperScope::fixture(
        ExecutionTarget::Remote(watchdog_native::HostId::Vps),
        temp.path(),
        invocation.clone(),
        watchdog_native::verb::verb_needs(invocation.verb())
            .iter()
            .copied(),
    );
    let result = run_scope(
        &scope,
        HelperRequest::new(invocation, None).unwrap(),
        &mut runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    assert_eq!(result.ok, Some(true), "{result:?}");
    assert_eq!(result.fields["result"], "rotated");
    assert_eq!(result.fields["mode"], "daemon");
    assert_ne!(result.fields["before_sha16"], result.fields["after_sha16"]);
    server.await.unwrap();
}
#[tokio::test]
async fn probe_metadata_error_is_helper_error_not_daemon_absent() {
    let temp: TempDir = Builder::new()
        .prefix("hp-state-")
        .tempdir_in("/tmp")
        .unwrap();
    write_config(temp.path());
    let invocation = HelperInvocation::Probe;
    let scope = HelperScope::fixture(
        ExecutionTarget::LocalPi,
        temp.path(),
        invocation.clone(),
        [VerbNeed::CodexCredentialsRead],
    );
    let mut runtime = ProbeRuntime {
        session: None,
        socket_present: false,
        socket_error: Some(RuntimeError::Protocol),
    };
    let result = run_scope(
        &scope,
        HelperRequest::new(invocation, None).unwrap(),
        &mut runtime,
        &FakeClock,
    )
    .await
    .unwrap();
    let report: watchdog_native::protocol::ProbeReport =
        serde_json::from_value(result.fields["report"].clone()).unwrap();
    assert_eq!(report.status, ProbeStatus::HelperError);
    assert!(!report.socket_present);
    assert_eq!(
        report.detail.as_deref(),
        Some("control socket state unknown")
    );
    assert_eq!(report.extra["socketState"], "unknown");
}
