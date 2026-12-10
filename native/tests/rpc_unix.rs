use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::net::{UnixListener, UnixStream};
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use watchdog_native::rpc::{ClientInfo, RpcDeadlines, RpcError, RpcSession, WS_MAX_MESSAGE_BYTES};

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(WS_MAX_MESSAGE_BYTES))
        .max_frame_size(Some(WS_MAX_MESSAGE_BYTES))
}

async fn next_text(ws: &mut WebSocketStream<UnixStream>) -> Result<String, String> {
    loop {
        match ws.next().await {
            Some(Ok(Message::Text(text))) => return Ok(text.to_string()),
            Some(Ok(Message::Ping(payload))) => {
                ws.send(Message::Pong(payload))
                    .await
                    .map_err(|e| e.to_string())?;
            }
            Some(Ok(Message::Close(_))) | None => return Err("closed".to_owned()),
            Some(Ok(_)) => continue,
            Some(Err(error)) => return Err(error.to_string()),
        }
    }
}

async fn test_server(listener: UnixListener, headers: mpsc::Sender<(Option<String>, bool)>) {
    let (stream, _) = listener.accept().await.unwrap();
    let callback = move |request: &Request, response: Response| {
        let host = request
            .headers()
            .get("host")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let extensions = request.headers().contains_key("sec-websocket-extensions");
        let _ = headers.send((host, extensions));
        Ok(response)
    };
    let mut ws = accept_hdr_async_with_config(stream, callback, Some(ws_config()))
        .await
        .unwrap();

    let initialize: Value = serde_json::from_str(&next_text(&mut ws).await.unwrap()).unwrap();
    assert_eq!(initialize["id"], 1);
    assert_eq!(initialize["method"], "initialize");
    assert!(initialize.get("jsonrpc").is_none());
    ws.send(Message::Text(
        json!({
            "id": 1,
            "result": {"codexHome": "/fixture/codex", "futureField": true}
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();

    let initialized: Value = serde_json::from_str(&next_text(&mut ws).await.unwrap()).unwrap();
    assert_eq!(initialized["method"], "initialized");
    assert!(initialized.get("id").is_none());
    assert!(initialized.get("params").is_none());

    ws.send(Message::Text(
        json!({"method":"account/updated","params":{"authMode":"chatgptAuthTokens"}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();

    let account: Value = serde_json::from_str(&next_text(&mut ws).await.unwrap()).unwrap();
    assert_eq!(account["id"], 2);
    assert_eq!(account["method"], "account/read");
    assert_eq!(account["params"]["refreshToken"], true);
    ws.send(Message::Text(
        json!({"id":2,"result":{"account":{"planType":"fixture"}}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();

    // Wait for the client's close frame. Dropping the stream is the cleanup.
    let _ = ws.next().await;
}

async fn bind_socket(path: &Path) -> UnixListener {
    UnixListener::bind(path).unwrap()
}

#[tokio::test]
async fn real_unix_upgrade_uses_localhost_without_extensions_and_preserves_rpc_order() {
    let dir = tempdir().unwrap();
    let socket = dir.path().join("control.sock");
    let listener = bind_socket(&socket).await;
    let (tx, rx) = mpsc::channel();
    let server = tokio::spawn(test_server(listener, tx));

    let mut session = RpcSession::connect_unix(&socket, RpcDeadlines::default())
        .await
        .unwrap();
    let (host, has_extensions) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(host.as_deref(), Some("localhost"));
    assert!(!has_extensions, "compression extensions must be absent");

    let initialized = session
        .initialize(ClientInfo {
            name: "watchdog-fixture".to_owned(),
            version: "1.0.0".to_owned(),
            title: None,
        })
        .await
        .unwrap();
    assert_eq!(initialized.codex_home.as_deref(), Some("/fixture/codex"));
    assert_eq!(initialized.extra["futureField"], true);

    let account = session
        .request("account/read", json!({"refreshToken": true}))
        .await
        .unwrap();
    assert_eq!(account["account"]["planType"], "fixture");
    assert_eq!(session.notifications().len(), 1);
    assert_eq!(session.notifications()[0].method, "account/updated");

    session.close().await;
    server.await.unwrap();
}

async fn silent_server(listener: UnixListener) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut ws = accept_hdr_async_with_config(
        stream,
        |_request: &Request, response: Response| Ok(response),
        Some(ws_config()),
    )
    .await
    .unwrap();
    let _ = next_text(&mut ws).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
}

#[tokio::test]
async fn read_deadline_terminates_a_stalled_unix_fixture() {
    let dir = tempdir().unwrap();
    let socket = dir.path().join("deadline.sock");
    let listener = bind_socket(&socket).await;
    let server = tokio::spawn(silent_server(listener));
    let deadlines = RpcDeadlines {
        read: Duration::from_millis(40),
        ..RpcDeadlines::default()
    };
    let mut session = RpcSession::connect_unix(&socket, deadlines).await.unwrap();
    let result = session.request("initialize", json!({})).await;
    assert!(matches!(result, Err(RpcError::ReadTimeout)));
    session.close().await;
    server.await.unwrap();
}

async fn disconnect_server(listener: UnixListener) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut ws = accept_hdr_async_with_config(
        stream,
        |_request: &Request, response: Response| Ok(response),
        Some(ws_config()),
    )
    .await
    .unwrap();
    let _ = next_text(&mut ws).await;
    drop(ws);
}

#[tokio::test]
async fn disconnect_is_reported_not_hung() {
    let dir = tempdir().unwrap();
    let socket = dir.path().join("disconnect.sock");
    let listener = bind_socket(&socket).await;
    let server = tokio::spawn(disconnect_server(listener));
    let mut session = RpcSession::connect_unix(&socket, RpcDeadlines::default())
        .await
        .unwrap();
    let result = session.request("initialize", json!({})).await;
    assert!(matches!(
        result,
        Err(RpcError::Eof | RpcError::Io(_) | RpcError::WebSocket(_))
    ));
    session.close().await;
    server.await.unwrap();
}

async fn oversized_server(listener: UnixListener) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut ws = accept_hdr_async_with_config(
        stream,
        |_request: &Request, response: Response| Ok(response),
        Some(ws_config()),
    )
    .await
    .unwrap();
    let _ = next_text(&mut ws).await;
    let oversized = "x".repeat(WS_MAX_MESSAGE_BYTES + 1);
    let _ = ws.send(Message::Text(oversized.into())).await;
}

#[tokio::test]
async fn oversized_inbound_message_is_a_protocol_error() {
    let dir = tempdir().unwrap();
    let socket = dir.path().join("oversized.sock");
    let listener = bind_socket(&socket).await;
    let server = tokio::spawn(oversized_server(listener));
    let mut session = RpcSession::connect_unix(&socket, RpcDeadlines::default())
        .await
        .unwrap();
    let result = session.request("initialize", json!({})).await;
    assert!(matches!(result, Err(RpcError::WebSocket(_))));
    session.close().await;
    server.await.unwrap();
}

async fn supplied_stream_server(listener: UnixListener) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut ws = accept_hdr_async_with_config(
        stream,
        |_request: &Request, response: Response| Ok(response),
        Some(ws_config()),
    )
    .await
    .unwrap();
    let request: Value = serde_json::from_str(&next_text(&mut ws).await.unwrap()).unwrap();
    assert_eq!(request["id"], 1);
    ws.send(Message::Text(
        json!({"id":1,"result":{"codexHome":"/fixture/supplied"}})
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let _ = ws.next().await;
}

#[tokio::test]
async fn from_stream_uses_the_same_upgrade_with_a_broker_supplied_capability() {
    let dir = tempdir().unwrap();
    let socket = dir.path().join("supplied.sock");
    let listener = bind_socket(&socket).await;
    let server = tokio::spawn(supplied_stream_server(listener));
    let stream = UnixStream::connect(&socket).await.unwrap();
    let mut session = RpcSession::from_stream(stream, RpcDeadlines::default())
        .await
        .unwrap();
    let result = session
        .request("initialize", json!({"clientInfo":{"name":"fixture"}}))
        .await
        .unwrap();
    assert_eq!(result["codexHome"], "/fixture/supplied");
    session.close().await;
    server.await.unwrap();
}

#[tokio::test]
async fn busy_notifications_ids_and_ping_pong_do_not_extend_request_deadline() {
    let dir = tempdir().unwrap();
    let socket = dir.path().join("busy.sock");
    let listener = bind_socket(&socket).await;
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = accept_hdr_async_with_config(
            stream,
            |_request: &Request, response: Response| Ok(response),
            Some(ws_config()),
        )
        .await
        .unwrap();
        let request: Value = serde_json::from_str(&next_text(&mut ws).await.unwrap()).unwrap();
        for index in 0..30 {
            let message = match index % 4 {
                0 => Message::Text(
                    json!({"method":"fixture/notice","params":{"n":index}})
                        .to_string()
                        .into(),
                ),
                1 => Message::Text(json!({"id":999,"result":null}).to_string().into()),
                2 => Message::Ping(vec![index].into()),
                _ => Message::Pong(vec![index].into()),
            };
            if ws.send(message).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(8)).await;
        }
        let _ = ws
            .send(Message::Text(
                json!({"id":request["id"],"result":"late"})
                    .to_string()
                    .into(),
            ))
            .await;
        let _ = ws.next().await;
    });
    let deadlines = RpcDeadlines {
        read: Duration::from_millis(50),
        write: Duration::from_millis(50),
        ..RpcDeadlines::default()
    };
    let mut session = RpcSession::connect_unix(&socket, deadlines).await.unwrap();
    let started = tokio::time::Instant::now();
    let result = session.request("fixture/read", json!({})).await;
    assert!(matches!(result, Err(RpcError::ReadTimeout)), "{result:?}");
    assert!(started.elapsed() < Duration::from_millis(180));
    assert!(!session.notifications().is_empty());
    session.close().await;
    server.await.unwrap();
}
