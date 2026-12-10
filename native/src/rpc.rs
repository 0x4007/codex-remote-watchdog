//! Unix WebSocket JSON-RPC transport for the Codex app-server control socket.
//!
//! HTTP Upgrade and WebSocket framing are provided by maintained
//! `tokio-tungstenite`; no framing or cryptography is hand-written. The request
//! carries `Host: localhost`, compression is unavailable because no extension
//! feature is enabled, and inbound messages are bounded.

use crate::host::RPC_DEADLINE_MS;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::io;
use std::path::Path;
use std::time::Duration;
use thiserror::Error;
use tokio::net::UnixStream;
use tokio::time::{timeout, timeout_at, Instant};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{client_async_with_config, WebSocketStream};

pub const WS_HANDSHAKE_MS: u64 = 8_000;
pub const WS_MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_NOTIFICATIONS: usize = 16;

#[derive(Debug, Clone, Copy)]
pub struct RpcDeadlines {
    pub connect: Duration,
    pub handshake: Duration,
    pub read: Duration,
    pub write: Duration,
}

impl Default for RpcDeadlines {
    fn default() -> Self {
        let rpc = Duration::from_millis(RPC_DEADLINE_MS);
        Self {
            connect: Duration::from_millis(WS_HANDSHAKE_MS),
            handshake: Duration::from_millis(WS_HANDSHAKE_MS),
            read: rpc,
            write: rpc,
        }
    }
}

#[derive(Debug, Error)]
pub enum RpcError {
    #[error("rpc connect timed out")]
    ConnectTimeout,
    #[error("rpc handshake timed out")]
    HandshakeTimeout,
    #[error("rpc read timed out")]
    ReadTimeout,
    #[error("rpc write timed out")]
    WriteTimeout,
    #[error("rpc I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("websocket failed: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),
    #[error("websocket upgrade returned HTTP {0}")]
    UpgradeStatus(u16),
    #[error("rpc peer disconnected")]
    Eof,
    #[error("rpc framing error")]
    Framing,
    #[error("rpc JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("rpc peer error {code}: {message}")]
    Response { code: i64, message: String },
    #[error("rpc session is closed")]
    Closed,
    #[error("rpc message exceeds the configured bound")]
    MessageTooLarge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcNotification {
    pub method: String,
    pub params: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientInfo {
    pub name: String,
    pub version: String,
    pub title: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeParams {
    pub client_info: ClientInfo,
    pub capabilities: InitializeCapabilities,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeCapabilities {
    pub experimental_api: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeResult {
    #[serde(default)]
    pub codex_home: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Serialize)]
struct RequestFrame<'a> {
    id: u64,
    method: &'a str,
    params: Value,
}

#[derive(Debug, Serialize)]
struct NotificationFrame<'a> {
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct InboundFrame {
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    params: Option<Value>,
    #[serde(default)]
    result: Option<Value>,
    #[serde(default)]
    error: Option<RpcErrorShape>,
    /// The app-server protocol must not use a `jsonrpc` member.
    #[serde(default)]
    jsonrpc: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct RpcErrorShape {
    #[serde(default)]
    code: Option<i64>,
    #[serde(default)]
    message: Option<String>,
}

pub struct RpcSession {
    websocket: WebSocketStream<UnixStream>,
    next_id: u64,
    deadlines: RpcDeadlines,
    notifications: Vec<RpcNotification>,
    closed: bool,
}

impl RpcSession {
    /// Connect to an existing Unix control socket. Nothing is started.
    pub async fn connect_unix(
        path: impl AsRef<Path>,
        deadlines: RpcDeadlines,
    ) -> Result<Self, RpcError> {
        let stream = timeout(deadlines.connect, UnixStream::connect(path.as_ref()))
            .await
            .map_err(|_| RpcError::ConnectTimeout)??;
        Self::from_stream(stream, deadlines).await
    }

    /// Upgrade an already-connected Unix stream supplied by the platform broker.
    /// This is the single handshake path; `connect_unix` only adds the socket
    /// connect adapter for supervisors and fixture tests.
    pub async fn from_stream(
        stream: UnixStream,
        deadlines: RpcDeadlines,
    ) -> Result<Self, RpcError> {
        let config = WebSocketConfig::default()
            .max_message_size(Some(WS_MAX_MESSAGE_BYTES))
            .max_frame_size(Some(WS_MAX_MESSAGE_BYTES));
        let (websocket, response) = timeout(
            deadlines.handshake,
            client_async_with_config("ws://localhost/", stream, Some(config)),
        )
        .await
        .map_err(|_| RpcError::HandshakeTimeout)??;
        if response.status().as_u16() != 101 {
            return Err(RpcError::UpgradeStatus(response.status().as_u16()));
        }
        Ok(Self {
            websocket,
            next_id: 1,
            deadlines,
            notifications: Vec::new(),
            closed: false,
        })
    }

    pub fn notifications(&self) -> &[RpcNotification] {
        &self.notifications
    }

    pub async fn request(&mut self, method: &str, params: Value) -> Result<Value, RpcError> {
        if self.closed {
            return Err(RpcError::Closed);
        }
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(RpcError::Framing)?;
        let frame = serde_json::to_string(&RequestFrame { id, method, params })?;
        let deadline = Instant::now() + self.deadlines.read;
        timeout_at(deadline, async {
            self.send_text(frame).await?;
            loop {
                if Instant::now() >= deadline {
                    return Err(RpcError::ReadTimeout);
                }
                let text = self.read_text(deadline).await?;
                let inbound: InboundFrame = serde_json::from_str(&text)?;
                if inbound.jsonrpc.is_some() {
                    return Err(RpcError::Framing);
                }
                let response_id = inbound.id.as_ref().and_then(Value::as_u64);
                if inbound.method.is_some() && response_id.is_none() {
                    self.remember_notification(inbound);
                    continue;
                }
                if response_id != Some(id) {
                    continue;
                }
                if let Some(error) = inbound.error {
                    return Err(RpcError::Response {
                        code: error.code.unwrap_or(-32000),
                        message: error.message.unwrap_or_else(|| "unknown error".to_owned()),
                    });
                }
                return Ok(inbound.result.unwrap_or(Value::Null));
            }
        })
        .await
        .map_err(|_| RpcError::ReadTimeout)?
    }

    pub async fn notify(&mut self, method: &str, params: Option<Value>) -> Result<(), RpcError> {
        if self.closed {
            return Err(RpcError::Closed);
        }
        let frame = serde_json::to_string(&NotificationFrame { method, params })?;
        self.send_text(frame).await
    }

    /// Send initialize, require a result, then send initialized. The ordering is
    /// part of the app-server contract.
    pub async fn initialize(&mut self, client: ClientInfo) -> Result<InitializeResult, RpcError> {
        let params = serde_json::to_value(InitializeParams {
            client_info: client,
            capabilities: InitializeCapabilities {
                experimental_api: true,
            },
        })?;
        let result = self.request("initialize", params).await?;
        let initialized: InitializeResult = serde_json::from_value(result)?;
        self.notify("initialized", None).await?;
        Ok(initialized)
    }

    async fn send_text(&mut self, text: String) -> Result<(), RpcError> {
        timeout(
            self.deadlines.write,
            self.websocket.send(Message::Text(text.into())),
        )
        .await
        .map_err(|_| RpcError::WriteTimeout)??;
        Ok(())
    }

    async fn read_text(&mut self, deadline: Instant) -> Result<String, RpcError> {
        loop {
            if Instant::now() >= deadline {
                return Err(RpcError::ReadTimeout);
            }
            let next = timeout(self.deadlines.read, self.websocket.next())
                .await
                .map_err(|_| RpcError::ReadTimeout)?;
            let Some(message) = next else {
                self.closed = true;
                return Err(RpcError::Eof);
            };
            match message? {
                Message::Text(text) => return Ok(text.to_string()),
                Message::Binary(_) => return Err(RpcError::Framing),
                Message::Ping(payload) => {
                    timeout(
                        self.deadlines.write,
                        self.websocket.send(Message::Pong(payload)),
                    )
                    .await
                    .map_err(|_| RpcError::WriteTimeout)??;
                }
                Message::Pong(_) | Message::Frame(_) => {}
                Message::Close(_) => {
                    self.closed = true;
                    return Err(RpcError::Eof);
                }
            }
        }
    }

    fn remember_notification(&mut self, inbound: InboundFrame) {
        let Some(method) = inbound.method else {
            return;
        };
        self.notifications.push(RpcNotification {
            method,
            params: inbound.params.unwrap_or(Value::Null),
        });
        if self.notifications.len() > MAX_NOTIFICATIONS {
            self.notifications.remove(0);
        }
    }

    /// Send a close frame with a bounded wait, then drop the Unix connection.
    pub async fn close(mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let _ = timeout(self.deadlines.write, self.websocket.close(None)).await;
    }
}
