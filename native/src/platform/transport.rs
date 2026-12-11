//! Closed, bounded HTTPS transport for the supervisor.
//!
//! Engines never receive this type. The supervisor maps the frozen request
//! vocabulary to an exact destination, disables redirects and proxies, applies
//! one absolute deadline, and caps the retained body. Secret headers and bodies
//! are not included in errors.

use crate::router::RepairStateFacts;
use crate::runtime::{
    GatewayReadKind, HttpReply, NetworkRequest, RuntimeError, SafeHeader, MAX_NETWORK_BODY_BYTES,
    NETWORK_DEADLINE,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use reqwest::header::{HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, LOCATION};
use reqwest::{Client, StatusCode, Url};
use std::collections::BTreeMap;
use std::time::Duration;

pub const USAGE_URL: &str = "https://chatgpt.com/backend-api/wham/usage";
pub const RELEASE_URL: &str = "https://github.com/openai/codex/releases/latest";
pub const GATEWAY_DECISION_URL: &str = crate::router::GATEWAY_DECISION_ENDPOINT;
pub const DEFAULT_NOTIFY_TOPIC: &str = "https://ntfy.sh/codex-update";
pub const GATEWAY_BASE: &str = "http://127.0.0.1:7999";

#[derive(Debug, Clone)]
pub struct Endpoints {
    pub usage: String,
    pub release: String,
    pub system_one: String,
    pub notify: Option<String>,
    pub gateway: String,
    pub gateway_admin_token: Option<String>,
}

impl Endpoints {
    pub fn production() -> Self {
        let notify = std::env::var("WATCHDOG_NOTIFY_TOPIC")
            .ok()
            .filter(|topic| !topic.is_empty() && topic != DEFAULT_NOTIFY_TOPIC);
        Self {
            usage: USAGE_URL.to_owned(),
            release: RELEASE_URL.to_owned(),
            system_one: GATEWAY_DECISION_URL.to_owned(),
            notify,
            gateway: GATEWAY_BASE.to_owned(),
            gateway_admin_token: None,
        }
    }

    #[doc(hidden)]
    #[cfg(debug_assertions)]
    pub fn fixture(base: impl Into<String>) -> Self {
        let base = base.into();
        Self {
            usage: format!("{base}/usage"),
            release: format!("{base}/release"),
            system_one: format!("{base}/systemone"),
            notify: Some(format!("{base}/notify")),
            gateway: base,
            gateway_admin_token: Some("fixture-admin".to_owned()),
        }
    }
}

#[derive(Clone)]
pub struct Transport {
    client: Client,
    endpoints: Endpoints,
}

impl Transport {
    pub fn new(endpoints: Endpoints) -> Result<Self, RuntimeError> {
        Self::with_deadline(endpoints, NETWORK_DEADLINE)
    }

    fn with_deadline(endpoints: Endpoints, deadline: Duration) -> Result<Self, RuntimeError> {
        let client = Client::builder()
            // Cloudflare in front of the gateway blocks the default Python
            // user agent (HTTP 403, error 1010) and may treat unknown clients
            // the same way; name the supervisor explicitly.
            .user_agent("codex-remote-watchdog/1")
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(deadline)
            .build()
            .map_err(|_| RuntimeError::Transport)?;
        Ok(Self { client, endpoints })
    }

    pub fn production() -> Result<Self, RuntimeError> {
        Self::new(Endpoints::production())
    }

    pub(crate) fn set_gateway_admin_token(&mut self, token: Option<String>) {
        self.endpoints.gateway_admin_token = token;
    }

    pub async fn send(&self, request: NetworkRequest) -> Result<HttpReply, RuntimeError> {
        match request {
            NetworkRequest::Usage { access_token, .. } => self.usage(access_token).await,
            // Candidate identity requires the supervisor's exact Import grant.
            NetworkRequest::UsageCandidate { .. } => Err(RuntimeError::Denied),
            NetworkRequest::LatestStableRelease => self.get_plain(&self.endpoints.release).await,
            NetworkRequest::SystemOne { typed_request } => {
                self.system_one(typed_request.facts).await
            }
            NetworkRequest::Notify { request } => self.notify(request).await,
            NetworkRequest::GatewayRead { kind } => self.gateway(kind).await,
        }
    }

    async fn usage(&self, access_token: String) -> Result<HttpReply, RuntimeError> {
        let account_id = usage_account_id(&access_token);
        self.usage_with_account(access_token, account_id.as_deref())
            .await
    }

    pub(crate) async fn usage_with_account(
        &self,
        access_token: String,
        account_id: Option<&str>,
    ) -> Result<HttpReply, RuntimeError> {
        if access_token.is_empty() {
            return Err(RuntimeError::InvalidRequest);
        }
        let mut builder = self
            .client
            .get(&self.endpoints.usage)
            .header(ACCEPT, "application/json");
        let bearer = HeaderValue::from_str(&format!("Bearer {access_token}"))
            .map_err(|_| RuntimeError::InvalidRequest)?;
        builder = builder.header(AUTHORIZATION, bearer);
        if let Some(account_id) = account_id {
            let header =
                HeaderValue::from_str(account_id).map_err(|_| RuntimeError::InvalidRequest)?;
            builder = builder.header("chatgpt-account-id", header);
        }
        bounded(builder.send().await).await
    }

    async fn get_plain(&self, url: &str) -> Result<HttpReply, RuntimeError> {
        bounded(self.client.get(url).send().await).await
    }

    async fn system_one(&self, facts: RepairStateFacts) -> Result<HttpReply, RuntimeError> {
        let key = gateway_api_token(|name| std::env::var(name).ok())?;
        let authorization = HeaderValue::from_str(&format!("Bearer {key}"))
            .map_err(|_| RuntimeError::InvalidRequest)?;
        let body = system_one_body(&facts);
        let response = self
            .client
            .post(&self.endpoints.system_one)
            .header(AUTHORIZATION, authorization)
            .json(&body)
            .send()
            .await;
        bounded(response).await
    }

    async fn notify(
        &self,
        request: crate::notifications::NotifyRequest,
    ) -> Result<HttpReply, RuntimeError> {
        let topic = self
            .endpoints
            .notify
            .as_deref()
            .filter(|topic| !topic.is_empty() && *topic != DEFAULT_NOTIFY_TOPIC)
            .ok_or(RuntimeError::Denied)?;
        let title =
            HeaderValue::from_str(&request.title).map_err(|_| RuntimeError::InvalidRequest)?;
        let priority = HeaderValue::from_str(match request.priority {
            crate::notifications::NotifyPriority::Default => "default",
            crate::notifications::NotifyPriority::High => "high",
            crate::notifications::NotifyPriority::Urgent => "urgent",
        })
        .map_err(|_| RuntimeError::InvalidRequest)?;
        let tags = HeaderValue::from_str(&request.tags.join(","))
            .map_err(|_| RuntimeError::InvalidRequest)?;
        let response = self
            .client
            .post(topic)
            .header("title", title)
            .header("priority", priority)
            .header("tags", tags)
            .body(request.message)
            .send()
            .await;
        bounded(response).await
    }

    async fn gateway(&self, kind: GatewayReadKind) -> Result<HttpReply, RuntimeError> {
        let body_limit = NetworkRequest::GatewayRead { kind }.max_reply_body_bytes();
        let path = match kind {
            GatewayReadKind::Models | GatewayReadKind::AuthStatus => "/v1/models",
            GatewayReadKind::Health => "/health",
            GatewayReadKind::AdminIdentity => "/admin/providers/codex/overage-usage",
            GatewayReadKind::AdminCapacity => "/admin/providers/capacity",
            GatewayReadKind::UpstreamHealth => "/health/upstream",
        };
        let url = join_fixed(&self.endpoints.gateway, path)?;
        let mut builder = self.client.get(url).header(ACCEPT, "application/json");
        if !matches!(
            kind,
            GatewayReadKind::Models | GatewayReadKind::AuthStatus | GatewayReadKind::Health
        ) {
            let token = self
                .endpoints
                .gateway_admin_token
                .as_deref()
                .filter(|token| !token.is_empty())
                .ok_or(RuntimeError::Denied)?;
            let value = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| RuntimeError::InvalidRequest)?;
            builder = builder.header(AUTHORIZATION, value);
        }
        bounded_with_limit(builder.send().await, body_limit).await
    }
}

/// The gateway credential is the existing synced-dotfile client token. The
/// watchdog reads it from its own environment file and never writes it.
fn gateway_api_token(read: impl FnOnce(&str) -> Option<String>) -> Result<String, RuntimeError> {
    read("UOS_AI_TOKEN")
        .filter(|key| !key.is_empty())
        .ok_or(RuntimeError::MissingApiKey)
}

async fn bounded(
    response: Result<reqwest::Response, reqwest::Error>,
) -> Result<HttpReply, RuntimeError> {
    bounded_with_limit(response, MAX_NETWORK_BODY_BYTES).await
}

async fn bounded_with_limit(
    response: Result<reqwest::Response, reqwest::Error>,
    body_limit: usize,
) -> Result<HttpReply, RuntimeError> {
    let mut response = response.map_err(map_reqwest)?;
    let status = response.status().as_u16();
    let mut headers = BTreeMap::new();
    if let Some(value) = response.headers().get(LOCATION) {
        if let Ok(text) = value.to_str() {
            headers.insert(SafeHeader::Location, text.to_owned());
        }
    }
    if let Some(value) = response.headers().get(CONTENT_TYPE) {
        if let Ok(text) = value.to_str() {
            headers.insert(SafeHeader::ContentType, text.to_owned());
        }
    }
    let mut body = Vec::new();
    let mut truncated = false;
    while let Some(chunk) = response.chunk().await.map_err(map_reqwest)? {
        let remaining = body_limit.saturating_sub(body.len());
        if chunk.len() > remaining {
            body.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        body.extend_from_slice(&chunk);
    }
    Ok(HttpReply {
        status,
        body,
        headers,
        truncated,
    })
}

fn map_reqwest(error: reqwest::Error) -> RuntimeError {
    if error.is_timeout() {
        RuntimeError::Deadline
    } else if error.is_builder() || error.is_redirect() {
        RuntimeError::InvalidRequest
    } else {
        RuntimeError::Transport
    }
}

fn join_fixed(base: &str, path: &str) -> Result<Url, RuntimeError> {
    let mut url = Url::parse(base).map_err(|_| RuntimeError::InvalidRequest)?;
    if url.scheme() != "http" || url.host_str() != Some("127.0.0.1") {
        return Err(RuntimeError::InvalidRequest);
    }
    url.set_path(path);
    Ok(url)
}

fn usage_account_id(access_token: &str) -> Option<String> {
    let payload = access_token.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    let account = claims
        .get("https://api.openai.com/auth")
        .and_then(|auth| auth.get("chatgpt_account_id"))
        .and_then(|value| value.as_str())?;
    if account.is_empty() || account.bytes().any(|byte| byte.is_ascii_control()) {
        return None;
    }
    Some(account.to_owned())
}

pub fn system_one_body(facts: &RepairStateFacts) -> serde_json::Value {
    crate::router::build_request(facts)
}

#[allow(dead_code)]
fn status_is_success(status: u16) -> bool {
    StatusCode::from_u16(status).is_ok_and(|value| value.is_success())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn one_shot(response: &'static str) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0_u8; 16 * 1024];
            let read = stream.read(&mut request).await.unwrap();
            stream.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&request[..read]).into_owned()
        });
        (format!("http://{address}"), task)
    }

    #[test]
    fn gateway_token_is_the_only_credential_and_missing_key_is_distinct() {
        let read = |name: &str| match name {
            "UOS_AI_TOKEN" => Some("fixture-gateway".to_owned()),
            "OPENROUTER_API_KEY" => Some("fixture-obsolete".to_owned()),
            _ => None,
        };
        assert_eq!(gateway_api_token(read).unwrap(), "fixture-gateway");
        let obsolete_only =
            |name: &str| (name == "OPENROUTER_API_KEY").then(|| "fixture-obsolete".to_owned());
        assert_eq!(
            gateway_api_token(obsolete_only),
            Err(RuntimeError::MissingApiKey)
        );
        assert_eq!(
            gateway_api_token(|_| Some(String::new())),
            Err(RuntimeError::MissingApiKey)
        );
        assert_eq!(
            gateway_api_token(|_| None),
            Err(RuntimeError::MissingApiKey)
        );
        assert_ne!(RuntimeError::MissingApiKey, RuntimeError::Denied);
    }

    #[tokio::test]
    async fn usage_sends_only_the_bearer_and_derived_account_and_redacts_reply() {
        let (base, server) = one_shot(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 11\r\n\r\n{\"ok\":true}",
        )
        .await;
        let transport = Transport::new(Endpoints::fixture(base)).unwrap();
        // Header payload: {"https://api.openai.com/auth":{"chatgpt_account_id":"acct"}}
        let token = "e30.eyJodHRwczovL2FwaS5vcGVuYWkuY29tL2F1dGgiOnsiY2hhdGdwdF9hY2NvdW50X2lkIjoiYWNjdCJ9fQ.sig";
        let reply = transport
            .send(NetworkRequest::Usage {
                profile: crate::ProfileId::Primary,
                access_token: token.to_owned(),
                expected_sha256: "a".repeat(64),
            })
            .await
            .unwrap();
        assert_eq!(reply.status, 200);
        let request = server.await.unwrap();
        assert!(request.contains("authorization: Bearer "));
        assert!(request.contains("chatgpt-account-id: acct"));
        assert!(!format!("{reply:?}").contains("{\"ok\":true}"));
    }

    #[test]
    fn system_one_request_keeps_the_exact_typed_shape() {
        let facts = crate::router::RepairStateFacts {
            host: "vps".to_owned(),
            reason: "relay=errored".to_owned(),
            relay_status: Some("errored".to_owned()),
            daemon_credential_stale: None,
            app_server_version: None,
            codex_version: None,
            daemon_log_tail: Some("tail".to_owned()),
            pool_state: None,
            recovery_attempts: 2,
        };
        let body = system_one_body(&facts);
        assert_eq!(body["model"], "~liquid/d1-ultra-latest");
        assert!(body["state"].as_str().unwrap().contains("Host: vps"));
        assert!(body["state"]
            .as_str()
            .unwrap()
            .contains("daemon log tail: tail"));
        assert_eq!(
            body["questions"]["repair_action"]["type"],
            serde_json::Value::String("choice".to_owned())
        );
        assert!(body["questions"]["repair_action"]["criteria"]
            .get("needs_human")
            .is_some());
        assert!(!body.to_string().contains("refresh_token"));
    }

    #[tokio::test]
    async fn stalled_server_is_cancelled_at_the_request_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = stream.read(&mut request).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        let transport = Transport::with_deadline(
            Endpoints::fixture(format!("http://{address}")),
            Duration::from_millis(50),
        )
        .unwrap();
        assert!(matches!(
            transport.send(NetworkRequest::LatestStableRelease).await,
            Err(RuntimeError::Deadline)
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn redirects_are_returned_but_never_followed() {
        let (base, server) = one_shot(
            "HTTP/1.1 302 Found\r\nlocation: https://evil.invalid/\r\ncontent-length: 0\r\n\r\n",
        )
        .await;
        let transport = Transport::new(Endpoints::fixture(base)).unwrap();
        let reply = transport
            .send(NetworkRequest::LatestStableRelease)
            .await
            .unwrap();
        assert_eq!(reply.status, 302);
        assert_eq!(
            reply.headers.get(&SafeHeader::Location).map(String::as_str),
            Some("https://evil.invalid/")
        );
        server.await.unwrap();
    }

    async fn gateway_identity_route() -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0_u8; 16 * 1024];
            let read = stream.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..read]).into_owned();
            let retained =
                request.starts_with("GET /admin/providers/codex/overage-usage HTTP/1.1\r\n");
            let (status, body) = if retained {
                (
                    "200 OK",
                    r#"{"data":[{"slot":1,"account_id_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","account_cohort_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]}"#,
                )
            } else {
                ("404 Not Found", "{}")
            };
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            request
        });
        (format!("http://{address}"), task)
    }

    #[tokio::test]
    async fn admin_identity_uses_the_retained_overage_usage_endpoint() {
        let (base, server) = gateway_identity_route().await;
        let transport = Transport::new(Endpoints::fixture(base)).unwrap();
        let reply = transport
            .send(NetworkRequest::GatewayRead {
                kind: GatewayReadKind::AdminIdentity,
            })
            .await
            .unwrap();
        assert_eq!(reply.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["data"][0]["slot"], 1);
        let request = server.await.unwrap();
        assert!(request.starts_with("GET /admin/providers/codex/overage-usage HTTP/1.1\r\n"));
        assert!(request.contains("authorization: Bearer fixture-admin"));
        assert!(!request.starts_with("GET /admin/identity "));
    }

    #[tokio::test]
    async fn admin_identity_without_admin_token_is_denied() {
        let mut endpoints = Endpoints::fixture("http://127.0.0.1:1");
        endpoints.gateway_admin_token = None;
        let transport = Transport::new(endpoints).unwrap();
        assert_eq!(
            transport
                .send(NetworkRequest::GatewayRead {
                    kind: GatewayReadKind::AdminIdentity,
                })
                .await,
            Err(RuntimeError::Denied)
        );
    }

    #[tokio::test]
    async fn admin_identity_non_200_is_returned_without_following() {
        let (base, server) =
            one_shot("HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n").await;
        let transport = Transport::new(Endpoints::fixture(base)).unwrap();
        let reply = transport
            .send(NetworkRequest::GatewayRead {
                kind: GatewayReadKind::AdminIdentity,
            })
            .await
            .unwrap();
        assert_eq!(reply.status, 503);
        let request = server.await.unwrap();
        assert!(request.starts_with("GET /admin/providers/codex/overage-usage HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn notification_default_topic_is_never_used() {
        let endpoints = Endpoints {
            notify: Some(DEFAULT_NOTIFY_TOPIC.to_owned()),
            ..Endpoints::production()
        };
        let transport = Transport::new(endpoints).unwrap();
        assert!(matches!(
            transport
                .notify(crate::notifications::NotifyRequest {
                    issue_key: "x".to_owned(),
                    title: "t".to_owned(),
                    message: "m".to_owned(),
                    priority: crate::notifications::NotifyPriority::High,
                    tags: vec!["warning".to_owned()],
                })
                .await,
            Err(RuntimeError::Denied)
        ));
    }

    async fn sized_gateway_reply(
        kind: GatewayReadKind,
        size: usize,
        chunked: bool,
    ) -> (HttpReply, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 4096];
            let read = stream.read(&mut request).await.unwrap();
            let framing = if chunked {
                "transfer-encoding: chunked\r\n".to_owned()
            } else {
                format!("content-length: {size}\r\n")
            };
            let header = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n{framing}connection: close\r\n\r\n");
            stream.write_all(header.as_bytes()).await.unwrap();
            if chunked {
                stream
                    .write_all(format!("{size:x}\r\n").as_bytes())
                    .await
                    .unwrap();
            }
            let body = vec![b' '; size];
            if let Err(error) = stream.write_all(&body).await {
                assert!(matches!(
                    error.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                ));
            } else if chunked {
                let _ = stream.write_all(b"\r\n0\r\n\r\n").await;
            }
            String::from_utf8_lossy(&request[..read]).into_owned()
        });
        let transport = Transport::new(Endpoints::fixture(format!("http://{address}"))).unwrap();
        let reply = transport.send(NetworkRequest::GatewayRead { kind }).await;
        let request = match tokio::time::timeout(Duration::from_secs(5), &mut server).await {
            Ok(result) => result.unwrap(),
            Err(_) => {
                server.abort();
                let _ = server.await;
                panic!("sized gateway fixture did not settle");
            }
        };
        let rebound = TcpListener::bind(address)
            .await
            .expect("sized gateway listener released");
        drop(rebound);
        (reply.unwrap(), request)
    }

    #[tokio::test]
    async fn admin_capacity_accepts_exact_budget_and_truncates_one_extra_byte() {
        use crate::runtime::MAX_ADMIN_CAPACITY_BODY_BYTES;
        for chunked in [false, true] {
            for extra in [0, 1] {
                let (reply, request) = sized_gateway_reply(
                    GatewayReadKind::AdminCapacity,
                    MAX_ADMIN_CAPACITY_BODY_BYTES + extra,
                    chunked,
                )
                .await;
                assert_eq!(reply.status, 200);
                assert_eq!(reply.body.len(), MAX_ADMIN_CAPACITY_BODY_BYTES);
                assert_eq!(reply.truncated, extra != 0);
                assert!(request.starts_with("GET /admin/providers/capacity HTTP/1.1\r\n"));
                assert!(request
                    .to_ascii_lowercase()
                    .contains("authorization: bearer fixture-admin"));
                eprintln!("capacity_transport boundary=2097152 extra={extra} chunked={chunked} truncated={}", reply.truncated);
            }
        }
    }

    #[tokio::test]
    async fn other_gateway_reads_keep_the_exact_ordinary_body_limit() {
        for kind in [
            GatewayReadKind::Models,
            GatewayReadKind::AuthStatus,
            GatewayReadKind::AdminIdentity,
            GatewayReadKind::UpstreamHealth,
        ] {
            for extra in [0, 1] {
                let (reply, _) =
                    sized_gateway_reply(kind, MAX_NETWORK_BODY_BYTES + extra, false).await;
                assert_eq!(reply.body.len(), MAX_NETWORK_BODY_BYTES);
                assert_eq!(reply.truncated, extra != 0);
            }
        }
    }
}
