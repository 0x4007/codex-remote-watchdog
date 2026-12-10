//! Strict credential identity, access-only projection, and usage evidence.
//!
//! JWT payloads are decoded locally. No token is refreshed, copied into a
//! refresh-capable store, or emitted by Debug/error output.

use super::{
    account_hash, sha256_hex, user_hash, AccessEnvelope, AuthMode, ExternalAuth, ACCESS_SHARING,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::fmt;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialMode {
    Chatgpt,
    ChatgptAuthTokens,
}

impl CredentialMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chatgpt => "chatgpt",
            Self::ChatgptAuthTokens => "chatgptAuthTokens",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CredentialIdentity {
    pub mode: CredentialMode,
    pub access: String,
    pub account: String,
    pub user: String,
    pub expires_ms: i64,
    pub plan: Option<String>,
}

impl fmt::Debug for CredentialIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialIdentity")
            .field("mode", &self.mode)
            .field("access", &"<redacted>")
            .field("account", &"<redacted>")
            .field("user", &"<redacted>")
            .field("expires_ms", &self.expires_ms)
            .field("plan", &self.plan)
            .finish()
    }
}

pub fn credential_tokens(bytes: &[u8]) -> (Option<String>, Option<String>) {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return (None, None);
    };
    let tokens = value.get("tokens").and_then(Value::as_object);
    let account = tokens
        .and_then(|tokens| tokens.get("account_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let access = tokens
        .and_then(|tokens| tokens.get("access_token"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    (account, access)
}

pub fn account_id_of(bytes: &[u8]) -> Option<String> {
    credential_tokens(bytes).0
}

pub fn has_refresh_token(bytes: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    value
        .get("tokens")
        .and_then(Value::as_object)
        .and_then(|tokens| tokens.get("refresh_token"))
        .and_then(Value::as_str)
        .is_some_and(|token| !token.is_empty())
}

pub fn parse_rfc3339_ms(value: &str) -> Option<i64> {
    let parsed = OffsetDateTime::parse(value, &Rfc3339).ok()?;
    let millis = parsed.unix_timestamp().checked_mul(1_000)?;
    millis.checked_add(i64::from(parsed.millisecond()))
}

pub fn last_refresh_ms_of(bytes: &[u8]) -> Option<i64> {
    let value = serde_json::from_slice::<Value>(bytes).ok()?;
    value
        .get("last_refresh")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_ms)
}

#[derive(Deserialize)]
struct JwtClaims {
    exp: Option<f64>,
    #[serde(rename = "https://api.openai.com/auth")]
    auth: Option<Map<String, Value>>,
}

fn decode_jwt_payload(access: &str) -> Option<JwtClaims> {
    let mut parts = access.split('.');
    let _header = parts.next()?;
    let payload = parts.next()?;
    let _signature = parts.next()?;
    if parts.next().is_some() || payload.is_empty() {
        return None;
    }
    let normalized = payload.trim_end_matches('=');
    let bytes = URL_SAFE_NO_PAD.decode(normalized).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn access_identity(bytes: &[u8]) -> Option<CredentialIdentity> {
    let value = serde_json::from_slice::<Value>(bytes).ok()?;
    let tokens = value.get("tokens")?.as_object()?;
    let access = tokens.get("access_token")?.as_str()?;
    let account = tokens.get("account_id")?.as_str()?;
    if access.is_empty() || account.is_empty() {
        return None;
    }
    let claims = decode_jwt_payload(access)?;
    let identity = claims.auth.as_ref()?;
    let user = identity.get("chatgpt_user_id")?.as_str()?;
    if user.is_empty() || identity.get("chatgpt_account_id")?.as_str()? != account {
        return None;
    }
    let exp = claims.exp?;
    if !exp.is_finite() || exp <= 0.0 {
        return None;
    }
    let expires_ms = (exp * 1_000.0) as i64;
    if expires_ms <= 0 {
        return None;
    }
    let mode = match value.get("auth_mode").and_then(Value::as_str) {
        None | Some("chatgpt") => CredentialMode::Chatgpt,
        Some("chatgptAuthTokens") => CredentialMode::ChatgptAuthTokens,
        Some(_) => return None,
    };
    let plan = identity
        .get("chatgpt_plan_type")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some(CredentialIdentity {
        mode,
        access: access.to_owned(),
        account: account.to_owned(),
        user: user.to_owned(),
        expires_ms,
        plan,
    })
}

/// Exact access-only auth validation. Missing and extra keys are distinct
/// failures; no donor refresh or ID secret can survive this parser.
pub fn external_auth_from_bytes(bytes: &[u8], now_ms: i64) -> Option<ExternalAuth> {
    let raw = serde_json::from_slice::<Value>(bytes).ok()?;
    // `last_refresh` is absent or a valid RFC3339 string; an explicit null is
    // not the same shape and must not collapse into the absent case.
    if raw.get("last_refresh").is_some_and(Value::is_null) {
        return None;
    }
    let auth: ExternalAuth = serde_json::from_value(raw).ok()?;
    if !auth.has_safe_shape() {
        return None;
    }
    if let Some(last_refresh) = auth.last_refresh.as_deref() {
        parse_rfc3339_ms(last_refresh)?;
    }
    let identity = access_identity(bytes)?;
    if identity.mode != CredentialMode::ChatgptAuthTokens
        || identity.expires_ms <= now_ms
        || identity.access != auth.tokens.access_token
        || identity.account != auth.tokens.account_id
    {
        return None;
    }
    Some(auth)
}

pub fn auth_bytes(auth: &ExternalAuth) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(auth)
}

pub fn project_access(bytes: &[u8], now_ms: i64) -> Option<ExternalAuth> {
    let identity = access_identity(bytes)?;
    if identity.mode != CredentialMode::Chatgpt
        || identity.expires_ms <= now_ms
        || !has_refresh_token(bytes)
    {
        return None;
    }
    let original = serde_json::from_slice::<Value>(bytes).ok()?;
    let last_refresh = original
        .get("last_refresh")
        .and_then(Value::as_str)
        .filter(|value| parse_rfc3339_ms(value).is_some())
        .map(str::to_owned);
    Some(ExternalAuth {
        auth_mode: AuthMode::ChatgptAuthTokens,
        openai_api_key: Value::Null,
        tokens: super::ExternalTokens {
            id_token: identity.access.clone(),
            access_token: identity.access,
            refresh_token: String::new(),
            account_id: identity.account,
            extra: Default::default(),
        },
        last_refresh,
        extra: Default::default(),
    })
}

pub fn valid_access_envelope(envelope: &AccessEnvelope, now_ms: i64) -> bool {
    if envelope.sharing != ACCESS_SHARING || envelope.auth.is_none() {
        return false;
    }
    let auth = envelope.auth.as_ref().expect("checked above");
    let Ok(bytes) = auth_bytes(auth) else {
        return false;
    };
    let Some(identity) = access_identity(&bytes) else {
        return false;
    };
    let Some(_) = external_auth_from_bytes(&bytes, now_ms) else {
        return false;
    };
    envelope.binding.leaf_sha256 == sha256_hex(&bytes)
        && envelope.binding.account_id_hash == account_hash(&identity.account)
        && envelope.binding.user_id_hash == user_hash(&identity.user)
}

pub fn classify_usage_status(status: u16) -> crate::protocol::ValidationClass {
    match status {
        200 => crate::protocol::ValidationClass::Valid,
        401 => crate::protocol::ValidationClass::Invalid,
        _ => crate::protocol::ValidationClass::Unknown,
    }
}

pub fn usage_payload_looks_valid(value: &Value) -> bool {
    let Some(body) = value.as_object() else {
        return false;
    };
    body.get("plan_type")
        .and_then(Value::as_str)
        .is_some_and(|plan| !plan.is_empty())
        && body.get("rate_limit").and_then(Value::as_object).is_some()
}

pub fn parse_version_token(text: &str) -> Option<String> {
    for (offset, character) in text.char_indices() {
        if !character.is_ascii_digit() {
            continue;
        }
        let tail = &text[offset..];
        let end = tail
            .char_indices()
            .find(|(_, ch)| !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '+')))
            .map(|(index, _)| index)
            .unwrap_or(tail.len());
        let candidate = &tail[..end];
        let core = candidate.split(['-', '+']).next().unwrap_or(candidate);
        let segments: Vec<_> = core.split('.').collect();
        if segments.len() == 3
            && segments
                .iter()
                .all(|segment| !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit()))
        {
            return Some(candidate.to_owned());
        }
    }
    None
}
