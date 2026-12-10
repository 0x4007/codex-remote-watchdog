//! Host-local credential policy and access-only envelope compatibility.
//!
//! Full JWT/leaf/account validation and atomic credential promotion are future
//! credential-module work. This phase freezes the policy vocabulary and the
//! strict wire shape needed to keep stale full-credential callers refused.

use crate::host::ProfileId;
use crate::verb::Verb;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fmt;

pub const AUTH_POLICY: &str = "host-local";
pub const ACCESS_SHARING: &str = "access-only-v1";
pub const ACCESS_RENEW_MARGIN_MS: i64 = 15 * 60_000;
pub const MAX_ACCESS_REQUEST_BYTES: usize = 256 * 1024;
pub const LEGACY_CREDENTIAL_REFUSAL: &str =
    "host-local authentication policy: credential transfer and adoption are disabled";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessOwnerHost {
    Vps,
    Mac,
    Pi,
}

impl fmt::Display for AccessOwnerHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Vps => "vps",
            Self::Mac => "mac",
            Self::Pi => "pi",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SharedProfile {
    Primary,
}

impl SharedProfile {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "primary" => Some(Self::Primary),
            _ => None,
        }
    }
}

pub fn shared_profile(profile: ProfileId) -> Option<SharedProfile> {
    match profile {
        ProfileId::Primary => Some(SharedProfile::Primary),
        ProfileId::Pavlovcik => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessBinding {
    pub owner_host: AccessOwnerHost,
    pub owner_profile: SharedProfile,
    pub source_sha256: String,
    pub leaf_sha256: String,
    pub account_id_hash: String,
    pub user_id_hash: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl AccessBinding {
    pub fn has_valid_shape(&self) -> bool {
        is_lower_hex(&self.source_sha256, 64)
            && is_lower_hex(&self.leaf_sha256, 64)
            && is_lower_hex(&self.account_id_hash, 16)
            && is_lower_hex(&self.user_id_hash, 16)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccessOperation {
    Export,
    Import,
    Adopt,
    GatewayPoolRepair,
}

impl AccessOperation {
    pub const fn from_verb(verb: Verb) -> Option<Self> {
        match verb {
            Verb::Export => Some(Self::Export),
            Verb::Import => Some(Self::Import),
            Verb::Adopt => Some(Self::Adopt),
            Verb::GatewayPoolRepair => Some(Self::GatewayPoolRepair),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthMode {
    #[serde(rename = "chatgptAuthTokens")]
    ChatgptAuthTokens,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalTokens {
    pub id_token: String,
    pub access_token: String,
    pub refresh_token: String,
    pub account_id: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalAuth {
    pub auth_mode: AuthMode,
    /// The deployed projection always carries this key with a JSON null value.
    /// The field is required so a missing key fails deserialization rather than
    /// being confused with an explicit null.
    #[serde(rename = "OPENAI_API_KEY")]
    pub openai_api_key: Value,
    pub tokens: ExternalTokens,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_refresh: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl ExternalTokens {
    fn redacted_debug(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalTokens")
            .field("id_token", &"<redacted>")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("account_id", &"<redacted>")
            .field("extra_fields", &self.extra.len())
            .finish()
    }
}

impl fmt::Debug for ExternalTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.redacted_debug(f)
    }
}

impl fmt::Debug for ExternalAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalAuth")
            .field("auth_mode", &self.auth_mode)
            .field("OPENAI_API_KEY", &"<redacted>")
            .field("tokens", &self.tokens)
            .field("last_refresh", &self.last_refresh)
            .field("extra_fields", &self.extra.len())
            .finish()
    }
}

impl fmt::Debug for AccessEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessEnvelope")
            .field("binding", &self.binding)
            .field("sharing", &self.sharing)
            .field("op", &self.op)
            .field("auth", &self.auth)
            .field("handover", &self.handover)
            .finish()
    }
}

impl ExternalAuth {
    /// Structural safety only. JWT identity/expiry and leaf/source hashes must be
    /// verified by the future credential module before any write or infallible
    /// claim. This function must never be treated as proof that access works.
    pub fn has_safe_shape(&self) -> bool {
        self.auth_mode == AuthMode::ChatgptAuthTokens
            && self.openai_api_key == Value::Null
            && self.extra.is_empty()
            && self.tokens.extra.is_empty()
            && !self.tokens.access_token.is_empty()
            && self.tokens.id_token == self.tokens.access_token
            && self.tokens.refresh_token.is_empty()
            && !self.tokens.account_id.is_empty()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessEnvelope {
    #[serde(flatten)]
    pub binding: AccessBinding,
    pub sharing: String,
    pub op: AccessOperation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<ExternalAuth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handover: Option<OwnerHandover>,
}

impl AccessEnvelope {
    pub fn has_valid_shape(&self, expected: AccessOperation) -> bool {
        self.sharing == ACCESS_SHARING
            && self.op == expected
            && self.binding.has_valid_shape()
            && (expected == AccessOperation::Import || self.handover.is_none())
            && self
                .handover
                .as_ref()
                .is_none_or(OwnerHandover::has_valid_shape)
            && (!matches!(expected, AccessOperation::Import | AccessOperation::Adopt)
                || self.auth.as_ref().is_some_and(ExternalAuth::has_safe_shape))
    }
}

/// A one-way owner replacement authorized by the controller's observed
/// destination generation. The previous generation hash is the CAS witness.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnerHandover {
    pub previous_owner_host: AccessOwnerHost,
    pub previous_owner_profile: SharedProfile,
    pub previous_sha256: String,
}

impl OwnerHandover {
    pub fn has_valid_shape(&self) -> bool {
        is_lower_hex(&self.previous_sha256, 64)
    }
}

impl fmt::Debug for OwnerHandover {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnerHandover")
            .field("previous_owner_host", &self.previous_owner_host)
            .field("previous_owner_profile", &self.previous_owner_profile)
            .field("previous_sha256", &self.previous_sha256)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AccessError {
    #[error("access request is oversized")]
    Oversized,
    #[error("access request is not JSON")]
    Json(#[from] serde_json::Error),
    #[error("access request shape is invalid")]
    InvalidShape,
}

pub fn parse_access_only_request(
    bytes: &[u8],
    expected: AccessOperation,
) -> Result<AccessEnvelope, AccessError> {
    if bytes.is_empty() || bytes.len() > MAX_ACCESS_REQUEST_BYTES {
        return Err(AccessError::Oversized);
    }
    let envelope: AccessEnvelope = serde_json::from_slice(bytes)?;
    if !envelope.has_valid_shape(expected) {
        return Err(AccessError::InvalidShape);
    }
    Ok(envelope)
}

/// The one active exception to host-local blocking is a validated access-only
/// envelope. A legacy token payload remains refused and is never inspected as
/// credential material here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialDispatch {
    LegacyAllowed,
    AccessOnly(AccessEnvelope),
    Refused { detail: &'static str },
}

pub fn credential_mutation_blocked(verb: Verb) -> bool {
    AUTH_POLICY == "host-local" && AccessOperation::from_verb(verb).is_some()
}

pub fn classify_credential_request(verb: Verb, stdin: Option<&[u8]>) -> CredentialDispatch {
    let Some(expected) = AccessOperation::from_verb(verb) else {
        return CredentialDispatch::LegacyAllowed;
    };
    if !credential_mutation_blocked(verb) {
        return CredentialDispatch::LegacyAllowed;
    }
    match stdin.and_then(|bytes| parse_access_only_request(bytes, expected).ok()) {
        Some(envelope) => CredentialDispatch::AccessOnly(envelope),
        None => CredentialDispatch::Refused {
            detail: LEGACY_CREDENTIAL_REFUSAL,
        },
    }
}

pub fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    let digest = Sha256::digest(bytes.as_ref());
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn account_hash(account_id: &str) -> String {
    sha256_hex(account_id.as_bytes())[..16].to_owned()
}

pub fn user_hash(user_id: &str) -> String {
    sha256_hex(user_id.as_bytes())[..16].to_owned()
}

pub fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

mod access;
mod inspect;
mod jwt;
mod promote;

pub use access::{
    adopt_shared_access, export_shared_access, import_shared_access, migration_idle,
    validate_credential_with_runtime, AdoptResult, ImportResult, SharedAccessError,
    SharedAccessResult,
};
pub use inspect::{
    auth_mode_of, file_mtime_ms, inspect_access_binding, inspect_profile, read_access_binding,
    read_regular_bytes, read_regular_optional, write_access_binding, ProfileSummary,
};
pub use jwt::{
    access_identity, account_id_of, auth_bytes, classify_usage_status, credential_tokens,
    external_auth_from_bytes, has_refresh_token, last_refresh_ms_of, parse_rfc3339_ms,
    parse_version_token, project_access, usage_payload_looks_valid, valid_access_envelope,
    CredentialIdentity, CredentialMode,
};
pub use promote::{promote_bytes, PromoteCode, PromoteResult};

/// Unknown timestamps never prove a daemon is stale.
pub fn credential_is_stale(
    daemon_started_ms: Option<i64>,
    credential_mtime_ms: Option<i64>,
) -> bool {
    match (daemon_started_ms, credential_mtime_ms) {
        (Some(started), Some(written)) => started < written,
        _ => false,
    }
}

/// Controller policy gate for a remote helper operation. A host-local policy
/// blocks legacy credential transfer, validates the one typed access-only
/// exception, and refuses recovery against an unknown remote policy.
pub fn helper_policy_blocks(
    verb: Verb,
    credential_policy: Option<&str>,
    stdin: Option<&[u8]>,
) -> bool {
    (credential_mutation_blocked(verb)
        && !matches!(
            classify_credential_request(verb, stdin),
            CredentialDispatch::AccessOnly(_)
        ))
        || (AUTH_POLICY == "host-local"
            && verb == Verb::Recover
            && credential_policy != Some(AUTH_POLICY))
}
