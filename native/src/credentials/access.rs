//! Active access-only sharing operations.
//!
//! A refresh-capable native store stays host-local. Export projects one live
//! access leaf, import preserves every proven independent native chain except an
//! explicit controller handover with the destination generation as its CAS
//! witness, and adopt asks the destination daemon to acknowledge the external
//! login before reporting success.

use super::inspect::{
    file_sha256_or_none, inspect_access_binding, read_config_text, read_regular_bytes,
    read_regular_optional, write_access_binding,
};
use super::jwt::{
    access_identity, auth_bytes, classify_usage_status, external_auth_from_bytes, project_access,
    usage_payload_looks_valid, valid_access_envelope, CredentialMode,
};
use super::{
    sha256_hex, shared_profile, AccessEnvelope, AccessOperation, AccessOwnerHost, PromoteResult,
};
use crate::host::{profile_config, profile_path, ProfileId};
use crate::protocol::ValidationClass;
use crate::rpc::ClientInfo;
use crate::runtime::{HttpReply, NetworkRequest, RuntimeError, RuntimePort};
use serde::Serialize;
use serde_json::{json, Value};
use std::io;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SharedAccessError {
    #[error("{0}")]
    Detail(&'static str),
    #[error("access runtime failed")]
    Runtime(#[from] RuntimeError),
    #[error("access storage failed")]
    Io(#[from] io::Error),
    #[error("access protocol failed")]
    Protocol,
}

pub type SharedAccessResult<T> = Result<T, SharedAccessError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    pub op: String,
    pub ok: bool,
    pub profile: ProfileId,
    pub result: PromoteResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sharing: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdoptResult {
    pub op: String,
    pub ok: bool,
    pub profile: ProfileId,
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_authenticated_read: Option<bool>,
}

fn detail(value: &'static str) -> SharedAccessError {
    SharedAccessError::Detail(value)
}

fn same_real_path(left: &Path, right: &Path) -> bool {
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn config_file_backend_is_file(home: &Path, profile: ProfileId) -> bool {
    let Ok(text) = read_config_text(home, profile) else {
        return false;
    };
    let Ok(document) = text.parse::<toml_edit::DocumentMut>() else {
        return false;
    };
    document
        .get("cli_auth_credentials_store")
        .and_then(toml_edit::Item::as_str)
        == Some("file")
}

pub async fn validate_credential_with_runtime<R: RuntimePort>(
    bytes: &[u8],
    profile: ProfileId,
    runtime: &mut R,
) -> crate::protocol::UsageValidation {
    let (account, access) = super::credential_tokens(bytes);
    if account.is_none() {
        return crate::protocol::UsageValidation {
            profile,
            class: ValidationClass::Invalid,
            http_status: None,
            detail: Some("credential store has no account id".to_owned()),
            extra: Default::default(),
        };
    }
    let Some(access_token) = access else {
        return crate::protocol::UsageValidation {
            profile,
            class: ValidationClass::Unknown,
            http_status: None,
            detail: Some("no access token to validate".to_owned()),
            extra: Default::default(),
        };
    };
    let reply = match runtime
        .network(NetworkRequest::Usage {
            profile,
            access_token,
            expected_sha256: sha256_hex(bytes),
        })
        .await
    {
        Ok(reply) => reply,
        Err(RuntimeError::Deadline) => {
            return unknown_usage(profile, None, "usage validation timed out")
        }
        Err(RuntimeError::Truncated) => {
            return unknown_usage(profile, None, "usage response was truncated")
        }
        Err(_) => return unknown_usage(profile, None, "usage validation was inconclusive"),
    };
    classify_usage_reply(profile, reply)
}

fn unknown_usage(
    profile: ProfileId,
    status: Option<u16>,
    detail: &str,
) -> crate::protocol::UsageValidation {
    crate::protocol::UsageValidation {
        profile,
        class: ValidationClass::Unknown,
        http_status: status,
        detail: Some(detail.to_owned()),
        extra: Default::default(),
    }
}

fn classify_usage_reply(profile: ProfileId, reply: HttpReply) -> crate::protocol::UsageValidation {
    let class = classify_usage_status(reply.status);
    if reply.status != 200 {
        let detail = if (300..400).contains(&reply.status) {
            Some("redirect refused; credentials never follow a redirect".to_owned())
        } else {
            Some("deferred classification".to_owned())
        };
        return crate::protocol::UsageValidation {
            profile,
            class,
            http_status: Some(reply.status),
            detail,
            extra: Default::default(),
        };
    }
    if reply.truncated {
        return unknown_usage(profile, Some(200), "usage 200 body missing or oversized");
    }
    let Ok(value) = serde_json::from_slice::<Value>(&reply.body) else {
        return unknown_usage(profile, Some(200), "usage 200 body is not JSON");
    };
    if !usage_payload_looks_valid(&value) {
        return unknown_usage(
            profile,
            Some(200),
            "usage 200 body lacks plan_type/rate_limit",
        );
    }
    crate::protocol::UsageValidation {
        profile,
        class: ValidationClass::Valid,
        http_status: Some(200),
        detail: None,
        extra: Default::default(),
    }
}

pub async fn migration_idle<R: RuntimePort>(
    home: &Path,
    profile: ProfileId,
    identity_known: bool,
    runtime: &mut R,
) -> SharedAccessResult<()> {
    if !runtime.socket_state(profile).await? {
        return Ok(());
    }
    if !identity_known {
        return Err(detail("running destination identity is unproven"));
    }
    let mut session = runtime.rpc(profile).await?;
    let init = session
        .initialize(ClientInfo {
            name: "codex-watchdog-migration".to_owned(),
            version: "1.0.0".to_owned(),
            title: None,
        })
        .await
        .map_err(|_| SharedAccessError::Protocol)?;
    let expected = home.join(profile_config(profile).config_home);
    let Some(served) = init.codex_home.as_deref() else {
        return Err(detail("migration daemon home is unproven"));
    };
    if !same_real_path(Path::new(served), &expected) {
        return Err(detail("migration daemon home is unproven"));
    }
    let threads = session
        .request("thread/list", json!({}))
        .await
        .map_err(|_| SharedAccessError::Protocol)?;
    let data = threads.get("data").and_then(Value::as_array);
    let Some(data) = data else {
        return Err(detail(
            "managed consumer migration requires a proven idle daemon",
        ));
    };
    if data.iter().any(|entry| {
        entry
            .get("status")
            .and_then(Value::as_object)
            .and_then(|status| status.get("type"))
            .and_then(Value::as_str)
            == Some("active")
    }) {
        return Err(detail(
            "managed consumer migration requires a proven idle daemon",
        ));
    }
    session.close().await;
    Ok(())
}

pub async fn export_shared_access<R: RuntimePort>(
    home: &Path,
    profile: ProfileId,
    request: &AccessEnvelope,
    runtime: &mut R,
    now_ms: i64,
) -> SharedAccessResult<Vec<u8>> {
    if shared_profile(profile) != Some(request.binding.owner_profile) {
        return Err(detail("owner profile differs"));
    }
    let path = profile_path(home, profile);
    let source =
        read_regular_bytes(&path).map_err(|_| detail("credential is not a regular file"))?;
    if sha256_hex(&source) != request.binding.source_sha256 {
        return Err(detail("source generation changed"));
    }
    let auth = project_access(&source, now_ms)
        .ok_or_else(|| detail("source identity or generation unproven"))?;
    let auth_bytes = auth_bytes(&auth).map_err(|_| SharedAccessError::Protocol)?;
    let mut import_request = request.clone();
    import_request.op = AccessOperation::Import;
    import_request.auth = Some(auth);
    if !valid_access_envelope(&import_request, now_ms) {
        return Err(detail("source identity or generation unproven"));
    }
    if validate_credential_with_runtime(&source, profile, runtime)
        .await
        .class
        != ValidationClass::Valid
    {
        return Err(detail("source access is not proven valid"));
    }
    if file_sha256_or_none(&path).as_deref() != Some(request.binding.source_sha256.as_str()) {
        return Err(detail("source changed during validation"));
    }
    let _ = auth_bytes;
    serde_json::to_vec(&import_request).map_err(|_| SharedAccessError::Protocol)
}

pub async fn import_shared_access<R: RuntimePort>(
    home: &Path,
    target: crate::host::ExecutionTarget,
    profile: ProfileId,
    expected_sha: Option<&str>,
    expected_account_hash: &str,
    envelope: &AccessEnvelope,
    runtime: &mut R,
    now_ms: i64,
) -> SharedAccessResult<ImportResult> {
    if shared_profile(profile) != Some(envelope.binding.owner_profile)
        || expected_account_hash != envelope.binding.account_id_hash
        || !valid_access_envelope(envelope, now_ms)
        || envelope.op != AccessOperation::Import
    {
        return Err(detail("access-only identity or generation mismatch"));
    }
    if !config_file_backend_is_file(home, profile) {
        return Err(detail("native file credential backend is unproven"));
    }
    let path = profile_path(home, profile);
    let current = match read_regular_optional(&path) {
        Ok(value) => value,
        Err(_) => return Err(detail("destination credential is not a regular file")),
    };
    if let Some(current) = current.as_deref() {
        let identity = access_identity(current)
            .ok_or_else(|| detail("destination identity is unknown or differs"))?;
        let Some(current_account) = super::account_id_of(current) else {
            return Err(detail("destination identity is unknown or differs"));
        };
        if super::account_hash(&current_account) != envelope.binding.account_id_hash
            || super::user_hash(&identity.user) != envelope.binding.user_id_hash
        {
            return Err(detail("destination identity is unknown or differs"));
        }
        if identity.mode == CredentialMode::Chatgpt {
            // A managed chain is only demoted by an explicit controller handover
            // that names this destination's exact previous generation. The
            // projected leaf has no refresh or ID token, so the working donor
            // remains the single refresh owner after the promotion.
            let Some(handover) = envelope.handover.as_ref() else {
                return Err(detail("independent managed destination preserved"));
            };
            if handover.previous_owner_host != owner_host_of_target(target)
                || handover.previous_owner_profile != envelope.binding.owner_profile
                || handover.previous_sha256 != sha256_hex(current)
                || envelope.binding.owner_host == handover.previous_owner_host
            {
                return Err(detail("owner handover precondition failed"));
            }
        } else {
            let previous = inspect_access_binding(home, profile, current)
                .ok_or_else(|| detail("external destination owner is unproven or differs"))?;
            let same_owner = previous.owner_host == envelope.binding.owner_host
                && previous.owner_profile == envelope.binding.owner_profile;
            let handed_over = envelope.handover.as_ref().is_some_and(|handover| {
                !same_owner
                    && handover.previous_owner_host == previous.owner_host
                    && handover.previous_owner_profile == previous.owner_profile
                    && handover.previous_sha256 == sha256_hex(current)
            });
            if !same_owner && !handed_over {
                return Err(detail("external destination owner is unproven or differs"));
            }
        }
    } else {
        migration_idle(home, profile, false, runtime).await?;
    }
    let auth = envelope
        .auth
        .as_ref()
        .ok_or_else(|| detail("access-only identity or generation mismatch"))?;
    let bytes = auth_bytes(auth).map_err(|_| SharedAccessError::Protocol)?;
    let validation = match runtime
        .network(NetworkRequest::UsageCandidate {
            profile,
            envelope: envelope.clone(),
        })
        .await
    {
        Ok(reply) => classify_usage_reply(profile, reply),
        Err(_) => unknown_usage(profile, None, "candidate usage validation was inconclusive"),
    };
    if validation.class != ValidationClass::Valid {
        return Err(detail("leaf access is not proven valid"));
    }
    write_access_binding(home, profile, &envelope.binding, true)?;
    let result = super::promote_bytes(
        &crate::host::state_root(home),
        profile,
        &path,
        expected_sha,
        &envelope.binding.account_id_hash,
        &bytes,
    );
    if result.code != super::PromoteCode::Promoted {
        return Ok(ImportResult {
            op: "import".to_owned(),
            ok: false,
            profile,
            result,
            sharing: None,
        });
    }
    write_access_binding(home, profile, &envelope.binding, false)?;
    if file_sha256_or_none(&path).as_deref() != Some(envelope.binding.leaf_sha256.as_str()) {
        return Err(detail("consumer changed after import"));
    }
    Ok(ImportResult {
        op: "import".to_owned(),
        ok: true,
        profile,
        result,
        sharing: Some(super::ACCESS_SHARING.to_owned()),
    })
}

fn owner_host_of_target(target: crate::host::ExecutionTarget) -> AccessOwnerHost {
    match target {
        crate::host::ExecutionTarget::Remote(crate::host::HostId::Vps) => AccessOwnerHost::Vps,
        crate::host::ExecutionTarget::Remote(crate::host::HostId::Mac) => AccessOwnerHost::Mac,
        crate::host::ExecutionTarget::LocalPi => AccessOwnerHost::Pi,
    }
}

pub async fn adopt_shared_access<R: RuntimePort>(
    home: &Path,
    envelope: &AccessEnvelope,
    runtime: &mut R,
    now_ms: i64,
) -> SharedAccessResult<AdoptResult> {
    if envelope.op != AccessOperation::Adopt || !valid_access_envelope(envelope, now_ms) {
        return Err(detail("consumer adoption precondition failed"));
    }
    let profile: ProfileId = match envelope.binding.owner_profile {
        super::SharedProfile::Primary => ProfileId::Primary,
    };
    let path = profile_path(home, profile);
    let bytes =
        read_regular_bytes(&path).map_err(|_| detail("consumer adoption precondition failed"))?;
    let binding = inspect_access_binding(home, profile, &bytes)
        .ok_or_else(|| detail("consumer adoption precondition failed"))?;
    if binding.owner_host != envelope.binding.owner_host
        || sha256_hex(&bytes) != envelope.binding.leaf_sha256
        || external_auth_from_bytes(&bytes, now_ms).is_none()
    {
        return Err(detail("consumer adoption precondition failed"));
    }
    if !runtime.socket_state(profile).await? {
        return Err(detail("primary daemon is not running"));
    }
    let mut session = runtime.rpc(profile).await?;
    let init = session
        .initialize(ClientInfo {
            name: "codex-watchdog-access".to_owned(),
            version: "1.0.0".to_owned(),
            title: None,
        })
        .await
        .map_err(|_| SharedAccessError::Protocol)?;
    let expected_home = home.join(profile_config(profile).config_home);
    let Some(served_home) = init.codex_home.as_deref() else {
        return Err(detail("daemon serves an unproven credential home"));
    };
    if !same_real_path(Path::new(served_home), &expected_home) {
        return Err(detail("daemon serves an unproven credential home"));
    }
    if file_sha256_or_none(&path).as_deref() != Some(envelope.binding.leaf_sha256.as_str()) {
        return Err(detail("consumer changed before injection"));
    }
    let identity =
        access_identity(&bytes).ok_or_else(|| detail("consumer adoption precondition failed"))?;
    let mut login_params = serde_json::Map::new();
    login_params.insert(
        "type".to_owned(),
        Value::String("chatgptAuthTokens".to_owned()),
    );
    login_params.insert("accessToken".to_owned(), Value::String(identity.access));
    login_params.insert(
        "chatgptAccountId".to_owned(),
        Value::String(identity.account),
    );
    if let Some(plan) = identity.plan {
        login_params.insert("chatgptPlanType".to_owned(), Value::String(plan));
    }
    let login = session
        .request("account/login/start", Value::Object(login_params))
        .await
        .map_err(|_| SharedAccessError::Protocol)?;
    if login.get("type").and_then(Value::as_str) != Some("chatgptAuthTokens") {
        return Err(detail("external login was not acknowledged"));
    }
    let account = session
        .request("account/read", json!({"refreshToken": false}))
        .await
        .map_err(|_| SharedAccessError::Protocol)?;
    if account.is_null() {
        return Err(detail("external account update was not acknowledged"));
    }
    let updated = session
        .notifications()
        .iter()
        .rev()
        .find(|entry| entry.method == "account/updated")
        .map(|entry| entry.params.clone());
    if updated
        .as_ref()
        .and_then(Value::as_object)
        .and_then(|params| params.get("authMode"))
        .and_then(Value::as_str)
        != Some("chatgptAuthTokens")
    {
        return Err(detail("external account update was not acknowledged"));
    }
    let limits = session
        .request(
            "account/rateLimits/read",
            json!({"excludeResetCreditDetails": true}),
        )
        .await
        .map_err(|_| SharedAccessError::Protocol)?;
    let live_limits = limits.get("rateLimits").and_then(Value::as_object);
    let by_id = limits.get("rateLimitsByLimitId").and_then(Value::as_object);
    if live_limits.is_none() || by_id.map(|map| map.is_empty()).unwrap_or(true) {
        return Err(detail("native consumer authenticated read was not proven"));
    }
    if profile == ProfileId::Primary {
        session
            .request("remoteControl/enable", Value::Null)
            .await
            .map_err(|_| SharedAccessError::Protocol)?;
        let status = session
            .request("remoteControl/status/read", Value::Null)
            .await
            .map_err(|_| SharedAccessError::Protocol)?;
        if status.get("status").and_then(Value::as_str) != Some("connected") {
            return Err(detail("consumer relay is not connected"));
        }
    }
    if file_sha256_or_none(&path).as_deref() != Some(envelope.binding.leaf_sha256.as_str()) {
        return Err(detail("consumer changed during adoption"));
    }
    session.close().await;
    Ok(AdoptResult {
        op: "adopt".to_owned(),
        ok: true,
        profile,
        result: "external-access".to_owned(),
        login_type: Some("chatgptAuthTokens".to_owned()),
        auth_mode: Some("chatgptAuthTokens".to_owned()),
        native_authenticated_read: Some(true),
    })
}
