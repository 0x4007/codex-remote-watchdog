//! Read-only app-server probe. No prompt, turn, response, or inference request.

use super::config::{catalog_model_ids, classify_provider_catalog, read_catalog_config_facts};
use super::support::{
    as_record, cli_version, daemon_credential_report, managed_codex_version, pick_number,
    pick_string, resolve_codex_path, rpc_or_null,
};
use super::{envelope, HelperScope};
use crate::protocol::{
    AccountFacts, CatalogReport, ProbeReport, ProbeStatus, RateLimitFacts, RemoteControlFacts,
    ThreadFacts,
};
use crate::rpc::{ClientInfo, RpcError};
use crate::runtime::{Clock, RuntimeError, RuntimePort};
use serde_json::{json, Map, Value};

fn rpc_failure(error: &RpcError) -> (ProbeStatus, String) {
    let text = error.to_string();
    if text.contains("timeout") {
        (
            ProbeStatus::Timeout,
            "control socket request timed out".to_owned(),
        )
    } else if text.contains("framing") || text.contains("websocket") {
        (
            ProbeStatus::FramingError,
            "control socket framing failed".to_owned(),
        )
    } else {
        (
            ProbeStatus::RpcError,
            "control socket request failed".to_owned(),
        )
    }
}

async fn catalog_report<R: RuntimePort>(
    scope: &HelperScope,
    runtime: &mut R,
    session: &mut crate::rpc::RpcSession,
) -> CatalogReport {
    let config = super::config::read_config_text(&scope.home)
        .as_deref()
        .and_then(read_catalog_config_facts);
    let models = rpc_or_null(session, "model/list", json!({})).await;
    let ids = models.as_ref().and_then(catalog_model_ids).map(|ids| ids);
    let _ = runtime;
    classify_provider_catalog(config.as_ref(), ids.as_deref())
}

pub async fn probe_report<R, C>(
    scope: &HelperScope,
    runtime: &mut R,
    clock: &C,
) -> (String, ProbeReport)
where
    R: RuntimePort,
    C: Clock,
{
    let host = scope.host_name().to_owned();
    let codex_path = resolve_codex_path(scope);
    let codex_version = if codex_path.is_some() {
        cli_version(runtime).await
    } else {
        None
    };
    let managed = if codex_path.is_some() {
        Some(managed_codex_version(runtime).await)
    } else {
        Some(None)
    };
    let mut report = ProbeReport {
        status: ProbeStatus::RpcError,
        socket_present: false,
        codex_path: codex_path.map(|path| path.to_string_lossy().into_owned()),
        codex_version,
        app_server_version: None,
        managed_codex_version: managed,
        initialize_ms: None,
        remote_control: None,
        account: None,
        rate_limits: None,
        threads: None,
        daemon_credential: Some(Some(daemon_credential_report(&scope.home))),
        catalog: Some(None),
        detail: None,
        extra: Map::new(),
    };
    match runtime.socket_state(crate::host::ProfileId::Primary).await {
        Ok(false) => {
            report.status = ProbeStatus::DaemonDown;
            report.detail = Some("control socket absent".to_owned());
            return (host, report);
        }
        Ok(true) => report.socket_present = true,
        Err(_) => {
            report.status = ProbeStatus::HelperError;
            report.detail = Some("control socket state unknown".to_owned());
            report.extra.insert(
                "socketState".to_owned(),
                Value::String("unknown".to_owned()),
            );
            return (host, report);
        }
    }
    let mut session = match runtime.rpc(crate::host::ProfileId::Primary).await {
        Ok(session) => session,
        Err(RuntimeError::Deadline) => {
            report.status = ProbeStatus::Timeout;
            report.detail = Some("control socket connect timed out".to_owned());
            return (host, report);
        }
        Err(_) => {
            report.status = ProbeStatus::DaemonDown;
            report.detail = Some("control socket unavailable".to_owned());
            return (host, report);
        }
    };
    let started = clock.monotonic_ms();
    match session
        .initialize(ClientInfo {
            name: "codex-remote-watchdog".to_owned(),
            version: "1.0.0".to_owned(),
            title: None,
        })
        .await
    {
        Ok(init) => {
            report.initialize_ms = i64::try_from(clock.monotonic_ms().saturating_sub(started)).ok();
            report.app_server_version = init
                .extra
                .get("userAgent")
                .and_then(Value::as_str)
                .and_then(crate::credentials::parse_version_token);
            report.catalog = Some(Some(catalog_report(scope, runtime, &mut session).await));

            let status = rpc_or_null(&mut session, "remoteControl/status/read", Value::Null).await;
            if let Some(status) = as_record(&status.unwrap_or(Value::Null)) {
                report.remote_control = Some(RemoteControlFacts {
                    status: pick_string(Some(status), "status")
                        .unwrap_or_else(|| "unknown".to_owned()),
                    environment_id: pick_string(Some(status), "environmentId")
                        .map(|_| "present".to_owned()),
                    extra: Map::new(),
                });
            }

            let account =
                rpc_or_null(&mut session, "account/read", json!({"refreshToken": false})).await;
            if let Some(account) = account.as_ref().and_then(Value::as_object) {
                let chatgpt = account
                    .get("chatgpt")
                    .and_then(Value::as_object)
                    .unwrap_or(account);
                report.account = Some(AccountFacts {
                    plan_type: pick_string(Some(chatgpt), "planType"),
                    account_id_hash: None,
                    extra: Map::new(),
                });
            }

            let mut limits =
                rpc_or_null(&mut session, "account/rateLimits/read", Value::Null).await;
            if limits.is_none() {
                limits = rpc_or_null(&mut session, "account/rateLimits/read", json!({})).await;
            }
            if let Some(limits) = limits.as_ref().and_then(Value::as_object) {
                let primary = limits
                    .get("primary")
                    .and_then(Value::as_object)
                    .or_else(|| limits.get("rateLimits").and_then(Value::as_object))
                    .unwrap_or(limits);
                report.rate_limits = Some(RateLimitFacts {
                    limit_id: pick_string(Some(limits), "limitId")
                        .or_else(|| pick_string(Some(limits), "limitName")),
                    primary_used_percent: pick_number(Some(primary), "usedPercent")
                        .or_else(|| pick_number(Some(primary), "used_percent")),
                    extra: Map::new(),
                });
            }

            let threads = rpc_or_null(&mut session, "thread/list", json!({})).await;
            if let Some(data) = threads
                .as_ref()
                .and_then(Value::as_object)
                .and_then(|threads| threads.get("data"))
                .and_then(Value::as_array)
            {
                let active = data
                    .iter()
                    .filter(|entry| {
                        entry
                            .get("status")
                            .and_then(Value::as_object)
                            .and_then(|status| status.get("type"))
                            .and_then(Value::as_str)
                            == Some("active")
                    })
                    .count();
                report.threads = Some(ThreadFacts {
                    total: data.len() as u64,
                    active: active as u64,
                    extra: Map::new(),
                });
            }
            if report.remote_control.is_some() {
                report.status = ProbeStatus::Ok;
            } else {
                report.status = ProbeStatus::RpcError;
                report.detail = Some("remoteControl/status/read returned no result".to_owned());
            }
        }
        Err(error) => {
            let (status, detail) = rpc_failure(&error);
            report.status = status;
            report.detail = Some(detail);
        }
    }
    session.close().await;
    (host, report)
}

pub async fn probe_envelope<R, C>(
    scope: &HelperScope,
    runtime: &mut R,
    clock: &C,
) -> crate::protocol::HelperEnvelope
where
    R: RuntimePort,
    C: Clock,
{
    let (host, report) = probe_report(scope, runtime, clock).await;
    let ok = report.status == ProbeStatus::Ok;
    let mut fields = Map::new();
    fields.insert("host".to_owned(), Value::String(host));
    fields.insert(
        "report".to_owned(),
        serde_json::to_value(report).unwrap_or(Value::Null),
    );
    envelope("probe", ok, None, fields)
}
