//! Keys-only configuration and provider-catalog classification.

use super::{envelope, HelperScope};
use crate::protocol::HelperEnvelope;
use crate::protocol::{CatalogReport, CatalogStatus};
use crate::runtime::Clock;
use serde_json::{Map, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub const GATEWAY_CATALOG_ENDPOINT: &str = "http://127.0.0.1:7999/v1/models";
const MAX_CATALOG_MODELS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogConfigFacts {
    pub active_provider: Option<String>,
    pub configured_model: Option<String>,
    pub provider_catalog_url_set: bool,
    pub provider_catalog_url_is_gateway: Option<bool>,
    pub api_key_model_discovery: Option<bool>,
}

pub fn read_catalog_config_facts(text: &str) -> Option<CatalogConfigFacts> {
    let document = text.parse::<toml_edit::DocumentMut>().ok()?;
    let provider = document
        .get("model_provider")
        .and_then(toml_edit::Item::as_str)
        .map(str::to_owned);
    let model = document
        .get("model")
        .and_then(toml_edit::Item::as_str)
        .map(str::to_owned);
    let catalog_url = provider.as_deref().and_then(|provider| {
        document
            .get("model_providers")
            .and_then(toml_edit::Item::as_table_like)
            .and_then(|table| table.get(provider))
            .and_then(toml_edit::Item::as_table_like)
            .and_then(|table| table.get("model_catalog_url"))
            .and_then(toml_edit::Item::as_str)
            .map(str::to_owned)
    });
    let discovery = document
        .get("features")
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|table| table.get("api_key_model_discovery"))
        .and_then(toml_edit::Item::as_bool);
    Some(CatalogConfigFacts {
        active_provider: provider,
        configured_model: model,
        provider_catalog_url_set: catalog_url.is_some(),
        provider_catalog_url_is_gateway: catalog_url.as_deref().map(is_gateway_catalog_endpoint),
        api_key_model_discovery: discovery,
    })
}

pub fn is_gateway_catalog_endpoint(value: &str) -> bool {
    value.trim().trim_end_matches('/') == GATEWAY_CATALOG_ENDPOINT
}

pub fn catalog_model_ids(result: &Value) -> Option<Vec<String>> {
    let record = result.as_object()?;
    let models = record
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| record.get("models").and_then(Value::as_array))?;
    if record
        .get("nextCursor")
        .is_some_and(|cursor| !cursor.is_null())
    {
        return None;
    }
    let mut ids = Vec::new();
    for entry in models {
        if ids.len() >= MAX_CATALOG_MODELS {
            break;
        }
        let Some(entry) = entry.as_object() else {
            continue;
        };
        for key in ["id", "model"] {
            if let Some(value) = entry.get(key).and_then(Value::as_str) {
                if !value.is_empty() && !ids.iter().any(|id| id == value) {
                    ids.push(value.to_owned());
                    break;
                }
            }
        }
    }
    Some(ids)
}

pub fn classify_provider_catalog(
    config: Option<&CatalogConfigFacts>,
    model_ids: Option<&[String]>,
) -> CatalogReport {
    let mut report = CatalogReport {
        status: CatalogStatus::Unknown,
        active_provider: config.and_then(|config| config.active_provider.clone()),
        configured_model: config.and_then(|config| config.configured_model.clone()),
        configured_model_present: None,
        model_count: model_ids.map(|ids| ids.len() as u64),
        provider_catalog_url_set: config.map(|config| config.provider_catalog_url_set),
        provider_catalog_url_is_gateway: config
            .and_then(|config| config.provider_catalog_url_is_gateway),
        api_key_model_discovery: config.and_then(|config| config.api_key_model_discovery),
        detail: None,
        extra: Default::default(),
    };
    let Some(config) = config else {
        report.detail = Some("config.toml unreadable".to_owned());
        return report;
    };
    if config
        .active_provider
        .as_deref()
        .is_some_and(|provider| provider != "uos")
    {
        report.status = CatalogStatus::NotApplicable;
        report.detail = Some("active provider is not the Ubiquity gateway".to_owned());
        return report;
    }
    let Some(configured_model) = config.configured_model.as_deref() else {
        report.detail = Some("no root model key in config.toml".to_owned());
        return report;
    };
    let Some(model_ids) = model_ids else {
        report.detail = Some("app-server model/list returned no result".to_owned());
        return report;
    };
    report.configured_model_present = Some(model_ids.iter().any(|id| id == configured_model));
    if report.configured_model_present == Some(true) {
        report.status = CatalogStatus::Ok;
        return report;
    }
    report.status = CatalogStatus::CatalogMissingModel;
    report.detail = Some(format!(
        "{configured_model} is absent from the {} models this app-server advertises; the gateway catalog is not in use",
        report.model_count.unwrap_or(0)
    ));
    report
}

pub fn read_config_text(home: &Path) -> Option<String> {
    std::fs::read(home.join(".codex/config.toml"))
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
}

pub fn gateway_provider_applicable(home: &Path) -> Option<bool> {
    read_config_text(home).and_then(|text| crate::gateway::active_provider_is_local_gateway(&text))
}

pub fn config_ensure<C: Clock>(scope: &HelperScope, clock: &C) -> HelperEnvelope {
    let path = scope.home.join(".codex/config.toml");
    let mut fields = Map::new();
    fields.insert(
        "host".to_owned(),
        Value::String(scope.host_name().to_owned()),
    );
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => metadata,
        _ => {
            return envelope(
                "config-ensure",
                false,
                Some("config.toml is not a readable regular file".to_owned()),
                fields,
            )
        }
    };
    let original = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(_) => {
            return envelope(
                "config-ensure",
                false,
                Some("config.toml is unreadable".to_owned()),
                fields,
            )
        }
    };
    let original_text = String::from_utf8_lossy(&original).into_owned();
    let Ok(mut document) = original_text.parse::<toml_edit::DocumentMut>() else {
        return envelope(
            "config-ensure",
            false,
            Some("config.toml is not valid TOML".to_owned()),
            fields,
        );
    };
    let Some(provider) = document
        .get("model_provider")
        .and_then(toml_edit::Item::as_str)
        .map(str::to_owned)
    else {
        return envelope(
            "config-ensure",
            false,
            Some("model_provider is not set".to_owned()),
            fields,
        );
    };
    let mut changes = Vec::new();
    let provider_table = document
        .get_mut("model_providers")
        .and_then(toml_edit::Item::as_table_like_mut)
        .and_then(|providers| providers.get_mut(&provider))
        .and_then(toml_edit::Item::as_table_like_mut);
    let Some(provider_table) = provider_table else {
        return envelope(
            "config-ensure",
            false,
            Some(format!("[model_providers.{provider}] not found")),
            fields,
        );
    };
    if !provider_table.contains_key("model_catalog_url") {
        provider_table.insert(
            "model_catalog_url",
            toml_edit::value(GATEWAY_CATALOG_ENDPOINT),
        );
        changes.push("model_catalog_url".to_owned());
    }
    let features_exists = document.get("features").is_some();
    if !features_exists {
        let mut features = toml_edit::Table::new();
        features.insert("api_key_model_discovery", toml_edit::value(true));
        document.insert("features", toml_edit::Item::Table(features));
        changes.push("features.api_key_model_discovery".to_owned());
    } else if let Some(features) = document
        .get_mut("features")
        .and_then(toml_edit::Item::as_table_like_mut)
    {
        if !features.contains_key("api_key_model_discovery") {
            features.insert("api_key_model_discovery", toml_edit::value(true));
            changes.push("features.api_key_model_discovery".to_owned());
        }
    } else {
        return envelope(
            "config-ensure",
            false,
            Some("[features] is not a table".to_owned()),
            fields,
        );
    }
    fields.insert("provider".to_owned(), Value::String(provider));
    fields.insert(
        "changed".to_owned(),
        Value::Array(changes.iter().cloned().map(Value::String).collect()),
    );
    if changes.is_empty() {
        return envelope("config-ensure", true, None, fields);
    }
    let updated = document.to_string();
    let backup = path.with_file_name(format!("config.toml.bak-config-ensure-{}", clock.wall_ms()));
    if fs::copy(&path, &backup).is_err() {
        return envelope(
            "config-ensure",
            false,
            Some("config backup failed".to_owned()),
            fields,
        );
    }
    let mode = metadata.permissions().mode();
    if fs::write(&path, updated.as_bytes()).is_err() {
        return envelope(
            "config-ensure",
            false,
            Some("config write failed".to_owned()),
            fields,
        );
    }
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(mode));
    fields.insert(
        "backup".to_owned(),
        Value::String(backup.to_string_lossy().into_owned()),
    );
    envelope(
        "config-ensure",
        true,
        Some("restart the daemon to load the corrected keys".to_owned()),
        fields,
    )
}
