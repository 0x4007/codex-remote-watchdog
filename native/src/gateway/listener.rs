//! Passive listener, launchd-definition, and socket-repair facts.
//!
//! These functions classify evidence only. No gateway is restarted or signalled.

use super::{
    GatewayAuthExpectation, GatewayAuthFacts, GatewayAuthState, GatewayEvaluation, GatewayStatus,
};
use crate::credentials::sha256_hex;
use crate::runtime::VerifiedSocketPath;
use serde::Serialize;
use serde_json::Map;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const GATEWAY_JOB_UID: u32 = 501;
pub const GATEWAY_PLIST_PATH: &str = "/Users/nv/Library/LaunchAgents/com.ubiquity.ai.local.plist";
pub const GATEWAY_ENDPOINT: &str = "http://127.0.0.1:7999/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GatewayBindScope {
    Lan,
    Loopback,
    Absent,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayListenerFacts {
    pub bind: GatewayBindScope,
    pub reachable: Option<bool>,
    pub refused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<GatewayAuthFacts>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayJobFacts {
    pub known: bool,
    pub state: Option<String>,
    pub last_exit_code: Option<i64>,
    pub arguments: Option<Vec<String>>,
    pub plist_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayInput {
    pub host_match: bool,
    pub uid_match: bool,
    pub applicable: Option<bool>,
    pub listener: super::GatewayListenerState,
    pub health: Option<u16>,
    pub auth: Option<GatewayAuthFacts>,
    pub plist_trusted: Option<bool>,
    pub plist_detail: Option<String>,
    pub loaded: Option<GatewayJobFacts>,
    pub on_disk_arguments: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlistTrust {
    pub trusted: bool,
    pub detail: Option<String>,
}

pub fn classify_gateway_auth(
    status: Option<u16>,
    expected: GatewayAuthExpectation,
) -> GatewayAuthFacts {
    let Some(status) = status else {
        return GatewayAuthFacts {
            expected,
            state: GatewayAuthState::Unknown,
            status: None,
            detail: Some("gateway auth status read was inconclusive".to_owned()),
            extra: Map::new(),
        };
    };
    if status == 401 || status == 403 {
        return if expected == GatewayAuthExpectation::AuthRequired {
            GatewayAuthFacts {
                expected,
                state: GatewayAuthState::Ok,
                status: Some(status),
                detail: None,
                extra: Map::new(),
            }
        } else {
            GatewayAuthFacts {
                expected,
                state: GatewayAuthState::Mismatch,
                status: Some(status),
                detail: Some(
                    "loopback request required a credential; local no-auth was expected".to_owned(),
                ),
                extra: Map::new(),
            }
        };
    }
    if status == 200 {
        return if expected == GatewayAuthExpectation::LocalNoAuth {
            GatewayAuthFacts {
                expected,
                state: GatewayAuthState::Ok,
                status: Some(status),
                detail: None,
                extra: Map::new(),
            }
        } else {
            GatewayAuthFacts {
                expected,
                state: GatewayAuthState::Mismatch,
                status: Some(status),
                detail: Some(
                    "loopback request answered without a credential; authentication was expected"
                        .to_owned(),
                ),
                extra: Map::new(),
            }
        };
    }
    GatewayAuthFacts {
        expected,
        state: GatewayAuthState::Unknown,
        status: Some(status),
        detail: Some(format!("gateway auth status read returned HTTP {status}")),
        extra: Map::new(),
    }
}

fn listener_reachable(listener: super::GatewayListenerState) -> Option<bool> {
    match listener {
        super::GatewayListenerState::Ok => Some(true),
        super::GatewayListenerState::Unknown => None,
        _ => Some(false),
    }
}

pub fn classify_gateway_listener(
    facts: &GatewayListenerFacts,
    requires_lan_bind: bool,
) -> (super::GatewayListenerState, Option<String>) {
    let Some(reachable) = facts.reachable else {
        return (
            super::GatewayListenerState::Unknown,
            Some("gateway connect inconclusive".to_owned()),
        );
    };
    if reachable {
        if !requires_lan_bind {
            return (super::GatewayListenerState::Ok, None);
        }
        return match facts.bind {
            GatewayBindScope::Lan => (super::GatewayListenerState::Ok, None),
            GatewayBindScope::Loopback => (
                super::GatewayListenerState::LoopbackOnly,
                Some("listener is loopback-only; the Mac gateway must be LAN-facing".to_owned()),
            ),
            _ => (
                super::GatewayListenerState::Unknown,
                Some("listener answers but the bind scope is not provable".to_owned()),
            ),
        };
    }
    if facts.bind == GatewayBindScope::Absent {
        return (
            super::GatewayListenerState::Absent,
            Some(if facts.refused {
                "no listener on the gateway port (connection refused)".to_owned()
            } else {
                "no listener on the gateway port".to_owned()
            }),
        );
    }
    (
        super::GatewayListenerState::Unreachable,
        Some(if facts.refused {
            "gateway port refused the connection".to_owned()
        } else {
            "gateway port did not accept a connection".to_owned()
        }),
    )
}

pub fn arguments_equal(left: &[String], right: &[String]) -> bool {
    left == right
}

pub fn job_failed_or_not_running(state: &str, last_exit_code: Option<i64>) -> bool {
    state != "running" || last_exit_code.is_some_and(|code| code != 0)
}

#[derive(Serialize)]
struct Fingerprint<'a> {
    endpoint: &'static str,
    #[serde(rename = "plistPath")]
    plist_path: &'static str,
    #[serde(rename = "loadedArguments")]
    loaded_arguments: &'a [String],
    #[serde(rename = "onDiskArguments")]
    on_disk_arguments: &'a [String],
}

pub fn gateway_fingerprint(loaded: &[String], on_disk: &[String]) -> String {
    let value = Fingerprint {
        endpoint: GATEWAY_ENDPOINT,
        plist_path: GATEWAY_PLIST_PATH,
        loaded_arguments: loaded,
        on_disk_arguments: on_disk,
    };
    sha256_hex(serde_json::to_vec(&value).unwrap_or_default())
}

pub fn evaluate_gateway(input: GatewayInput) -> GatewayEvaluation {
    let base = GatewayEvaluation {
        status: GatewayStatus::Unknown,
        applicable: input.applicable,
        reachable: listener_reachable(input.listener),
        listener: input.listener,
        health: input.health,
        unit_state: None,
        auth: input.auth.clone(),
        plist_trusted: input.plist_trusted,
        job_failed_or_not_running: None,
        stale_definition: None,
        recovery_eligible: false,
        fingerprint: None,
        detail: input.plist_detail.clone(),
        extra: Map::new(),
    };
    if !input.host_match {
        return GatewayEvaluation {
            status: GatewayStatus::NotApplicable,
            applicable: Some(false),
            detail: Some("not the Mac host".to_owned()),
            ..base
        };
    }
    if !input.uid_match {
        return GatewayEvaluation {
            status: GatewayStatus::NotApplicable,
            applicable: Some(false),
            detail: Some("helper uid mismatch".to_owned()),
            ..base
        };
    }
    match input.applicable {
        None => {
            return GatewayEvaluation {
                status: GatewayStatus::Unknown,
                detail: Some("active provider not determinable".to_owned()),
                ..base
            };
        }
        Some(false) => {
            return GatewayEvaluation {
                status: GatewayStatus::NotApplicable,
                detail: Some("active provider is not the local uos gateway".to_owned()),
                ..base
            };
        }
        Some(true) => {}
    }
    if input.listener == super::GatewayListenerState::Ok {
        if let Some(auth) = input.auth.as_ref() {
            if auth.state == GatewayAuthState::Mismatch {
                return GatewayEvaluation {
                    status: GatewayStatus::AuthMismatch,
                    detail: auth.detail.clone(),
                    ..base
                };
            }
            if auth.state == GatewayAuthState::Unknown {
                return GatewayEvaluation {
                    status: GatewayStatus::Ok,
                    detail: auth
                        .detail
                        .clone()
                        .or_else(|| Some("gateway auth status read was inconclusive".to_owned())),
                    ..base
                };
            }
        }
        return GatewayEvaluation {
            status: GatewayStatus::Ok,
            detail: None,
            ..base
        };
    }
    if input.listener == super::GatewayListenerState::Unknown {
        return GatewayEvaluation {
            status: GatewayStatus::Unknown,
            detail: Some("gateway listener evidence inconclusive".to_owned()),
            ..base
        };
    }
    if input.listener == super::GatewayListenerState::LoopbackOnly {
        return GatewayEvaluation {
            status: GatewayStatus::LoopbackOnly,
            detail: Some(
                "listener is loopback-only; the Mac gateway must be LAN-facing".to_owned(),
            ),
            ..base
        };
    }
    if input.plist_trusted != Some(true) || input.on_disk_arguments.is_none() {
        return GatewayEvaluation {
            status: GatewayStatus::UnsafePlist,
            detail: input
                .plist_detail
                .clone()
                .or_else(|| Some("trusted on-disk definition unreadable".to_owned())),
            ..base
        };
    }
    let Some(loaded) = input.loaded.as_ref() else {
        return GatewayEvaluation {
            status: GatewayStatus::JobUnknown,
            detail: Some("loaded launchd definition not readable".to_owned()),
            ..base
        };
    };
    if !loaded.known || loaded.arguments.is_none() || loaded.state.is_none() {
        return GatewayEvaluation {
            status: GatewayStatus::JobUnknown,
            detail: Some("loaded launchd definition not readable".to_owned()),
            ..base
        };
    }
    if loaded.plist_path.as_deref() != Some(GATEWAY_PLIST_PATH) {
        return GatewayEvaluation {
            status: GatewayStatus::JobUnknown,
            detail: Some("loaded definition path mismatch".to_owned()),
            ..base
        };
    }
    let loaded_arguments = loaded.arguments.as_deref().unwrap_or_default();
    let on_disk_arguments = input.on_disk_arguments.as_deref().unwrap_or_default();
    let stale_definition = !arguments_equal(loaded_arguments, on_disk_arguments);
    let failed = job_failed_or_not_running(
        loaded.state.as_deref().unwrap_or_default(),
        loaded.last_exit_code,
    );
    let recovery_eligible = stale_definition && failed;
    GatewayEvaluation {
        status: if recovery_eligible {
            GatewayStatus::StaleDefinition
        } else {
            GatewayStatus::Unavailable
        },
        applicable: Some(true),
        reachable: Some(false),
        listener: input.listener,
        health: input.health,
        unit_state: None,
        auth: input.auth,
        plist_trusted: Some(true),
        job_failed_or_not_running: Some(failed),
        stale_definition: Some(stale_definition),
        recovery_eligible,
        fingerprint: recovery_eligible
            .then(|| gateway_fingerprint(loaded_arguments, on_disk_arguments)),
        detail: Some(if recovery_eligible {
            "loaded arguments differ from the trusted on-disk plist".to_owned()
        } else if stale_definition {
            "stale definition but the job is running".to_owned()
        } else {
            "loaded definition matches the trusted on-disk plist".to_owned()
        }),
        extra: Map::new(),
    }
}

pub fn evaluate_vps_gateway(
    listener: super::GatewayListenerState,
    auth: Option<GatewayAuthFacts>,
) -> GatewayEvaluation {
    let base = GatewayEvaluation {
        status: GatewayStatus::Unknown,
        applicable: Some(true),
        reachable: listener_reachable(listener),
        listener,
        health: None,
        unit_state: None,
        auth: auth.clone(),
        plist_trusted: None,
        job_failed_or_not_running: None,
        stale_definition: None,
        recovery_eligible: false,
        fingerprint: None,
        detail: None,
        extra: Map::new(),
    };
    if listener == super::GatewayListenerState::Ok {
        if let Some(auth) = auth.as_ref() {
            if auth.state == GatewayAuthState::Mismatch {
                return GatewayEvaluation {
                    status: GatewayStatus::AuthMismatch,
                    detail: auth.detail.clone(),
                    ..base
                };
            }
            if auth.state == GatewayAuthState::Unknown {
                return GatewayEvaluation {
                    status: GatewayStatus::Ok,
                    detail: auth
                        .detail
                        .clone()
                        .or_else(|| Some("gateway auth status read was inconclusive".to_owned())),
                    ..base
                };
            }
        }
        return GatewayEvaluation {
            status: GatewayStatus::Ok,
            ..base
        };
    }
    GatewayEvaluation {
        status: if listener == super::GatewayListenerState::Unknown {
            GatewayStatus::Unknown
        } else {
            GatewayStatus::Unavailable
        },
        detail: Some(if listener == super::GatewayListenerState::Unknown {
            "VPS gateway listener evidence inconclusive".to_owned()
        } else {
            "VPS gateway listener is not reachable (report only; never restarted)".to_owned()
        }),
        ..base
    }
}

pub fn not_applicable_gateway() -> GatewayEvaluation {
    GatewayEvaluation {
        status: GatewayStatus::NotApplicable,
        applicable: Some(false),
        reachable: None,
        listener: super::GatewayListenerState::Unknown,
        health: None,
        unit_state: None,
        auth: None,
        plist_trusted: None,
        job_failed_or_not_running: None,
        stale_definition: None,
        recovery_eligible: false,
        fingerprint: None,
        detail: Some("no gateway target on this host".to_owned()),
        extra: Map::new(),
    }
}

fn loopback_address(address: &str) -> bool {
    let bare = address.trim_start_matches('[').trim_end_matches(']');
    bare.starts_with("127.") || matches!(bare, "::1" | "localhost")
}

pub fn parse_listener_bind_scope(text: &str, port: u16) -> GatewayBindScope {
    let mut saw_line = false;
    let mut saw_loopback = false;
    for line in text.lines() {
        let trimmed = line.trim();
        let Some((left, right)) = trimmed.rsplit_once(':') else {
            continue;
        };
        let Some(port_text) = right.strip_suffix(" (LISTEN)") else {
            continue;
        };
        if port_text.trim().parse::<u16>().ok() != Some(port) {
            continue;
        }
        saw_line = true;
        let address = left.split_whitespace().last().unwrap_or(left);
        if loopback_address(address) {
            saw_loopback = true;
        } else {
            return GatewayBindScope::Lan;
        }
    }
    if !saw_line {
        GatewayBindScope::Absent
    } else if saw_loopback {
        GatewayBindScope::Loopback
    } else {
        GatewayBindScope::Unknown
    }
}

pub fn parse_launchctl_print(text: &str) -> GatewayJobFacts {
    let lines: Vec<&str> = text.lines().collect();
    let mut state = None;
    let mut last_exit_code = None;
    let mut plist_path = None;
    let mut args = None;
    let mut index = 0;
    while index < lines.len() {
        let trimmed = lines[index].trim();
        if state.is_none() {
            if let Some(value) = trimmed.strip_prefix("state = ") {
                state = Some(value.trim().to_owned());
            }
        }
        if plist_path.is_none() {
            if let Some(value) = trimmed.strip_prefix("path = ") {
                let value = value.trim();
                if value.ends_with(".plist") {
                    plist_path = Some(value.to_owned());
                }
            }
        }
        if last_exit_code.is_none() {
            if let Some(value) = trimmed.strip_prefix("last exit code = ") {
                last_exit_code = value.trim().parse::<i64>().ok();
            }
        }
        if args.is_none() && trimmed == "arguments = {" {
            let mut collected = Vec::new();
            index += 1;
            while index < lines.len() && lines[index].trim() != "}" {
                collected.push(lines[index].trim().to_owned());
                index += 1;
            }
            args = Some(collected);
        }
        index += 1;
    }
    GatewayJobFacts {
        known: state.is_some() && args.is_some(),
        state,
        last_exit_code,
        arguments: args,
        plist_path,
    }
}

fn xml_unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        let tail = &rest[start + 1..];
        let Some(end) = tail.find(';') else {
            out.push('&');
            rest = tail;
            continue;
        };
        let entity = &tail[..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if entity.starts_with('#') => {
                entity[1..].parse::<u32>().ok().and_then(char::from_u32)
            }
            _ => None,
        };
        if let Some(decoded) = decoded {
            out.push(decoded);
        } else {
            out.push('&');
            out.push_str(entity);
            out.push(';');
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

pub fn parse_plist_program_arguments(xml: &str) -> Option<Vec<String>> {
    let key_at = xml.find("<key>ProgramArguments</key>")?;
    let open_at = xml[key_at..].find("<array>")? + key_at;
    let body_start = open_at + "<array>".len();
    let close_at = xml[body_start..].find("</array>")? + body_start;
    let body = &xml[body_start..close_at];
    let mut rest = body;
    let mut args = Vec::new();
    while let Some(start) = rest.find("<string>") {
        let value_start = start + "<string>".len();
        let Some(end) = rest[value_start..].find("</string>") else {
            break;
        };
        args.push(xml_unescape(&rest[value_start..value_start + end]));
        rest = &rest[value_start + end + "</string>".len()..];
    }
    (!args.is_empty()).then_some(args)
}

pub fn inspect_trusted_plist(path: &Path, owner_uid: u32) -> PlistTrust {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return PlistTrust {
            trusted: false,
            detail: Some("plist not readable".to_owned()),
        };
    };
    if metadata.file_type().is_symlink() {
        return PlistTrust {
            trusted: false,
            detail: Some("plist is a symlink".to_owned()),
        };
    }
    if !metadata.is_file() {
        return PlistTrust {
            trusted: false,
            detail: Some("plist is not a regular file".to_owned()),
        };
    }
    if metadata.uid() != owner_uid {
        return PlistTrust {
            trusted: false,
            detail: Some("plist owner uid mismatch".to_owned()),
        };
    }
    if metadata.mode() & 0o022 != 0 {
        return PlistTrust {
            trusted: false,
            detail: Some("plist is group/world-writable".to_owned()),
        };
    }
    PlistTrust {
        trusted: true,
        detail: None,
    }
}

pub fn bound_socket_from_lsof(output: &str) -> Option<String> {
    for line in output.lines() {
        let Some(rest) = line.strip_prefix('n') else {
            continue;
        };
        let path = rest.split_whitespace().next().unwrap_or("");
        let Some(without_tmp) = path
            .strip_prefix("/tmp/codex-daemon-")
            .or_else(|| path.strip_prefix("/private/tmp/codex-daemon-"))
        else {
            continue;
        };
        let Some((pid, socket)) = without_tmp.split_once('/') else {
            continue;
        };
        if !pid.is_empty()
            && pid.bytes().all(|byte| byte.is_ascii_digit())
            && socket.len() >= 16
            && socket
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Some(path.to_owned());
        }
    }
    None
}

/// Associate an `lsof -Fn` machine record with the exact requested PID.
///
/// Unrelated open paths are ignored. A daemon-socket-shaped path is accepted
/// only when its directory marker has valid syntax; process identity comes from
/// the exact lsof PID record. Repeated identical
/// candidates are harmless, while conflicting candidates, malformed UTF-8 or
/// any other PID leave the result unknown (`None`). The legacy
/// `bound_socket_from_lsof` parser remains unchanged as the recorded baseline.
pub fn bound_socket_for_pid(output: &[u8], expected_pid: u32) -> Option<String> {
    if expected_pid == 0 {
        return None;
    }
    let text = std::str::from_utf8(output).ok()?;
    let mut current_pid = None;
    let mut candidate: Option<String> = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix('p') {
            current_pid = value.parse::<u32>().ok().filter(|pid| *pid > 0);
            continue;
        }
        let Some(value) = line.strip_prefix('n') else {
            continue;
        };
        if current_pid != Some(expected_pid) {
            continue;
        }
        let path = value.split_whitespace().next().unwrap_or("");
        if !daemon_socket_shaped(path) {
            continue;
        }
        if !crate::platform::valid_platform_pid(daemon_socket_path_pid(path)?) {
            return None;
        }
        VerifiedSocketPath::new(PathBuf::from(path)).ok()?;
        match candidate.as_deref() {
            None => candidate = Some(path.to_owned()),
            Some(existing) if existing == path => {}
            Some(_) => return None,
        }
    }
    candidate
}

fn daemon_socket_shaped(path: &str) -> bool {
    path.starts_with("/tmp/codex-daemon-") || path.starts_with("/private/tmp/codex-daemon-")
}

fn daemon_socket_path_pid(path: &str) -> Option<u32> {
    let rest = path
        .strip_prefix("/tmp/codex-daemon-")
        .or_else(|| path.strip_prefix("/private/tmp/codex-daemon-"))?;
    let (pid, _) = rest.split_once('/')?;
    pid.parse::<u32>().ok().filter(|pid| *pid > 0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocketRepairDecision {
    None(String),
    Repair { pid: u32, socket: String },
}

pub fn socket_repair_target(
    published_serving: bool,
    published_target: Option<&str>,
    daemon_pid: Option<u32>,
    bound_socket: Option<&str>,
) -> SocketRepairDecision {
    if published_serving {
        return SocketRepairDecision::None("published socket answers".to_owned());
    }
    let Some(pid) = daemon_pid else {
        return SocketRepairDecision::None("no daemon pid recorded".to_owned());
    };
    let Some(socket) = bound_socket else {
        return SocketRepairDecision::None(format!("no bound control socket found for pid {pid}"));
    };
    if Some(socket) == published_target {
        return SocketRepairDecision::None(
            "the published socket already points at the running daemon".to_owned(),
        );
    }
    SocketRepairDecision::Repair {
        pid,
        socket: socket.to_owned(),
    }
}

pub fn active_provider_is_local_gateway(text: &str) -> Option<bool> {
    let mut section = String::new();
    let mut provider = None;
    let mut provider_seen = false;
    let mut base_url = None;
    let mut base_url_seen = false;
    for raw in text.lines() {
        let cleaned = strip_toml_comment(raw);
        let line = cleaned.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = line
                .split_once(']')
                .map(|(left, _)| left.trim_start_matches('[').trim().to_owned())
                .unwrap_or_default();
            continue;
        }
        let Some((key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let Some(value) = toml_scalar(raw_value) else {
            continue;
        };
        if section.is_empty() && key.trim() == "model_provider" {
            provider = Some(value);
            provider_seen = true;
        } else if section == "model_providers.uos" && key.trim() == "base_url" {
            base_url = Some(value);
            base_url_seen = true;
        }
    }
    if !provider_seen {
        return None;
    }
    if provider.as_deref() != Some("uos") {
        return Some(false);
    }
    if !base_url_seen {
        return None;
    }
    Some(
        base_url
            .as_deref()
            .unwrap_or_default()
            .trim()
            .trim_end_matches('/')
            == GATEWAY_ENDPOINT,
    )
}

fn strip_toml_comment(line: &str) -> String {
    let mut in_string = false;
    let mut escaped = false;
    for (index, character) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if character == '\\' && in_string {
            escaped = true;
            continue;
        }
        if character == '"' {
            in_string = !in_string;
            continue;
        }
        if character == '#' && !in_string {
            return line[..index].to_owned();
        }
    }
    line.to_owned()
}

fn toml_scalar(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.len() < 2 {
        return None;
    }
    let quote = trimmed.chars().next()?;
    if (quote != '"' && quote != '\'') || !trimmed.ends_with(quote) {
        return None;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    if quote == '\'' {
        return Some(inner.to_owned());
    }
    Some(inner.replace("\\\"", "\"").replace("\\\\", "\\"))
}
