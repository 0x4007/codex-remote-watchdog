//! The closed helper verb vocabulary and its declared capabilities.
//!
//! This table freezes nineteen operations. It is a policy vocabulary, not an
//! OS sandbox: future helper modules must still prove effective confinement.

use crate::host::{HostId, ProfileId};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verb {
    Inspect,
    Probe,
    Cycle,
    Validate,
    ValidateAll,
    RefreshProfile,
    Adopt,
    Export,
    Import,
    Recover,
    RestartDaemon,
    Logs,
    Update,
    ConfigEnsure,
    GatewayReload,
    GatewayPool,
    GatewayPoolRepair,
    GatewayEnsure,
    GatewayRestart,
}

impl Verb {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Probe => "probe",
            Self::Cycle => "cycle",
            Self::Validate => "validate",
            Self::ValidateAll => "validate-all",
            Self::RefreshProfile => "refresh-profile",
            Self::Adopt => "adopt",
            Self::Export => "export",
            Self::Import => "import",
            Self::Recover => "recover",
            Self::RestartDaemon => "restart-daemon",
            Self::Logs => "logs",
            Self::Update => "update",
            Self::ConfigEnsure => "config-ensure",
            Self::GatewayReload => "gateway-reload",
            Self::GatewayPool => "gateway-pool",
            Self::GatewayPoolRepair => "gateway-pool-repair",
            Self::GatewayEnsure => "gateway-ensure",
            Self::GatewayRestart => "gateway-restart",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        ALL_VERBS
            .iter()
            .copied()
            .find(|verb| verb.as_str() == value)
    }
}

impl fmt::Display for Verb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Dispatch order is part of the helper capability report.
pub const ALL_VERBS: [Verb; 19] = [
    Verb::Inspect,
    Verb::Probe,
    Verb::Cycle,
    Verb::Validate,
    Verb::ValidateAll,
    Verb::RefreshProfile,
    Verb::Adopt,
    Verb::Export,
    Verb::Import,
    Verb::Recover,
    Verb::RestartDaemon,
    Verb::Logs,
    Verb::Update,
    Verb::ConfigEnsure,
    Verb::GatewayReload,
    Verb::GatewayPool,
    Verb::GatewayPoolRepair,
    Verb::GatewayEnsure,
    Verb::GatewayRestart,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VerbNeed {
    #[serde(rename = "codexCredentialsRead")]
    CodexCredentialsRead,
    #[serde(rename = "codexCredentialsWrite")]
    CodexCredentialsWrite,
    #[serde(rename = "socket")]
    Socket,
    #[serde(rename = "profileSockets")]
    ProfileSockets,
    #[serde(rename = "loopback")]
    Loopback,
    #[serde(rename = "codexBinary")]
    CodexBinary,
    #[serde(rename = "interpreter")]
    Interpreter,
    #[serde(rename = "ssh")]
    Ssh,
    #[serde(rename = "chatgpt")]
    Chatgpt,
    #[serde(rename = "scriptRoot")]
    ScriptRoot,
    #[serde(rename = "scriptWrite")]
    ScriptWrite,
    #[serde(rename = "serviceTools")]
    ServiceTools,
    #[serde(rename = "serviceRead")]
    ServiceRead,
    #[serde(rename = "processTable")]
    ProcessTable,
    #[serde(rename = "launcher")]
    Launcher,
}

const CREDS_READ: &[VerbNeed] = &[VerbNeed::CodexCredentialsRead];

/// Exhaustive per-verb needs. Adding a verb without adding it here is a compile
/// error because the match is exhaustive.
pub fn verb_needs(verb: Verb) -> &'static [VerbNeed] {
    match verb {
        Verb::Inspect | Verb::Logs => CREDS_READ,
        Verb::Export => &[VerbNeed::CodexCredentialsRead, VerbNeed::Chatgpt],
        Verb::Probe => &[
            VerbNeed::CodexCredentialsRead,
            VerbNeed::Socket,
            VerbNeed::Loopback,
            VerbNeed::Chatgpt,
            VerbNeed::CodexBinary,
        ],
        Verb::Cycle => &[
            VerbNeed::CodexCredentialsRead,
            VerbNeed::Socket,
            VerbNeed::Loopback,
            VerbNeed::CodexBinary,
            // Mac cycle reads the listener table and gateway job definition.
            // Read-only service inspection must be explicitly granted; this is
            // not permission to reload or mutate a service.
            VerbNeed::ServiceRead,
        ],
        Verb::Validate | Verb::ValidateAll => &[VerbNeed::CodexCredentialsRead, VerbNeed::Chatgpt],
        Verb::RefreshProfile => &[
            VerbNeed::CodexCredentialsRead,
            VerbNeed::CodexCredentialsWrite,
            VerbNeed::Socket,
            VerbNeed::ProfileSockets,
            VerbNeed::CodexBinary,
        ],
        Verb::Adopt => &[
            VerbNeed::CodexCredentialsRead,
            VerbNeed::CodexCredentialsWrite,
            VerbNeed::Socket,
            VerbNeed::ProfileSockets,
        ],
        Verb::Import => &[
            VerbNeed::CodexCredentialsRead,
            VerbNeed::CodexCredentialsWrite,
            VerbNeed::Chatgpt,
            VerbNeed::Socket,
            VerbNeed::ProfileSockets,
        ],
        Verb::ConfigEnsure => &[
            VerbNeed::CodexCredentialsRead,
            VerbNeed::CodexCredentialsWrite,
        ],
        Verb::RestartDaemon => &[
            VerbNeed::CodexCredentialsRead,
            VerbNeed::Socket,
            VerbNeed::CodexBinary,
            VerbNeed::ProcessTable,
            VerbNeed::Launcher,
        ],
        Verb::Recover => &[
            VerbNeed::CodexCredentialsRead,
            VerbNeed::Socket,
            VerbNeed::CodexBinary,
            VerbNeed::ProcessTable,
            VerbNeed::ServiceTools,
            VerbNeed::Launcher,
        ],
        Verb::Update => &[
            VerbNeed::CodexCredentialsRead,
            VerbNeed::CodexBinary,
            VerbNeed::Chatgpt,
        ],
        Verb::GatewayReload => &[
            VerbNeed::CodexCredentialsRead,
            VerbNeed::Loopback,
            VerbNeed::ScriptRoot,
            VerbNeed::ServiceTools,
        ],
        Verb::GatewayPool => &[
            VerbNeed::CodexCredentialsRead,
            VerbNeed::Loopback,
            VerbNeed::ScriptRoot,
        ],
        Verb::GatewayPoolRepair => &[
            VerbNeed::CodexCredentialsRead,
            VerbNeed::CodexCredentialsWrite,
            VerbNeed::ScriptRoot,
            VerbNeed::ScriptWrite,
            VerbNeed::Interpreter,
            VerbNeed::Loopback,
            VerbNeed::Chatgpt,
        ],
        Verb::GatewayEnsure | Verb::GatewayRestart => {
            &[VerbNeed::ServiceRead, VerbNeed::ServiceTools]
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub net: bool,
    pub run: bool,
    pub profile_sockets: bool,
    pub interpreter: bool,
    pub ssh: bool,
    pub socket: bool,
    pub loopback: bool,
    pub service_tools: bool,
    pub service_read: bool,
    pub process_table: bool,
    pub launcher: bool,
    pub gateway_pool_repair: bool,
    pub script_root: bool,
    pub script_write: bool,
}

pub fn permissions_for(verb: Verb) -> Permissions {
    let needs = verb_needs(verb);
    let has = |need: VerbNeed| needs.contains(&need);
    Permissions {
        read: has(VerbNeed::CodexCredentialsRead),
        write: has(VerbNeed::CodexCredentialsWrite),
        net: has(VerbNeed::Chatgpt),
        run: has(VerbNeed::CodexBinary),
        profile_sockets: has(VerbNeed::ProfileSockets),
        interpreter: has(VerbNeed::Interpreter),
        ssh: has(VerbNeed::Ssh),
        socket: has(VerbNeed::Socket),
        loopback: has(VerbNeed::Loopback),
        service_tools: has(VerbNeed::ServiceTools),
        service_read: has(VerbNeed::ServiceRead),
        process_table: has(VerbNeed::ProcessTable),
        launcher: has(VerbNeed::Launcher),
        gateway_pool_repair: verb == Verb::GatewayPoolRepair,
        script_root: has(VerbNeed::ScriptRoot),
        script_write: has(VerbNeed::ScriptWrite),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperInvocation {
    Inspect,
    Probe,
    Cycle,
    Validate {
        profile: ProfileId,
    },
    ValidateAll,
    RefreshProfile {
        profile: ProfileId,
    },
    Adopt,
    Export {
        profile: ProfileId,
    },
    Import {
        profile: ProfileId,
        expected_sha256: Option<String>,
        account_hash: String,
    },
    Recover,
    RestartDaemon,
    Logs {
        lines: u16,
    },
    Update,
    ConfigEnsure,
    GatewayReload,
    GatewayPool,
    GatewayPoolRepair,
    GatewayEnsure,
    GatewayRestart,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InvocationError {
    #[error("unsupported helper operation")]
    UnsupportedVerb,
    #[error("helper operation {0} takes no arguments")]
    UnexpectedArguments(Verb),
    #[error("helper operation {0} is missing required arguments")]
    MissingArguments(Verb),
    #[error("unknown profile")]
    UnknownProfile,
    #[error("bad expected hash")]
    BadExpectedHash,
    #[error("bad account hash")]
    BadAccountHash,
    #[error("invalid log line count")]
    BadLogCount,
}

impl HelperInvocation {
    pub fn parse(argv: &[String]) -> Result<Self, InvocationError> {
        let Some((verb_text, rest)) = argv.split_first() else {
            return Err(InvocationError::UnsupportedVerb);
        };
        let verb = Verb::parse(verb_text).ok_or(InvocationError::UnsupportedVerb)?;
        match verb {
            Verb::Validate => Ok(Self::Validate {
                profile: parse_profile(rest.first())?,
            }),
            Verb::RefreshProfile => Ok(Self::RefreshProfile {
                profile: parse_profile(rest.first())?,
            }),
            Verb::Export => Ok(Self::Export {
                profile: parse_profile(rest.first())?,
            }),
            Verb::Import => {
                let profile = parse_profile(rest.first())?;
                let expected = rest.get(1).ok_or(InvocationError::MissingArguments(verb))?;
                let expected_sha256 = if expected == "-" {
                    None
                } else if is_lower_hex(expected, 64) {
                    Some(expected.clone())
                } else {
                    return Err(InvocationError::BadExpectedHash);
                };
                let account_hash = rest.get(2).ok_or(InvocationError::MissingArguments(verb))?;
                if !is_lower_hex(account_hash, 16) {
                    return Err(InvocationError::BadAccountHash);
                }
                if rest.len() != 3 {
                    return Err(InvocationError::UnexpectedArguments(verb));
                }
                Ok(Self::Import {
                    profile,
                    expected_sha256,
                    account_hash: account_hash.clone(),
                })
            }
            Verb::Logs => {
                if rest.len() > 1 {
                    return Err(InvocationError::UnexpectedArguments(verb));
                }
                let lines = match rest.first() {
                    None => 40,
                    Some(value) => value
                        .parse::<u16>()
                        .ok()
                        .filter(|lines| (1..=200).contains(lines))
                        .ok_or(InvocationError::BadLogCount)?,
                };
                Ok(Self::Logs { lines })
            }
            _ => {
                if !rest.is_empty() {
                    return Err(InvocationError::UnexpectedArguments(verb));
                }
                Ok(match verb {
                    Verb::Inspect => Self::Inspect,
                    Verb::Probe => Self::Probe,
                    Verb::Cycle => Self::Cycle,
                    Verb::ValidateAll => Self::ValidateAll,
                    Verb::Adopt => Self::Adopt,
                    Verb::Recover => Self::Recover,
                    Verb::RestartDaemon => Self::RestartDaemon,
                    Verb::Update => Self::Update,
                    Verb::ConfigEnsure => Self::ConfigEnsure,
                    Verb::GatewayReload => Self::GatewayReload,
                    Verb::GatewayPool => Self::GatewayPool,
                    Verb::GatewayPoolRepair => Self::GatewayPoolRepair,
                    Verb::GatewayEnsure => Self::GatewayEnsure,
                    Verb::GatewayRestart => Self::GatewayRestart,
                    Verb::Validate
                    | Verb::RefreshProfile
                    | Verb::Export
                    | Verb::Import
                    | Verb::Logs => unreachable!("handled above"),
                })
            }
        }
    }

    pub fn verb(&self) -> Verb {
        match self {
            Self::Inspect => Verb::Inspect,
            Self::Probe => Verb::Probe,
            Self::Cycle => Verb::Cycle,
            Self::Validate { .. } => Verb::Validate,
            Self::ValidateAll => Verb::ValidateAll,
            Self::RefreshProfile { .. } => Verb::RefreshProfile,
            Self::Adopt => Verb::Adopt,
            Self::Export { .. } => Verb::Export,
            Self::Import { .. } => Verb::Import,
            Self::Recover => Verb::Recover,
            Self::RestartDaemon => Verb::RestartDaemon,
            Self::Logs { .. } => Verb::Logs,
            Self::Update => Verb::Update,
            Self::ConfigEnsure => Verb::ConfigEnsure,
            Self::GatewayReload => Verb::GatewayReload,
            Self::GatewayPool => Verb::GatewayPool,
            Self::GatewayPoolRepair => Verb::GatewayPoolRepair,
            Self::GatewayEnsure => Verb::GatewayEnsure,
            Self::GatewayRestart => Verb::GatewayRestart,
        }
    }

    /// Remote argv after the fixed helper entrypoint. Every value is typed or
    /// strict hexadecimal/decimal; no caller-provided free-form argument exists.
    pub fn remote_args(&self) -> Vec<String> {
        let mut args = vec![self.verb().as_str().to_owned()];
        match self {
            Self::Validate { profile }
            | Self::RefreshProfile { profile }
            | Self::Export { profile } => args.push(profile.as_str().to_owned()),
            Self::Import {
                profile,
                expected_sha256,
                account_hash,
            } => {
                args.push(profile.as_str().to_owned());
                args.push(expected_sha256.clone().unwrap_or_else(|| "-".to_owned()));
                args.push(account_hash.clone());
            }
            Self::Logs { lines } => args.push(lines.to_string()),
            _ => {}
        }
        args
    }
}

fn parse_profile(value: Option<&String>) -> Result<ProfileId, InvocationError> {
    value
        .and_then(|value| ProfileId::parse(value))
        .ok_or(InvocationError::UnknownProfile)
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// A helper command always targets a validated host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInvocation {
    pub host: HostId,
    pub invocation: HelperInvocation,
}
