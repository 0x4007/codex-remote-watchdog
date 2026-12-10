//! Shared Rust foundation for the Codex remote watchdog migration.
//!
//! Phase A freezes the host/verb vocabulary, wire-compatible protocol types,
//! durable state, access-only credential policy, typed repair routing, bounded
//! process/SSH primitives, and the Unix WebSocket JSON-RPC transport. The
//! controller, helper, and gateway implementations are intentionally ports in
//! this phase, not fabricated success paths.

pub mod controller;
pub mod credentials;
pub mod gateway;
pub mod helper;
pub mod host;
pub mod notifications;
pub mod platform;
pub mod process;
pub mod protocol;
pub mod router;
pub mod rpc;
pub mod runtime;
pub mod ssh;
pub mod state;
pub mod verb;

pub use host::{
    ExecutionTarget, HostId, NativeRelease, NativeTarget, ProfileId, ReleasePin, HOSTS, HOST_ORDER,
    PROFILES,
};
pub use verb::{permissions_for, Verb, VerbNeed, ALL_VERBS};
