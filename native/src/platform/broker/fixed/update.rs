//! Supported Codex updater effect.

use super::{Supervisor, MAX_BROKER_OUTPUT_BYTES};
use crate::process::{ProcessOutput, ProcessSpec};
use crate::runtime::RuntimeError;
use std::time::Duration;

pub(super) async fn codex_update(supervisor: &Supervisor) -> Result<ProcessOutput, RuntimeError> {
    let codex = supervisor.resolve_codex()?;
    let spec = ProcessSpec {
        program: codex,
        args: vec!["update".to_owned()],
        timeout: Duration::from_secs(180),
        stdin: None,
        max_output_bytes: MAX_BROKER_OUTPUT_BYTES,
        env: supervisor.codex_update_env(),
    };
    supervisor.run_fixed_spec(&spec).await
}
