# C++ Phase 3

The behavior oracle is the Rust tree at `b9a85ad5051588d12368c60b26e716704e1fc02e`.
After a restart, read this checklist and `git log --oneline` before resuming.

## Checklist

- [x] Map the Rust modules, tests, frozen dependencies and platform boundary.
- [x] Port credential policy, identity, bindings, promotion and access operations.
- [x] Port gateway health, listener evidence and recovery eligibility.
- [x] Check credential-backend TOML parsing under ASan/UBSan, including invalid bare keys and multiline Unicode values.
- [ ] Port the helper engine, all 17 verbs and keys-only config repair.
- [ ] Compare the offline tests with the Rust oracle.
- [ ] Verify Linux ARM64 Debug, Release, sanitizers and the changed-path budget.

## Module map

Headers in this table are relative to `cpp/include/watchdog`. Source and
test directories follow their library name under `cpp/src` and `cpp/tests`.

| Target | Rust source under `native/src` | Public C++ header | Operations |
| --- | --- | --- | --- |
| `watchdog_credentials` | `credentials.rs` | `credentials/credentials.hpp` | Host-local policy, primary-only sharing, typed envelope and binding wire format, redacted diagnostics and SHA-256. |
| | `credentials/jwt.rs` | `credentials/credentials.hpp` | Decode unverified JWT claims, compare identity, parse timestamps and versions, classify usage and project an access-only leaf. |
| | `credentials/inspect.rs` | `credentials/credentials.hpp` | Read regular stores and binding records, inspect generation, mode and refresh ownership. |
| | `credentials/promote.rs` | `credentials/credentials.hpp` | Check identity and expected SHA or absence, stage private bytes, keep bounded backups and atomically publish. |
| | `credentials/access.rs` | `credentials/access.hpp` | Validate a generation through Usage or UsageCandidate, prove migration idle, export/import/adopt and verify the RPC readback. |
| `watchdog_gateway` | `gateway.rs`, `gateway/health.rs` | `gateway/gateway.hpp`, `gateway/health.hpp` | Typed gateway, listener and pool reports, slot joins, persisted capacity freshness, native-owner drift and shared lineage. |
| | `gateway/listener.rs` | `gateway/listener.hpp` | Listener and auth classification, launchd job/plist trust and arguments, PID-bound socket evidence, provider endpoint and reload eligibility. |
| `watchdog_helper` | `helper.rs` | `helper/helper.hpp` | Check request against validated launch data, construct the scope and dispatch the complete closed verb table. |
| | `helper/credential_ops.rs` | `helper/helper.hpp` | Check access-only stdin before dispatch, map storage/runtime/protocol errors and return the Rust envelope. |
| | `helper/config.rs` | `helper/config.hpp` | Provider catalog facts and model/list classification, lossless additive config repair, backup, mode and no-op behavior. |
| | `helper/service.rs`, `helper/service/recovery.rs` | `helper/service.hpp` | Inspect, cycle, validate, validate-all, native owner refresh, recover, guarded restart, bounded log tail and managed update. |
| | `helper/probe.rs`, `helper/support.rs` | `helper/probe.hpp`, `helper/support.hpp` | Read-only app-server session, account/catalog/thread facts, selected package and CLI versions, socket state, idle gate and maintenance records. |
| | `helper/gateway_ops.rs`, `helper/gateway_ops/diagnostics.rs` | `helper/gateway_ops.hpp` | Passive reads with bounded closed diagnostics, reload reservation and confirmation, bound primary consumer repair and readback. |

The account registry supplies validated profile IDs and discovered paths.
Only primary participates in the access-sharing vocabulary. The December
10 entry in `DECISIONS.md` retires Ubiquity. At this revision the October
14 and October 20 decisions and the Rust import path specify a stable owner,
independent native refresh chains, identity checks and destination CAS.

Credential import validates the candidate, then locks the existing destination
directory across the generation/owner readback, pending binding, 0600 rename
and committed binding. Competing helpers use the same inode even after a
store replacement. The atomic promotion fixture checks a losing concurrent
import and readback of both owner records. A new primary store requires true
absence. Registry discovery supplies its existing alias when present.

## Rust test mapping

| Rust test source | C++ fixture or owner |
| --- | --- |
| `tests/credentials_ssh.rs` | Credentials tests for the access-only positive control, legacy refusal and malformed auth. All 17 argv, malformed/free-form argv and import sentinel already run in the foundation. |
| `tests/amendment_f.rs` | Credentials tests cover `credential_debug_redacts_tokens_and_envelope_auth`. The foundation covers helper wire/debug and verb needs. |
| `tests/helper_baseline.rs` | Credentials and gateway tests read the same `verification/baseline.json` H-owned rows. Projection/redaction, positive health joins and persisted capacity freshness retain their separate cases. |
| `tests/gateway_contract.rs` | Gateway tests cover all nine listener, auth, definition, provider, pool metadata and PID-bound socket cases. |
| `helper/gateway_ops/tests.rs` | Helper gateway-operations tests port all eight cases, including ordered read positions, fixed error categories, non-200 statuses, truncation and cause mapping. |
| `tests/helper_access.rs` | Credentials tests cover promotion symlink/CAS, helper tests exercise imports, native preservation, export, config-ensure/no-op, all 17 verbs, legacy refusal, service-read removal, bound pool repair, restart, update, logs and unknown/present/absent socket cases. |
| `tests/helper_probe.rs` | Probe tests exercise the real WebSocket initialize/read sequence, access adoption, native refresh and unknown broker metadata. |
| `tests/helper_recovery.rs` | Recovery tests exercise all seven PID/publication/readback, stale link, destination and unknown socket controls. |
| `tests/recovery_safety.rs` | Recovery tests cover marker versus PID, connected readback, unknown relay/thread rows, absent owner refresh and uncertain socket discovery. Platform owns `m03_maintenance_grants_are_state_only`. |
| `tests/helper_validation_generation.rs` | Helper validation tests rotate the file between Usage and readback, across both success and unauthorized replies. |
| `controller/sharing/wire_contract.rs` | Controller owns cross-engine orchestration. The helper exposes actual export/import wire results for the composed fixture. |

## Needed from other phases

- Platform supplies the validated helper launch context, granted needs,
  broker-backed `core::RuntimePort`, checked profile-socket metadata, RPC
  descriptor admission, bounded fixed operations and executable entrypoints.
  The helper uses injected ports throughout.
- `gateway::valid_platform_pid` mirrors the Rust target-specific PID range
  for parsing local evidence. The platform independently verifies the selected
  process, bound socket and destination before publication.
- Platform owns the OS-level worker/grant assertions in
  `platform_gateway_health`, `credential_confinement`, `maintenance_confinement`,
  `gateway_reload_confinement`, `pool_repair_confinement`, `fixed_effects`
  and `platform_grants`. These fixtures need the platform worker and its
  enforced launch policy.
- Controller owns account selection, durable reservations, escalation, release
  and notification policy, and the controller side of the export-to-import test.
- Phase 0 supplies configure presets only. Build and run CTest in the matching
  configured directory. macOS ARM64 execution is via the hosted CI job.
