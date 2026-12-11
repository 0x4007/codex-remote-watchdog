# C++ Phase 3

The behavior oracle is the Rust tree at `b9a85ad5051588d12368c60b26e716704e1fc02e`.
After a restart, read this checklist and `git log --oneline` before resuming.

## Checklist

- [x] Map the Rust modules, tests, frozen dependencies and platform boundary.
- [x] Port credential policy, identity, bindings, promotion and access operations.
- [x] Port gateway health, listener evidence and recovery eligibility.
- [x] Check credential-backend TOML parsing under ASan/UBSan, including invalid bare keys and multiline Unicode values.
- [x] Port the helper engine, all 17 verbs and keys-only config repair.
- [x] Compare the offline tests with the Rust oracle.
- [x] Verify Linux ARM64 Debug, Release, sanitizers and the changed-path budget.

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
| | `helper/gateway_ops.rs`, `helper/gateway_ops/diagnostics.rs` | `helper/gateway_ops.hpp`, `helper/diagnostics.hpp` | Ordered upstream, capacity and identity reads with bounded diagnostics, reload reservation and confirmation, bound primary consumer repair and readback. |

The account registry supplies validated profile IDs and discovered paths.
Its `retired-accounts/<id>` marker withholds a named profile from discovery.
Only primary participates in the access-sharing vocabulary. The December
10 entry in `DECISIONS.md` retires Ubiquity. At this revision the October
14 and October 20 decisions and the Rust import path specify a stable owner,
independent native refresh chains, identity checks and destination CAS.
An unbound primary can acquire an owner. An external primary can rotate
its leaf from the same owner. A different owner is refused, and a managed
destination keeps its native chain even when access validation would fail.

Credential import validates the candidate, then locks the existing destination
directory across the generation/owner readback, pending binding, 0600 rename
and committed binding. Competing helpers use the same inode even after a
store replacement. The atomic promotion fixture checks a losing concurrent
import and readback of both owner records. A new primary store requires true
absence. Registry discovery supplies its existing alias when present.

`dispatch` receives a validated launch context, an immutable helper request,
a `core::RuntimePort` and a clock. The request and the launch must name the
same invocation. The socket, HTTP and process interfaces accept the frozen
request variants. Config repair holds a directory lock, parses the document,
and inserts missing assignments at offsets in the original TOML. On a change
it backs up the original bytes beside the config and preserves permissions.
A second call returns an empty `changed` array without touching the file.
On an edited file the writer retains child-table comments, dotted-key
spacing and multiline string bytes. It keeps existing interleaved
assignments in source order. Rust's TOML formatter can regroup those
assignments and place a newly materialized table earlier in a modified document.

## Rust test mapping

Paths in the second column are relative to `cpp/tests/`. Each ported doctest
retains the Rust function name unless a different name is given.

| Rust test source under `native/` | C++ fixture or owner |
| --- | --- |
| `tests/credentials_ssh.rs` | `credentials/credentials_test.cpp` has both `access_only_*` cases. `io/ssh_test.cpp` has `all_seventeen_helper_invocations_freeze_typed_ssh_argv` and `m04_missing_destination_sentinel_is_only_an_import_expected_hash`. `core/core_test.cpp` has `malformed_or_free_form_helper_arguments_are_denied`. |
| `tests/amendment_f.rs` | `credential_debug_redacts_tokens_and_envelope_auth` is in `credentials/credentials_test.cpp`. The other ten cover foundation types, entrypoints and grants. See [Phase 1](PHASE1.md#mixed-suites-and-fixture-entries). |
| `tests/helper_baseline.rs` | `credentials/credentials_test.cpp` and `gateway/health_test.cpp` split `h_owned_baseline_cases_match_the_authoritative_typescript_values` by operation, both reading `verification/baseline.json`. The credentials file also has `access_projection_is_exact_and_never_carries_a_refresh_capable_secret`. The gateway file has `gateway_genuine_positive_joins_prove_drift_healthy_independent_and_bound_owner` and `persisted_capacity_is_fresh_only_with_matching_source_observation`. |
| `tests/gateway_contract.rs` | All nine cases in `gateway/gateway_contract_test.cpp`, including PID-bound socket evidence and launchd definition eligibility. |
| `src/helper/gateway_ops/tests.rs` | All eight cases in `helper/gateway_ops_test.cpp`, including both read positions, every runtime error class, non-200 status, truncation and cause mapping. |
| `tests/helper_access.rs` | All 22 cases in the table below. |
| `tests/helper_probe.rs` | All four cases in `helper/probe_test.cpp`. The local Unix WebSocket fixture performs the actual upgrade, initialize, account, catalog, thread and relay exchanges. |
| `tests/helper_recovery.rs` | All seven cases in `helper/recovery_test.cpp`, including PID/publication/readback, stale link, regular destination and unknown socket controls. |
| `tests/recovery_safety.rs` | Six cases in `helper/recovery_safety_test.cpp`. The seventh, `m03_maintenance_grants_are_state_only`, inspects the platform's derived worker grants. |
| `tests/helper_validation_generation.rs` | `round1_validate_only_reports_digest_after_same_snapshot_readback` in `helper/validation_generation_test.cpp`, with both 200 and 401 replies and stable or replaced files. |
| `src/platform/tests.rs` | `helper/dispatch_test.cpp` covers the helper part of `real_engines_return_documented_degraded_evidence_without_mutations`. The controller job owns the cycle summary. |
| `src/controller/sharing/wire_contract.rs`, `owner_selection.rs` | `helper/helper_access_test.cpp` feeds actual helper export output to import and reads back the exact leaf. It also checks preservation of a native destination. `credentials/access_test.cpp` exercises stable-owner rotation and refusal. Controller owns export-result admission, malformed helper responses and candidate selection. |
| `tests/platform_gateway_health.rs` | `helper/gateway_ops_test.cpp` includes `gateway_pool_helper_preserves_capacity_budget_and_strict_health`, exercising the helper on in-budget and truncated capacity replies. Platform owns the broker, wire limits and confined worker. |
| `tests/gateway_reload_confinement.rs`, `tests/pool_repair_confinement.rs` | `helper/gateway_ops_reload_test.cpp` covers helper read/effect order, reservations, failures and file readback with recording ports in macOS Debug. Platform owns the actual confinement assertions. |

### Cases from `helper_access.rs`

| Rust function and C++ doctest | C++ file under `tests/` |
| --- | --- |
| `access_only_import_promotes_0600_leaf_and_never_the_refresh_token` | `helper/helper_access_test.cpp` |
| `native_chain_is_preserved_even_when_validation_would_be_invalid` | `helper/helper_access_test.cpp` |
| `export_projects_only_the_live_leaf_and_import_request` | `helper/helper_access_test.cpp` |
| `promotion_refuses_symlink_and_cas_changes_without_writing` | `credentials/access_test.cpp` |
| `config_ensure_adds_only_absent_keys_and_preserves_an_explicit_false` | `helper/config_test.cpp` |
| `all_seventeen_verbs_leave_the_unresolved_foundation_path` | `helper/helper_access_test.cpp` |
| `legacy_full_token_payloads_are_refused_before_any_usage_or_storage_effect` | `helper/helper_access_test.cpp` |
| `missing_service_read_is_reported_unknown_not_a_healthy_listener` | `helper/gateway_ops_test.cpp` |
| `gateway_pool_repair_uses_only_the_bound_primary_consumer` | `helper/gateway_ops_test.cpp` |
| `gateway_pool_repair_without_a_bound_external_consumer_is_not_attempted` | `helper/gateway_ops_test.cpp` |
| `restart_without_proven_stale_credential_evidence_spawns_no_launcher` | `helper/helper_access_test.cpp` |
| `restart_with_proven_stale_evidence_uses_only_the_fixed_launcher_port` | `helper/helper_access_test.cpp` |
| `managed_update_uses_the_selected_package_version_not_a_cli_or_latest_fallback` | `helper/helper_access_test.cpp` |
| `logs_returns_only_the_requested_nonempty_tail` | `helper/helper_access_test.cpp` |
| `inspect_keeps_unknown_socket_state_explicit` | `helper/helper_access_test.cpp` |
| `unknown_socket_state_never_starts_an_owner_or_counts_idle` | `helper/helper_access_test.cpp` |
| `import_unknown_metadata_never_validates_or_promotes` | `helper/helper_access_test.cpp` |
| `import_present_but_local_hidden_requires_destination_identity` | `helper/helper_access_test.cpp` |
| `adopt_unknown_metadata_never_reports_stored_for_startup` | `helper/helper_access_test.cpp` |
| `adopt_genuine_absence_refuses_the_primary_consumer` | `helper/helper_access_test.cpp` |
| `adopt_present_but_local_hidden_takes_rpc_path` | `helper/helper_access_test.cpp` |
| `missing_record_presence_does_not_start_or_stop_a_native_owner` | `helper/helper_access_test.cpp` |

## Verification

| Linux ARM64 build | Compiler and standard library | Result |
| --- | --- | --- |
| `linux-arm64-debug` | GCC 16.0.1, libstdc++ | 21/21 CTests passed |
| `linux-arm64-release` | GCC 16.0.1, libstdc++ | 21/21 CTests passed |
| Debug with ASan and UBSan | Clang 21.1.8, libc++, `-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer` | 21/21 CTests passed |

The three libraries compiled with the repository's warning-as-error flags.
On Linux, `credentials.foundation` runs 18 doctest cases, `gateway.contracts`
runs 12, and `helper.verbs` runs 57. All 12 public headers also compiled
individually with the public include directory.

From `cpp/`, the preset builds used the following commands.

```sh
set -e
for preset in linux-arm64-debug linux-arm64-release
do
    cmake --preset "$preset"
    cmake --build "build/$preset" --parallel 2
    ctest --test-dir "build/$preset" --output-on-failure
done
```

The Rust oracle passed 85 focused tests with its target directory at
`cpp/build-rust/`. The integration targets `amendment_f`, `credentials_ssh`,
`gateway_contract`, `helper_access`, `helper_baseline`, `helper_probe`,
`helper_recovery`, `helper_validation_generation` and `recovery_safety`
ran 70 cases in total.
The library filters `helper::gateway_ops::tests`, `controller::sharing::wire_contract`,
`controller::sharing::owner_selection` and
`platform::tests::real_engines_return_documented_degraded_evidence_without_mutations`
ran 8, 3, 3 and 1 respectively. The Rust target directory was removed.

Offline differential checks covered 1,468 credential cases. Config repair
matched pinned `toml_edit` output byte-for-byte for 1,020 generated TOML
documents. A further 518 interleaved layouts produced the same parsed values
and 161 of those also matched byte-for-byte. Build-only negative controls
removed the destination lock, nonregular destination check, retirement check,
explicit-false preservation, idle pagination check, connected-relay readback,
cooldown write and gateway service-read check. The corresponding tests failed
on those modified copies.

The diff from the pinned base changes 60 paths. The largest file is 21,058
bytes. The sole change outside the owned directories and this phase file is
the additive `add_subdirectory(src/helper)` in the top-level C++ build.

## Needed from other phases

- Platform implements `helper::HelperContext` with the validated invocation,
  target, home, discovered profile snapshot and effective worker grants. Its
  broker-backed `core::RuntimePort` supplies profile-socket metadata, RPC
  descriptor admission, bounded HTTP reads and fixed effects. Platform
  connects the executable entrypoint to `helper::dispatch` and owns exit codes.
- The effective `GatewayReload` worker grant includes `service_read` in
  addition to its verb-table needs, as in `native/src/platform.rs`.
  `HelperContext::allows` must expose that effective grant so the helper
  can collect the listener evidence before attempting a reload.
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

## Follow-ups from Rust main after this port

This bundle was cut before these Rust main commits; they are not ported here and belong to the Phase 5/6 scope.

- `b5dfe41` (PR #3) and `8a21147` (PR #4): owner takeover/handover changes in credential access and inspection, helper credential operations, and broker home authorization.
- `a7ea9d8` (PR #7), `d87fd93` (PR #9) and `d2baa7f` (PR #10): the fixed `gateway-ensure` and `gateway-restart` helper verbs, their broker operations, gateway read changes, and the VPS health-200-over-wrapped-lsof rule.
