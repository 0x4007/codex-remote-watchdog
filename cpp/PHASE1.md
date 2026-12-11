# C++ Phase 1

Base `e24b595fe7ac949e6c8ee349e48b104089896761` on `cpp-port`.
After a restart, read this checklist and `git log --oneline` before resuming.
The behavior oracle is the Rust source at the base revision. Phase 0 supplies
the account registry, compiler flags, doctest, presets and parity fixtures.

## Interface plan

Paths below are relative to `include/watchdog/`. Consumers link the named
static CMake target. Dependencies run from state and I/O to core, and from
core to accounts. The later engines consume typed ports synchronously. The
adapter performing an effect owns its deadline and resource cleanup.

| Rust module | Library | Public headers | Types and operations |
| --- | --- | --- | --- |
| `lib`, shared wire primitives | `watchdog_core` | `core/core.hpp`, `core/result.hpp`, `core/json.hpp` | C++20 typed success/error results and owning JSON values. Parse with simdjson. Preserve typed struct field order, sort serde map keys, retain full-width integers. |
| `host` | `watchdog_core` | `core/host.hpp` | Closed `HostId` (VPS, Mac), separate local Pi execution target, host config, timers, checked `ReleasePin`, native release resolution. Profile operations use the registry's validated `accounts::ProfileId` and discovered paths. |
| `verb` | `watchdog_core` | `core/verb.hpp` | Ordered 17-verb vocabulary, `VerbNeed`, `permissions_for`, validated `HelperInvocation` parsing and canonical remote arguments. |
| `protocol`, helper request | `watchdog_core` | `core/protocol.hpp`, `core/helper_call.hpp` | Probe, catalog, validation and version reports, tri-state optional fields, classification, typed JSON conversion, flattened `HelperEnvelope`. The broker JSON `HelperCall` contains a target, canonical invocation and bounded stdin. The process entry receives argv/stdin and returns JSON. |
| `runtime`, process/RPC port types | `watchdog_core` | `core/runtime.hpp`, `core/process.hpp`, `core/rpc.hpp` | Pure virtual clock, filesystem, process runner, RPC session and engine runtime contracts, typed network and fixed operations, `NativeIdentity`, `HelperRun`, redacted errors and diagnostics. Share the notification and decision data types across targets. |
| `state` | `watchdog_state` | `state/state.hpp` | `WatchdogState`, `FileStateStore`, RAII cycle lock, load/save, due hosts and slots, repair attempt/failure bookkeeping, sharing receipts and validation cache. Additive schema 1 retains flattened fields and legacy records. |
| `notifications` | `watchdog_state` | `state/notifications.hpp` | Stable issue keys and payload builders, `NotificationCooldown`, injected delivery. Hold the ledger lock from read through callback and atomic success receipt. |
| `router` | `watchdog_state` | `state/router.hpp` | Fixed reason mapping, decision endpoint/model constants, typed request builder, answer parser and pure `resolve_repair`. The controller owns attempt reservation and evidence checks before effects. |
| `process` | `watchdog_io` | `io/process.hpp`, `io/fd.hpp` | POSIX runner for `ProcessSpec`, capped stdout/stderr, total deadline, process group cleanup, single inherited worker descriptor. |
| `rpc` | `watchdog_io` | `io/rpc.hpp` | `RpcSession::connect_unix` and `from_stream` share the WebSocket upgrade. Request IDs, initialize/initialized ordering, notifications, close and absolute request deadlines follow the Unix app-server protocol. |
| `ssh` | `watchdog_io` | `io/ssh.hpp` | Pure `ssh_argv`, pinned per-host helper path, literal SSH options, selected VPS wrapper and write paths. |

Fresh state omits additive optional maps and emits the empty credential and
refresh ledgers. On loading an old state, five fixed faults across two hosts
inherit a positive legacy repair timestamp exactly once. Receipt migration
uses the original successful delivery timestamp. The open router fixture
uses the gateway decisions route and a 0.60 action threshold.

## Checklist

- [x] Read repository and Rust contracts, inspect the Phase 0 build and registry, plan the interfaces.
- [x] Pin and verify the four vendored dependencies and wire system dependency discovery.
- [x] Implement and test core contracts.
- [x] Implement and test state, notifications and routing.
- [x] Implement and test process, Unix RPC and SSH argument construction.
- [x] Run the focused Rust oracle and export synthetic wire fixtures.
- [x] Record the Rust to C++ test mapping.
- [x] Document the frozen interfaces for the three consuming phases.
- [x] Verify Debug and Release, inspect compiler warnings, whitespace and changed paths.

## Needed from Phase 0 owner

The four presets currently configure build directories. The workflow builds
and runs CTest by directory. Matching build/test presets would also enable
`cmake --build --preset <name>` and `ctest --preset <name>`. There is no
sanitizer preset.

Linux uses the system OpenSSL development package. For an image without it,
the Linux job's install command is `sudo apt-get install -y cmake ninja-build g++ libssl-dev`.
The macOS socket adapter can use CommonCrypto from the SDK. Subsequent phases
can link `watchdog_asio` when standalone Asio is installed (`libasio-dev` on
Ubuntu or `brew install asio` on macOS).

## Dependency verification

The four pinned release archives were downloaded once. Each vendor directory
records the archive URL, version, SHA-256 and source selection in
`PROVENANCE.md`. CMake configures from the checked-in sources. The Linux
Debug and Release dependency builds passed the 15 existing CTests. A local
consumer compiled all four public headers and exercised URL parsing, HTTP
parser initialization, JSON parsing and TOML parsing in memory.

| Target | Pinned source | Consumer header |
| --- | --- | --- |
| `watchdog_simdjson` | simdjson v3.12.3 | `<simdjson.h>` |
| `watchdog_ada` | ada v3.2.7 | `<ada.h>` |
| `watchdog_llhttp` | llhttp release/v9.3.0 | `<llhttp.h>` |
| `watchdog_tomlplusplus` | toml++ v3.4.0 | `<toml++/toml.hpp>` |

## Rust oracle

The following selectors passed on Linux ARM64 with `CARGO_BUILD_JOBS=2` and
`CARGO_TARGET_DIR="$PWD/cpp/build-rust"`. Each row uses
`cargo test --locked --offline --manifest-path native/Cargo.toml`.

| Selector | Tests passed |
| --- | ---: |
| `--test state_roundtrip --test notification_cooldown --test router_protocol --test process_bounds --test rpc_unix --test protocol_redaction` | 50 |
| `--test amendment_f` | 11 |
| `--test credentials_ssh -- all_seventeen_helper_invocations_freeze_typed_ssh_argv malformed_or_free_form_helper_arguments_are_denied m04_missing_destination_sentinel_is_only_an_import_expected_hash` | 3 |
| `--lib host::tests::retired_ubiquity_is_not_in_the_active_profile_set` | 1 |
| `--lib platform::transport::tests::system_one_request_keeps_the_exact_typed_shape` | 1 |
| `--test ipc_reply original_request_controls_http_body_allowance_and_flags_cannot_upgrade_it` | 1 |
| `--test platform_grants` | 11 |
| `--test helper_probe -- probe_performs_the_real_upgrade_initialize_read_only_round_trip probe_metadata_error_is_helper_error_not_daemon_absent` | 2 |

An offline fixture generator linked the same compiled Rust crate and its
locked `serde_json`. It serialized synthetic values with
`serde_json::to_vec_pretty` for the probe report, the full ordered verb/need
table, a schema-1 state with an attempt, the gateway decision request and a
provider failure alert. The number corpus pairs each input spelling with its
serialized `serde_json::Value`, or null for a parse error. The generated Cargo
target directory was removed after verification.

## Rust to C++ test mapping

The last column gives both case names when they match. Run the CTest entry
in the middle column, or select the named case with doctest. Rust suites
are the files of the same name under `native/tests/` except where a source
module is named explicitly. The foundation modules contain one inline test
in `host.rs`.

| Rust suite | CTest entry | Rust test name → identical C++ case name |
| --- | --- | --- |
| `native/src/host.rs` | `core.contracts` | `retired_ubiquity_is_not_in_the_active_profile_set` |
| `amendment_f` | `core.contracts` | `release_layout_is_full_sha_platform_scoped_and_symlink_safe` |
| `amendment_f` | `core.contracts` | `local_pi_is_an_execution_target_not_a_model_host` |
| `amendment_f` | `core.contracts` | `closed_network_requests_and_diagnostics_are_secret_redacted` |
| `amendment_f` | `core.contracts` | `helper_run_keeps_timeout_truncation_missing_and_valid_states_distinct` |
| `amendment_f` | `core.contracts` | `verified_socket_shape_is_narrow` |
| `amendment_f` | `state.foundation` | `notification_profile_contract_is_slash_based_and_key_shape_stays_stable` |
| `credentials_ssh` | `io.adapters` | `all_seventeen_helper_invocations_freeze_typed_ssh_argv` |
| `credentials_ssh` | `core.contracts` | `malformed_or_free_form_helper_arguments_are_denied` |
| `credentials_ssh` | `io.adapters` | `m04_missing_destination_sentinel_is_only_an_import_expected_hash` |
| `router_protocol` | `state.foundation` | `fixed_repair_reasons_never_consume_a_model_answer` |
| `router_protocol` | `state.foundation` | `open_case_threshold_defers_low_confidence_and_accepts_confident_choice` |
| `router_protocol` | `state.foundation` | `malformed_or_out_of_range_model_answers_defer` |
| `router_protocol` | `state.foundation` | `repair_decision_fixture_matches_the_rule_boundary` |
| `router_protocol` | `state.foundation` | `repair_decision_route_is_the_ubiquity_gateway_decisions_surface` |
| `router_protocol` | `state.foundation` | `model_request_is_typed_and_carries_no_credentials` |
| `router_protocol` | `core.contracts` | `probe_wire_fields_keep_null_optional_and_unknown_values` |
| `router_protocol` | `core.contracts` | `usage_profile_uses_the_frozen_wire_token` |
| `router_protocol` | `core.contracts` | `tri_state_probe_options_preserve_absent_null_and_value` |
| `protocol_redaction` | `core.contracts` | `helper_envelope_debug_redacts_all_values_unknown_keys_and_operations` |
| `protocol_redaction` | `core.contracts` | `helper_envelope_debug_keeps_only_recognized_operation_and_safe_counts` |
| `protocol_redaction` | `core.contracts` | `helper_envelope_serialization_remains_the_exact_wire_shape` |
| `state_roundtrip` | `state.foundation` | `schema1_roundtrip_preserves_counters_identity_and_unknown_fields` |
| `state_roundtrip` | `state.foundation` | `older_host_objects_gain_defaults_without_losing_unknown_data` |
| `state_roundtrip` | `state.foundation` | `due_and_next_slot_advance_are_wall_clock_bounded` |
| `state_roundtrip` | `state.foundation` | `fresh_state_serializes_explicit_empty_ledger_maps` |
| `state_roundtrip` | `state.foundation` | `legacy_repair_agent_seeds_each_fixed_key_once_then_keys_are_isolated` |
| `state_roundtrip` | `state.foundation` | `decision_failure_run_roundtrips_with_the_repair_attempt` |
| `state_roundtrip` | `state.foundation` | `present_repair_attempts_map_is_not_reseeded_or_extended` |
| `state_roundtrip` | `state.foundation` | `gateway_grace_and_sharing_receipts_are_additive_optional_state` |
| `state_roundtrip` | `state.foundation` | `exclusive_lock_rejects_a_second_owner_and_releases_its_descriptor` |
| `state_roundtrip` | `state.foundation` | `validation_cache_keeps_only_the_newest_eight_generations` |
| `state_roundtrip` | `state.foundation` | `desired_cooldown_admission_is_true_true_true_false_at_one_wall_time` |
| `state_roundtrip` | `state.foundation` | `cycle_lock_real_process_contenders_share_one_admission_and_release_on_exit` |
| `state_roundtrip` | `state.foundation` | `cycle_lock_legacy_marker_is_never_reclaimed_even_when_old` |
| `state_roundtrip` | `state.foundation` | `cycle_lock_old_guard_never_deletes_a_replacement_inode` |
| `state_roundtrip` | `state.foundation` | `cycle_lock_refuses_symlinks_nonregular_and_nonprivate_files` |
| `notification_cooldown` | `state.foundation` | `successful_send_holds_six_hours_and_exact_boundary_sends_again` |
| `notification_cooldown` | `state.foundation` | `failed_send_consumes_no_window_and_retry_is_independent` |
| `notification_cooldown` | `state.foundation` | `legacy_credential_alert_receipt_is_migrated_at_its_original_time` |
| `notification_cooldown` | `state.foundation` | `corrupt_ledger_refuses_delivery_before_send` |
| `notification_cooldown` | `state.foundation` | `seed_merges_receipts_without_moving_time_backwards` |
| `notification_cooldown` | `state.foundation` | `issue_keys_group_identity_and_fixed_fault_category` |
| `notification_cooldown` | `state.foundation` | `repair_and_credential_payloads_keep_fixed_safe_text` |
| `notification_cooldown` | `state.foundation` | `update_failure_alert_is_actionable_safe_and_stable_per_host` |
| `notification_cooldown` | `state.foundation` | `gateway_decision_failure_alert_is_safe_and_unique_per_durable_attempt` |
| `process_bounds` | `io.adapters` | `actual_child_stdin_stdout_and_nonzero_status_are_observed` |
| `process_bounds` | `io.adapters` | `actual_child_deadline_kills_and_reaps` |
| `process_bounds` | `io.adapters` | `actual_child_output_is_bounded_while_excess_is_drained` |
| `process_bounds` | `io.adapters` | `total_deadline_kills_owned_group_and_background_descendant` |
| `process_bounds` | `io.adapters` | `successful_parent_exit_cleans_descendant_holding_pipe_handles` |
| `process_bounds` | `io.adapters` | `stderr_cap_applies_to_a_successful_child` |
| `process_bounds` | `io.adapters` | `exactly_one_inherited_descriptor_is_installed_at_the_worker_fd` |
| `rpc_unix` | `io.adapters` | `real_unix_upgrade_uses_localhost_without_extensions_and_preserves_rpc_order` |
| `rpc_unix` | `io.adapters` | `read_deadline_terminates_a_stalled_unix_fixture` |
| `rpc_unix` | `io.adapters` | `disconnect_is_reported_not_hung` |
| `rpc_unix` | `io.adapters` | `oversized_inbound_message_is_a_protocol_error` |
| `rpc_unix` | `io.adapters` | `from_stream_uses_the_same_upgrade_with_a_broker_supplied_capability` |
| `rpc_unix` | `io.adapters` | `busy_notifications_ids_and_ping_pong_do_not_extend_request_deadline` |
| `native/src/platform/transport.rs` | `state.foundation` | `system_one_request_keeps_the_exact_typed_shape` |

### Mixed suites and fixture entries

| Rust test | C++ case or consumer phase | Coverage |
| --- | --- | --- |
| `amendment_f::process_and_request_debug_do_not_emit_raw_secret_bytes` | `helper_request_debug_does_not_emit_raw_secret_bytes` and `process_debug_does_not_emit_raw_secret_bytes` | The two diagnostics are covered in core and I/O. |
| `amendment_f::credential_debug_redacts_tokens_and_envelope_auth` | Credentials phase | The formatter under test belongs to the credentials-owned auth types. |
| `amendment_f::platform_entrypoints_are_no_arg_and_exact_seventeen_verbs` | `helper_grammar_accepts_exactly_seventeen_verbs` | The 17 valid invocations and invalid argv are core. Program entry and exit handling belongs to platform. Phase 0 smoke covers the unresolved exit code 78. |
| `amendment_f::cycle_listener_reads_map_only_to_read_capability` | `cycle_listener_reads_declare_service_read` | Covers the Cycle verb’s declared need. The fixed-operation grant and role predicates belong to platform. |
| `amendment_f::platform_handshake_rejects_mixed_protocol_identity` | `native_identity_rejects_mixed_protocol_identity` | Covers protocol and release compatibility. Platform supplies the role handshake. |
| `credentials_ssh::access_only_is_the_positive_control_and_legacy_credentials_are_refused` | Credentials phase | Tests the access-only classifier and credential-mutation policy. |
| `credentials_ssh::access_only_rejects_a_refresh_capable_or_unknown_auth_shape` | Credentials phase | Tests the credential projection and access-only envelope validator. |
| `state_roundtrip::cycle_lock_fixture_child` | `cycle_lock_fixture_child` (worker entry) | The four-process C++ contention case launches this worker and kills the winner to verify descriptor release. |
| `ipc_reply::original_request_controls_http_body_allowance_and_flags_cannot_upgrade_it` | `original_request_controls_core_http_body_allowance` | Covers the request-specific 256 KiB and 2 MiB caps. IPC reply enforcement belongs to the broker. |
| `platform_grants::all_seventeen_verbs_get_only_their_declared_endpoint_and_fixed_families` | `all verb needs match the Rust capability table in dispatch order` | The entire ordered input to the grant computation is compared byte-for-byte. Endpoint authorization and fixed operations belong to platform. |
| `platform_grants::removing_gateway_read_from_cycle_changes_the_grant_predicate` | `cycle_listener_reads_declare_service_read` | Includes the removal control on the declared verb needs. Platform owns the derived worker grant. |
| `helper_probe::probe_performs_the_real_upgrade_initialize_read_only_round_trip` | `probe_facts_preserve_synthetic_read_only_observation_values` and `real_unix_upgrade_uses_localhost_without_extensions_and_preserves_rpc_order` | Covers the report and Unix transport. The helper chooses and orders individual catalog/account/thread reads. |
| `helper_probe::probe_metadata_error_is_helper_error_not_daemon_absent` | `probe_facts_preserve_synthetic_read_only_observation_values` | Covers the returned report status. The helper maps its socket observation to the report. |

The active-profile fixture applies the Phase 0 retirement marker to the same
three account names. The registry returns the two active IDs in its published
sort order. The unknown-profile argv fixture rejects `not-a-profile`
against that active snapshot. For the SSH import sentinel test the typed
C++ constructor rejects each explicit malformed hash before argv construction.

### Integration boundaries

The following Rust suites use foundation types to set up a higher-level
operation. Their outcome assertions belong to the listed consumer phase.

| Rust suites | Operation under test |
| --- | --- |
| `controller_cycle`, including `observation_contracts`, `round1_controller`, `update_recovery`, and inline controller tests | Cycle policy, reservations before effects, escalation, update, sharing, successful delivery and event logging. State, router, alert and RPC inputs are covered above. |
| `helper_access`, `helper_baseline`, `helper_probe`, `helper_recovery`, `helper_validation_generation`, `recovery_safety`, `gateway_contract` and inline helper tests | Helper verb bodies, credential-policy decisions, readback and gateway diagnosis. The direct probe report assertions are listed above. |
| `platform_broker`, `platform_grants`, `ipc_reply`, `platform_entrypoints`, `platform_gateway_health`, `platform_socket_capability` and inline platform tests | Role/nonce authorization, bounded transport replies, worker isolation, entrypoints and descriptor transfer. The shared verb table, helper call, identity, reply caps and Unix stream upgrade have offline foundation coverage. |
| `confinement_linux`, `confinement_macos`, `credential_confinement`, `gateway_reload_confinement`, `maintenance_confinement`, `pool_repair_confinement`, `fixed_effects` | Enforced host permission sets and actual fixed effects, including controller-role lock grants. |
| `platform_release`, `release_abi` | Artifact verification, ABI checks and release selection. Foundation covers pins, ancestry and target-specific helper paths. |

## Final verification

Linux ARM64, CMake 4.5.1 and Ninja built all three libraries and the four
Phase 0 programs. The 15 Phase 0 CTest entries and all three foundation
entries passed. The foundation entries ran 31 core, 45 state and 23 I/O
doctest cases. The Rust oracle selectors above passed 80 tests.

| Local configuration | Result |
| --- | --- |
| GCC 16.0.1 / libstdc++, ARM64 Debug and Release presets | 18/18 CTests in each configuration. All 30 foundation compilation commands carried `-std=c++20 -Wall -Wextra -Wshadow -Wconversion -Werror`. Both builds were warning-free. |
| GCC 13.4.0 / libstdc++, Debug and Release | 18/18 CTests in each configuration. A separate Release build with `WATCHDOG_BUILD_TESTS=OFF` built the libraries and programs. |
| Clang 21.1.8 / libc++ 21, Debug with AddressSanitizer and UndefinedBehaviorSanitizer | 18/18 CTests. |
| macOS ARM64 | Runtime verification awaits the hosted CI job after a push. |

The preset verification commands from `cpp/` were

```sh
for profile in linux-arm64-debug linux-arm64-release; do
  CXX=g++-16 cmake --preset "$profile" &&
    cmake --build "build/$profile" --parallel 2 &&
    ctest --test-dir "build/$profile" --output-on-failure || exit 1
done
```

The Clang build additionally used `-stdlib=libc++` for C++ and
`-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer`
for C and C++. Offline differential checks matched the Rust serializer on
4,007 numeric and scalar inputs and 5,123 structural, Unicode and malformed
inputs. The tracked verb table, probe, state, request and notification
fixtures also compare the exact serialized bytes.

Build-only negative controls exercised the Cycle service-read need, active
profile validation precedence, unknown-field equality, both OS locks, child
group cleanup, descriptor isolation and the supplied Unix stream check.
Removing each guard made its targeted test fail. State and notification
fixtures exercised contention with independent callers and a killed cycle
lock owner.

Each of the three library commits was built and tested from its staged
source tree. The base-to-head path audit found only the assigned paths. All 68
vendored source and license files matched their release archives byte for
byte. The authored diff passed `git diff --check`. The upstream generated
`llhttp.c` contains 146 lines with trailing whitespace and retains its
original bytes.
