# C++ Phase 4 — controller

Base `b9a85ad5051588d12368c60b26e716704e1fc02e` on `cpp-port`. After a restart, read this checklist and `git log --oneline`. The controller library runs one admitted cycle. The release entry point, service confinement, helper and broker belong to their respective phases.

## Checklist

- [x] Map the Rust modules, foundation interfaces, dependent services and individual tests.
- [x] Build the controller target, public contracts and trusted observation decoder.
- [x] Port diagnostics and verify closed output against the Rust fixtures.
- [x] Port validation, sharing and daily refresh with synthetic helper exchanges.
- [x] Port updates, repair routing and alerts with durable attempt and delivery fixtures.
- [x] Integrate the complete cycle, cadence, readbacks, receipts and failure debounce.
- [x] Port the worker journal and its output and exit-code tests.
- [x] Run the Rust oracle, Debug and Release CTests, sanitizer checks and path audit.

## Module map

`watchdog_controller` extends the Phase 0 static library. It links `watchdog_state`, `watchdog_io` and their core and account dependencies. The public headers are under `cpp/include/watchdog/controller/`. Include `controller.hpp` for `run_cycle`, `ControllerError`, `CycleSummary` and `CycleEvent`, and `journal.hpp` for worker output. The platform can supply the frozen `RuntimePort` directly or implement the five operations in `ports.hpp`. The module headers `model.hpp`, `sharing.hpp` and `maintenance.hpp` expose the observation, sharing and maintenance contracts.

| Rust source under native/src | C++ source / header | Contract |
| --- | --- | --- |
| controller.rs, controller/engine.rs | engine.cpp, ports.cpp, services.cpp, controller.hpp, ports.hpp | Hold the cycle lock from admission through final persistence. Advance due hosts independently. Retain aggregate health and typed observations, recover the relay, reserve gateway reload, orchestrate maintenance and return the safe cycle summary. |
| controller/model.rs | model.cpp, model.hpp | Validate operation, protocol, process outcome and report before accepting facts. Decode observed profiles, pool, listener, account health, versions and validation. |
| controller/diagnostics.rs, diagnostics/auth_health.rs | diagnostics.cpp, auth_health.cpp and their private headers | Emit bounded, closed diagnostic fields for each observation. Preserve absent, malformed, timed-out, denied and unhealthy states. |
| controller/validation.rs, validation/generation_tests.rs | validation.cpp, sharing.hpp | Select a donor and its profile together. Reuse the half-hour generation cache and require matching validated digest and profile before storing a verdict. |
| controller/sharing.rs, sharing/owner_selection.rs, sharing/wire_contract.rs | sharing.cpp, sharing_wire.cpp, digest.cpp, sharing.hpp | Validate an owner-bound access-only projection, source identity and exact leaf. Use helper CAS, adopt and independent readbacks. Record the share separately from the pool result. |
| controller/refresh.rs | refresh.cpp, sharing.hpp | Select at most one most-overdue native owner, retain pin and freshness checks, reserve its daily window before contact. |
| controller/update.rs | update.cpp, maintenance.hpp | Parse stable releases, read the Pi version for fleet reporting, verify updates/readbacks on supervised hosts, and back off failed attempts for 5, 10, 20, 40 and 60 minutes. |
| controller/repair.rs | repair.cpp, maintenance.hpp | Rank outstanding faults, debounce transient observations, reserve each host/fault before routing, invoke the typed router at the 0.60 gate and record the outcome. |
| controller/alerts.rs | alerts.cpp, maintenance.hpp | Group credential diagnoses by account, preserve silence policy and seed/commit successful-delivery receipts through the foundation ledger. |
| controller/gateway_alert.rs | gateway_alert.cpp, maintenance.hpp | Join validated native identities to failing gateway accounts. Keep an outage pending across grace, send failure and ledger suppression. |
| bin/run-controller.rs worker journal | journal.cpp, journal.hpp | Write one newline-terminated public projection per event, flush stdout, and map the cycle or output failure to the worker exit code. |

The state and notification libraries own schema-1 serialization, filesystem modes, atomic saves and both OS locks. The engine holds the permanent cycle lock across the final save. The notification ledger holds its separate delivery lock across send and successful receipt. The controller dispatches the fixed helper vocabulary. The open relay repair is the sole caller of the typed decision service.

`refreshAttempts` retains the per-host/profile daily reservation. `accessOwners` and `sharingReceipts` retain the selected owner and the independent sharing and pool outcomes. The host slots carry `updateFailures`, `consecutiveUnobservableFailures` and `consecutiveRelayErrored`. Each `repairAttempts` host/fault record carries its attempt time, `consecutiveDecisionFailures` and `decisionFailureAlerted`.

## Needed from other phases

- Platform supplies the pinned helper transport for the local Pi and the two supervised hosts. It enforces the invocation and deadline, returns the complete process result, and implements stable-release lookup, typed repair decision, notification delivery and the read-only local CLI version operation. The worker entry point calls `finish_worker_cycle(run_cycle(store, effects, clock), std::cout)` after confinement and broker bootstrap. Platform owns the supervisor's fixed stderr messages and the worker's SIGPIPE disposition so a broken output pipe reaches the worker's write-error handling.
- Helper supplies sanitized cycle, probe, inspect and generation-bound validation reports, the pinned access-only export/import/adopt protocol and the fixed repair verbs. Its metadata, CAS, native-owner, idle, launcher and readback checks remain authoritative at the host. The controller only consumes the helper's returned evidence.
- The private adapter in `sharing_wire.cpp` implements the credential module's access envelope and exact leaf encoding at the controller boundary. Both sides use the same source digest, leaf digest and account/user identity hashes. `digest.cpp` binds SHA-256 to the system OpenSSL or macOS CommonCrypto implementation.
- A managed-package reload after a stable version readback calls the helper's fixed restart verb. The host helper verifies stale-credential evidence, idle state, its durable cooldown and the post-restart round trip. A model-routed restart defers under the Rust host-local policy. When stale evidence is absent or false, the deferral names the missing evidence as required by `AGENTS.md`.
- The account registry supplies validated IDs and discovered membership. The helper should carry the discovered silence flag in profile observations. Older reports retain the Rust silence convention. The frozen schema-1 binding admits primary as the shared external consumer.
- The helper reports the current access owner with each consumer. A new helper-confirmed binding takes precedence over the previous state entry. An unbound consumer can select a validated, same-account native owner on the VPS, Pi or Mac. The base's M04 fixtures require an established consumer to keep its binding when its owner is absent or invalid. The access-only policy is recorded on October 14, and the December 10 entry retires the Ubiquity profile.

## Rust to C++ tests

Each name below maps to an identically named doctest in the `controller.contracts` CTest entry. The state, notification and router suites in Phase 1 also run in the full build. The C++ fixtures use recording ports. The observation corpus contains 20 responses from the Rust helper operating on synthetic inputs, with temporary home prefixes normalized to `/fixture/home`. The sharing transcript captures the exact export/import requests, the promoted leaf with mode `0600`, and the before/after store hashes on refusal. The cancellation fixtures interrupt the synchronous C++ port after reading its reservation from disk and reenter with a fresh runtime.

### `native/src/controller/diagnostics/tests.rs`

[diagnostics_test.cpp](tests/controller/diagnostics_test.cpp)

- `runtime_and_process_failures_have_distinct_safe_categories`
- `envelope_and_health_classes_remain_distinct`
- `supervisor_broker_and_child_facts_are_closed_and_bounded`
- `auth_health_cause_and_read_outcomes_are_closed_and_bounded`
- `secret_sentinels_never_serialize`
- `diagnostic_record_conservative_maximum_serializes_closed`

### `native/src/controller/repair.rs`

[maintenance_test.cpp](tests/controller/maintenance_test.cpp)

- `catalog_missing_model_is_a_fixed_config_repair`

### `native/src/controller/sharing/owner_selection.rs`

[sharing_test.cpp](tests/controller/sharing_test.cpp)

- `m04_usable_established_owner_survives_a_fresher_alternate`
- `m04_unusable_established_owner_never_rebinds_to_an_alternate`
- `m04_unbound_consumer_retains_fresh_same_account_selection`

### `native/src/controller/sharing/wire_contract.rs`

[sharing_wire_test.cpp](tests/controller/sharing_wire_test.cpp)

- `actual_helper_export_is_accepted_then_actual_helper_import_promotes_exact_leaf`
- `malformed_missing_wrong_op_failed_and_old_raw_wire_are_refused`
- `actual_helper_import_preserves_a_native_destination`

### `native/src/controller/update.rs`

[maintenance_test.cpp](tests/controller/maintenance_test.cpp)

- `update_plan_keeps_current_hosts_quiet_and_combines_both_faults`
- `release_location_and_stable_version_guards_match_the_deployed_contract`
- `failed_updates_back_off_and_only_count_when_the_cli_reaches_the_release`

### `native/src/controller/validation/generation_tests.rs`

[validation_test.cpp](tests/controller/validation_test.cpp)

- `round1_rotated_generation_never_poisoned_old_generation_cache`
- `round1_missing_wrong_profile_or_unknown_digest_stays_uncached`
- `round1_matching_generation_caches_once_for_exact_donor_profile`

### `native/src/controller/validation.rs`

[validation_test.cpp](tests/controller/validation_test.cpp)

- `m04_preferred_donor_retains_its_own_profile`

### `native/tests/controller_cycle.rs`

[engine_test.cpp](tests/controller/engine_test.cpp)

- `healthy_due_cycle_is_silent_and_persists_independent_host_progress`
- `helper_failure_envelope_cannot_be_read_as_a_successful_probe`

[maintenance_test.cpp](tests/controller/maintenance_test.cpp)

- `gateway_outage_uses_persisted_grace_failed_send_retries_then_recovery_is_silent`
- `gateway_recurrence_stays_pending_until_delivery_succeeds`
- `repair_cooldowns_are_isolated_per_host_and_fault`
- `repair_model_events_identify_d1_and_preserve_deferral_and_cooldown`
- `deterministic_repair_reason_never_calls_the_model`
- `repair_reservation_save_failure_prevents_model_and_helper_effects`
- `repair_reserved_on_disk_survives_cancelled_routing`
- `repair_reserved_cooldown_survives_failed_final_save_for_every_outcome`

[sharing_cycle_test.cpp](tests/controller/sharing_cycle_test.cpp)

- `native_destination_is_never_replaced_even_when_a_valid_owner_exists`
- `successful_share_survives_a_separate_pool_failure`
- `validation_cache_reuses_one_generation_without_a_second_helper_probe`
- `m04_validation_uses_the_selected_donor_profile_and_generation_cache`

[debounce_test.cpp](tests/controller/debounce_test.cpp)

- `gateway_auth_drift_is_degraded_and_alerted_without_a_restart`
- `healthy_independent_gateway_account_stays_ok_and_silent`
- `failed_gateway_decision_attempts_alert_only_on_second_consecutive_failure`
- `decision_failure_run_survives_unobserved_and_graceful_skip_cycles`
- `helper_error_observation_does_not_clear_decision_failure_run`
- `pool_dead_slot_does_not_clear_masked_relay_decision_failure`
- `recovered_relay_resets_alerted_run_while_catalog_need_persists`
- `unreachable_observation_keeps_alerted_decision_failure_run`
- `catalog_and_pool_needs_do_not_mask_relay_key_own_fault`
- `healthy_report_resets_decision_failure_and_allows_new_alert`
- `successful_decision_resets_the_consecutive_failure_run`
- `vps_unobservable_alerts_after_two_consecutive_failed_probes_and_ok_resets`
- `relay_errored_first_cycle_is_log_only_and_second_cycle_requests_decision`

### `native/tests/controller_cycle/observation_contracts.rs`

[observation_test.cpp](tests/controller/observation_test.cpp)

- `real_unhealthy_cycle_preserves_daemon_pool_profiles_and_policy`
- `incomplete_or_untrusted_real_cycle_discards_all_observations`
- `real_probe_readback_reaches_only_stable_selected_package_reload`
- `real_gateway_health_joins_only_valid_same_account_native_logins`
- `unreachable_vps_alerts_a_person_while_an_unreachable_mac_stays_quiet`

### `native/tests/controller_cycle/round1_controller.rs`

[maintenance_test.cpp](tests/controller/maintenance_test.cpp)

- `round1_reservation_failure_prevents_update_and_refresh_effects`
- `round1_reservations_survive_cancellation_and_reload`
- `round1_reservations_survive_failed_effect_and_final_save`
- `round1_successful_update_and_daily_windows_have_exact_reentry_boundaries`

[refresh_test.cpp](tests/controller/refresh_test.cpp)

- `round1_refresh_deferral_with_valid_access_is_log_only`
- `quiet_dormant_pi_refresh_preserves_actionable_and_invalid_access_alerts`
- `quiet_dormant_refresh_requires_successful_helper_completion`
- `quiet_dormant_refresh_preserves_same_account_actionable_sibling`
- `quiet_dormant_refresh_preserves_delivery_receipts_and_failed_send_retry`
- `round1_refresh_keeps_native_owner_pin_and_external_consumer_guards`
- `round1_refresh_rejects_wrong_op_or_unknown_result_and_preserves_explicit_failure`

[observation_test.cpp](tests/controller/observation_test.cpp)

- `round1_real_unhealthy_helper_retains_facts_and_aggregate_health`

### `native/tests/controller_cycle/update_recovery.rs`

[maintenance_test.cpp](tests/controller/maintenance_test.cpp)

- `zero_exit_without_advance_alerts_then_retries_and_resets_after_real_success`
- `failed_updater_alert_reports_the_child_exit_not_the_helper_wrapper_exit`

### `native/src/platform/tests.rs`

[debounce_test.cpp](tests/controller/debounce_test.cpp)

- `real_engines_return_documented_degraded_evidence_without_mutations`

The mixed fixture exercises the admitted controller with a denied runtime. Its helper dispatch and worker bootstrap assertions belong to the helper and platform phases.

### `native/src/bin/run-controller.rs`

[journal_test.cpp](tests/controller/journal_test.cpp)

- `worker_cycle_emits_decision_events_once_without_other_summary_data`
- `quiet_refresh_journal_keeps_only_closed_outcome`
- `provider_failure_journal_keeps_only_closed_metadata`
- `worker_cycle_keeps_error_exit_codes_and_fails_closed_on_output_error`
- `journal_values_cannot_inject_extra_lines`

## Verification

| Linux ARM64 build | Compiler and standard library | Result |
| --- | --- | --- |
| Debug | GCC 16.0.1, libstdc++ | 19/19 CTests |
| Release | GCC 16.0.1, libstdc++ | 19/19 CTests |
| Debug with ASan and UBSan | Clang 21.1.8, libc++ | 19/19 CTests |

Each configuration ran all 82 controller cases with 1,840 assertions. The builds used the project's warnings-as-errors flags. Sanitizer execution completed cleanly. The five-operation service adapter test reads the durable reservation during routing and reopens the successful notification receipt after the cycle. macOS ARM64 execution is assigned to CI after publication.

The checked-in presets define configuration only. From `cpp/`, the Linux runs used `CXX=g++-16 cmake --preset <preset>`, `cmake --build build/<preset> --parallel 2` and `ctest --test-dir build/<preset> --output-on-failure` for `linux-arm64-debug` and `linux-arm64-release`. The separate Ninja sanitizer build used `CC=clang CXX=clang++`, `-stdlib=libc++` for C++ and `-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer` for C and C++.

The Rust oracle ran with `cargo test --locked --offline --manifest-path native/Cargo.toml`, `CARGO_BUILD_JOBS=2` and `CARGO_TARGET_DIR="$PWD/cpp/build-rust"` from the repository root.

| Cargo selector | Cases passed |
| --- | ---: |
| `--lib controller::` | 20 |
| `--test controller_cycle` | 46 |
| `--lib real_engines_return_documented_degraded_evidence_without_mutations` | 1 |
| `--bin run-controller` | 5 |

The diagnostic fixture matched the 996-byte Rust record. Build-only negative controls matched each source anchor before removing a check. The selected tests failed for early cycle unlock, changing the inclusive 0.60 confidence boundary, bypassing the two-observation gates, accepting an unverified generation or leaf, changing an established owner, replacing a native destination, and suppressing a refresh failure from an unsuccessful helper.

The base-to-HEAD audit found 51 changed paths. The largest file is the 59,464-byte helper observation fixture. The sole top-level build edit adds `src/controller`. The Rust target directory was removed after its tests.

## Follow-ups from Rust main after this port

This bundle was cut before these Rust main commits; they are not ported here and belong to the Phase 5/6 scope.

- `b5dfe41` (PR #3) and `8a21147` (PR #4): owner takeover/handover policy in sharing, owner selection, the sharing wire contract, and controller refresh/engine integration.
- `a7ea9d8` (PR #7), `d87fd93` (PR #9) and `d2baa7f` (PR #10): controller gateway-start/restart reservations, debounce and alerts, the one-hour and six-hour state keys, and the corresponding model and repair changes.
