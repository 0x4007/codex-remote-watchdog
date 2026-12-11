# C++ Phase 2

Base `b9a85ad5051588d12368c60b26e716704e1fc02e` on `cpp-port`. After a restart, read this checklist and `git log --oneline` before resuming. The behavior oracle is the Rust tree at that revision.

## Checklist

- [x] Inventory the modules, public interfaces and Rust test cases.
- [x] Port the bounded wire protocol, directional framing and descriptor transfer.
- [x] Port role and verb grants, the closed fixed operations and their permission checks.
- [x] Port the supervisor, worker runtime and host-local socket resolution.
- [x] Port the worker launch, Linux filter and namespaces, and macOS policies.
- [x] Port release manifests, ABI parsing, hash verification and release selection.
- [x] Port HTTP transport with fixed endpoints, one deadline and per-request bounds.
- [x] Port execution-scope resource accounting.
- [x] Run the Rust oracle, Debug and Release CTest, sanitizer checks and path audit.

## Module map

The `watchdog_platform` static library builds on `watchdog_core`, `watchdog_io`, `watchdog_state` and the account registry. Its interfaces live under `cpp/include/watchdog/platform/` in the namespace `watchdog::platform`. Engines receive the frozen `core::RuntimePort`. The supervisor owns the filesystem, subprocesses, network destinations and capability checks.

| Rust source under `native/src/` | C++ sources under `cpp/src/` | Public header | Contract |
| --- | --- | --- | --- |
| `platform/broker/wire.rs` | `broker/wire.cpp`, `ipc/frame_writer.hpp` | `wire.hpp` | Tagged serde requests and replies, ordered fields, raw process bytes, HTTP status, safe headers and truncation. |
| `platform/ipc.rs` | `ipc/ipc.cpp` | `ipc.hpp` | Private Unix stream, directional frame budgets, exact reads and optional SCM_RIGHTS with close-on-exec ownership. |
| `platform.rs` | `platform/platform.cpp` | `platform.hpp` | Entrypoint grammar, identity, sealed helper context, 17 verb grants, roots, fixed operations, endpoint families and profile selection. |
| `platform/broker.rs`, `platform/broker/client.rs` | `broker/{broker,broker_production,dispatch_detail,client}.cpp` | `broker.hpp`, `client.hpp` | Nonce bootstrap, request ordering and budget, dispatch, private descriptor handoff and synchronous worker port. |
| `platform/broker/home.rs` | `broker/{home,home_credentials}.cpp` | `home.hpp` | Generation-bound usage, Import candidate binding, trusted gateway token lookup and socket metadata/peer checks. |
| `platform/broker/fixed.rs`, its `fixed/{daemon,update,gateway,socket}.rs` children and `broker/fixture_fixed.rs` | `broker/{fixed,fixed_gateway,fixed_socket,fixture_fixed}.cpp` | `fixed.hpp` | Registered service and Codex argv, exact update environment, pinned external repair bridge, PID-bound socket publication and finite debug replies. |
| `platform/{launch,linux,macos}.rs`, platform entry from `bin/run-{helper,controller}.rs` | `platform/{entry,launch,linux,macos}.cpp` | `entry.hpp`, `launch.hpp`, `confinement.hpp` | Private channel and nonce, immutable worker identity, bounded launch, bubblewrap, seccomp and immutable per-verb Seatbelt policies. |
| `platform/release.rs`, `platform/release/{abi,elf,macho}.rs` | `release/{manifest,release,abi,elf,macho,digest}.cpp` | `release.hpp`, `digest.hpp` | Schema-2 manifests, actual file hashes, ARM64 ABI parsing, delivery lock, expected-current comparison, verified selection and rollback. |
| `platform/transport.rs` | `platform/{transport,transport_http,transport_stream}.cpp` | `transport.hpp` | Closed HTTP methods and destinations, verified TLS, safe headers, redirect and proxy policy, 25-second total deadline, 256 KiB or 2 MiB reply. |
| `platform/resource.rs` | `platform/resource.cpp` | `resource.hpp` | Read the calling process's cgroup v2 path and report exact limits, observed counters and unavailable values. |

## Rust to C++ test map

The 174 rows name the original Rust case and its CTest entry. The C++ doctest selector matches the Rust name except where a row lists separate selectors or a phase owner. Test sources are in `cpp/tests/broker/` for `broker.contracts`, in `cpp/tests/platform/` for `platform.*`, and in the corresponding Phase 1 test directory for the foundation entries. Fixture child entries also run from the named parent tests. The mixed integration tests use the original Rust engines as isolated peers of a C++ parent.

The two original opt-in enforcement canaries retain their OS and outer-sandbox gates. The ordinary confinement integrations still require their installed backend. Release tests retain the original artifact-presence gates and also exercise the ABI rules with locally constructed ELF and Mach-O files. Release CTest uses an optimized test-only copy of the library for the debug-only fixture constructors alongside the production `NDEBUG` library.

| Rust file | Rust case | CTest entry and C++ source |
| --- | --- | --- |
| `src/platform/broker/client.rs` | `missing_provider_key_roundtrips_without_becoming_permission_denial` | `broker.contracts` · `broker_test.cpp` |
| `src/platform/broker/client.rs` | `socket_state_refuses_an_attached_descriptor` | `broker.contracts` · `broker_test.cpp` |
| `src/platform/broker/fixed/daemon.rs` | `launcher_argv_is_registered_and_bounded` | `broker.contracts` · `fixed_test.cpp` |
| `src/platform/broker/fixed/gateway.rs` | `external_repair_uses_pinned_bun_fixed_leaf_and_bridge` | `broker.contracts` · `fixed_gateway_test.cpp` |
| `src/platform/broker/fixed/gateway.rs` | `external_repair_refuses_non_external_profiles` | `broker.contracts` · `fixed_gateway_test.cpp` |
| `src/platform/broker/fixed/gateway.rs` | `selector_escape_is_refused` | `broker.contracts` · `fixed_gateway_test.cpp` |
| `src/platform/broker/fixed/gateway.rs` | `relative_selector_reaches_only_the_pinned_external_bridge` | `broker.contracts` · `fixed_gateway_test.cpp` |
| `src/platform/broker/fixed/socket.rs` | `clear_requires_the_exact_unchanged_symlink_snapshot` | `broker.contracts` · `fixed_test.cpp` |
| `src/platform/broker/fixed/socket.rs` | `regular_file_destination_is_never_cleared_or_replaced` | `broker.contracts` · `fixed_test.cpp` |
| `src/platform/broker/fixed/socket.rs` | `replacement_refuses_a_concurrent_destination_change` | `broker.contracts` · `fixed_test.cpp` |
| `src/platform/broker/fixture_fixed.rs` | `finite_plan_rejects_unsupported_phases_and_over_budget_outputs` | `broker.contracts` · `fixed_test.cpp` |
| `src/platform/broker/fixture_fixed.rs` | `legacy_subprocess_entry_refuses_when_fixture_mode_is_active` | `broker.contracts` · `fixed_test.cpp` |
| `src/platform/broker/generation_tests.rs` | `round1_usage_generation_and_token_mismatches_refuse_before_http` | `broker.contracts` · `broker_test.cpp` |
| `src/platform/broker/generation_tests.rs` | `round1_usage_wire_requires_digest_and_never_accepts_account_headers` | `broker.contracts` · `wire_test.cpp` |
| `src/platform/broker/home.rs` | `ownership_guard_rejects_a_mismatched_uid` | `broker.contracts` · `home_test.cpp` |
| `src/platform/broker/home.rs` | `pid_record_recheck_detects_a_changed_pid` | `broker.contracts` · `home_test.cpp` |
| `src/platform/broker/home.rs` | `missing_record_is_classified_only_on_linux` | `broker.contracts` · `home_test.cpp` |
| `src/platform/broker/home.rs` | `identity_recheck_rejects_parent_link_and_socket_changes` | `broker.contracts` · `home_test.cpp` |
| `src/platform/broker/home.rs` | `pid_record_must_be_a_private_regular_file` | `broker.contracts` · `home_test.cpp` |
| `src/platform/broker/home.rs` | `backlog_socket_connect_child` | `broker.contracts` · `home_test.cpp` |
| `src/platform/broker/home.rs` | `every_socket_connect_branch_is_bounded_on_current_thread` | `broker.contracts` · `home_test.cpp` |
| `src/platform/broker/home.rs` | `pending_connection_obeys_deadline_while_executor_keeps_polling` | `broker.contracts` · `home_test.cpp` |
| `src/platform/broker/tests.rs` | `closed_reply_round_trips_through_the_channel` | `broker.contracts` · `wire_test.cpp` |
| `src/platform/broker/tests.rs` | `supervisor_serves_a_bootstrap_response` | `broker.contracts` · `broker_test.cpp` |
| `src/platform/broker/tests.rs` | `fixed_argv_is_constructed_from_closed_values_only` | `broker.contracts` · `fixed_test.cpp` |
| `src/platform/broker/tests.rs` | `missing_executable_and_pid_records_fail_before_effects` | `broker.contracts` · `fixed_test.cpp` |
| `src/platform/broker/tests.rs` | `isolated_updater_fixture_uses_only_its_owned_executable_trap` | `broker.contracts` · `fixed_test.cpp` |
| `src/platform/broker/tests.rs` | `malformed_worker_frames_reject_unknown_fields_and_operations` | `broker.contracts` · `wire_test.cpp` |
| `src/platform/broker/tests.rs` | `closed_reply_round_trips_through_json` | `broker.contracts` · `wire_test.cpp` |
| `src/platform/broker/tests.rs` | `worker_network_goes_through_the_finite_closed_broker` | `broker.contracts` · `broker_transport_test.cpp` |
| `src/platform/broker/tests.rs` | `a_missing_endpoint_grant_is_denied_before_transport` | `broker.contracts` · `broker_test.cpp` |
| `src/platform/broker/tests.rs` | `rpc_descriptor_is_transferred_once_and_upgrades` | `broker.contracts` · `broker_test.cpp` |
| `src/platform/broker/tests.rs` | `first_request_must_authenticate_with_the_launch_nonce` | `broker.contracts` · `broker_test.cpp` |
| `src/platform/broker/tests.rs` | `out_of_order_worker_request_closes_the_channel` | `broker.contracts` · `broker_test.cpp` |
| `src/platform/broker/tests.rs` | `m04_candidate_wire_refuses_caller_supplied_account_headers` | `broker.contracts` · `wire_test.cpp` |
| `src/platform/broker/wire.rs` | `socket_state_wire_is_exact` | `broker.contracts` · `wire_test.cpp` |
| `src/platform/broker/wire.rs` | `maximum_capacity_http_serialization_fits_and_roundtrips_without_raising_frame_limit` | `broker.contracts` · `wire_test.cpp` |
| `src/platform/broker/wire.rs` | `capacity_headers_cannot_exceed_the_existing_encoded_frame_guard` | `broker.contracts` · `wire_test.cpp` |
| `src/platform/broker/wire.rs` | `http_reply_metadata_cannot_select_a_capacity_allowance` | `broker.contracts` · `wire_test.cpp` |
| `src/platform/ipc.rs` | `bounded_frame_round_trip_and_descriptor_contract` | `broker.contracts` · `ipc_test.cpp` |
| `src/platform/ipc.rs` | `wrong_descriptor_count_is_rejected_without_leaking` | `broker.contracts` · `ipc_test.cpp` |
| `src/platform/launch.rs` | `prepared_worker_carries_a_random_nonce_only_in_private_launch_env` | `platform.confinement` · `launch_test.cpp` (macOS assertions) |
| `src/platform/launch.rs` | `worker_launch_requires_a_worker_grant_and_matching_platform` | `platform.confinement` · `launch_test.cpp` |
| `src/platform/linux.rs` | `plan_unshares_network_and_never_binds_the_whole_home` | `platform.confinement` · `confinement_test.cpp` |
| `src/platform/linux.rs` | `filter_denies_exec_and_socket_on_linux` | `platform.confinement` · `confinement_test.cpp` |
| `src/platform/macos.rs` | `profiles_are_deny_default_and_never_grant_broad_execution_or_network` | `platform.confinement` · `confinement_test.cpp` |
| `src/platform/macos.rs` | `removed_roots_become_empty_parameters_in_the_immutable_profile` | `platform.confinement` · `confinement_test.cpp` (Seatbelt parameters on macOS, unavailable result on Linux) |
| `src/platform/macos.rs` | `capability_removal_selects_a_stricter_profile` | `platform.confinement` · `confinement_test.cpp` |
| `src/platform/release/tests.rs` | `verification_binds_actual_abi_files_and_rejects_tamper` | `platform.release` · `release_test.cpp` |
| `src/platform/release/tests.rs` | `binary_abi_parser_accepts_arm64_macho_and_rejects_elf_target` | `platform.release` · `release_test.cpp` |
| `src/platform/release/tests.rs` | `selection_and_rollback_reverify_immutable_abi_manifests` | `platform.release` · `release_test.cpp` |
| `src/platform/release/tests.rs` | `rollback_resolves_relative_previous_at_selector_parent_and_publishes_verified_root` | `platform.release` · `release_test.cpp` |
| `src/platform/resource.rs` | `fabricated_scope_reads_actual_limits_and_leaves_missing_values_explicit` | `platform.contracts` · `resource_test.cpp` |
| `src/platform/resource.rs` | `cgroup_escape_is_rejected` | `platform.contracts` · `resource_test.cpp` |
| `src/platform/tests/controller_lock.rs` | `confined_controller_lock_child` | `platform.confinement` · `launch_test.cpp` |
| `src/platform/tests/controller_lock.rs` | `actual_controller_lock_confinement_and_permission_removal` | `platform.confinement` · `launch_test.cpp` |
| `src/platform/tests.rs` | `grant_roots_cannot_escape_home_through_a_symlink` | `platform.contracts` · `platform_grants_test.cpp` |
| `src/platform/tests.rs` | `bound_socket_effects_require_the_exact_process_and_socket_capabilities` | `platform.contracts` · `platform_grants_test.cpp` |
| `src/platform/tests.rs` | `cycle_listener_capability_has_a_removable_negative_control` | `platform.contracts` · `platform_grants_test.cpp` |
| `src/platform/tests.rs` | `helper_context_requires_the_exact_cycle_read_capability` | `platform.contracts` · `platform_grants_test.cpp` |
| `src/platform/tests.rs` | `real_engines_return_documented_degraded_evidence_without_mutations` | `platform.engine_integration` · `degraded_engines_test.cpp` |
| `src/platform/transport.rs` | `gateway_token_is_the_only_credential_and_missing_key_is_distinct` | `platform.transport` · `transport_test.cpp` |
| `src/platform/transport.rs` | `usage_sends_only_the_bearer_and_derived_account_and_redacts_reply` | `platform.transport` · `transport_test.cpp` |
| `src/platform/transport.rs` | `system_one_request_keeps_the_exact_typed_shape` | `platform.transport` · `transport_test.cpp` |
| `src/platform/transport.rs` | `stalled_server_is_cancelled_at_the_request_deadline` | `platform.transport` · `transport_test.cpp` |
| `src/platform/transport.rs` | `redirects_are_returned_but_never_followed` | `platform.transport` · `transport_test.cpp` |
| `src/platform/transport.rs` | `admin_identity_uses_the_retained_overage_usage_endpoint` | `platform.transport` · `transport_test.cpp` |
| `src/platform/transport.rs` | `admin_identity_without_admin_token_is_denied` | `platform.transport` · `transport_test.cpp` |
| `src/platform/transport.rs` | `admin_identity_non_200_is_returned_without_following` | `platform.transport` · `transport_test.cpp` |
| `src/platform/transport.rs` | `notification_default_topic_is_never_used` | `platform.transport` · `transport_test.cpp` |
| `src/platform/transport.rs` | `admin_capacity_accepts_exact_budget_and_truncates_one_extra_byte` | `platform.transport` · `transport_test.cpp` |
| `src/platform/transport.rs` | `other_gateway_reads_keep_the_exact_ordinary_body_limit` | `platform.transport` · `transport_test.cpp` |
| `tests/amendment_f.rs` | `release_layout_is_full_sha_platform_scoped_and_symlink_safe` | `core.contracts` · `core_test.cpp` |
| `tests/amendment_f.rs` | `local_pi_is_an_execution_target_not_a_model_host` | `core.contracts` · `core_test.cpp` |
| `tests/amendment_f.rs` | `closed_network_requests_and_diagnostics_are_secret_redacted` | `core.contracts` · `core_test.cpp` |
| `tests/amendment_f.rs` | `helper_run_keeps_timeout_truncation_missing_and_valid_states_distinct` | `core.contracts` · `core_test.cpp` |
| `tests/amendment_f.rs` | `process_and_request_debug_do_not_emit_raw_secret_bytes` | `core.contracts` (`helper_request_debug_does_not_emit_raw_secret_bytes`) and `io.adapters` (`process_debug_does_not_emit_raw_secret_bytes`) |
| `tests/amendment_f.rs` | `credential_debug_redacts_tokens_and_envelope_auth` | Credentials phase owns the credential and envelope formatters. The original Rust case ran in `amendment_f`. |
| `tests/amendment_f.rs` | `verified_socket_shape_is_narrow` | `core.contracts` · `core_test.cpp` |
| `tests/amendment_f.rs` | `platform_entrypoints_are_no_arg_and_exact_seventeen_verbs` | `platform.contracts` · `platform_grants_test.cpp` |
| `tests/amendment_f.rs` | `cycle_listener_reads_map_only_to_read_capability` | `platform.contracts` · `platform_grants_test.cpp` |
| `tests/amendment_f.rs` | `platform_handshake_rejects_mixed_protocol_identity` | `platform.contracts` · `platform_grants_test.cpp` |
| `tests/amendment_f.rs` | `notification_profile_contract_is_slash_based_and_key_shape_stays_stable` | `state.foundation` · `notification_cooldown_test.cpp` |
| `tests/confinement_linux.rs` | `started_canaries_prove_namespace_seccomp_and_permission_removal` | `platform.confinement` · `confinement_test.cpp` (Linux opt-in canary) |
| `tests/confinement_macos.rs` | `started_canaries_prove_allow_deny_and_permission_removal` | `platform.confinement` · `confinement_test.cpp` (macOS opt-in canary) |
| `tests/credential_confinement.rs` | `m04_credential_child` | `platform.engine_integration` · `credential_confinement_test.cpp` |
| `tests/credential_confinement.rs` | `m04_confined_primary_adoption_and_unrelated_denial` | `platform.engine_integration` · `credential_confinement_test.cpp` |
| `tests/credential_confinement.rs` | `m04_confined_missing_store_import_uses_candidate_identity` | `platform.engine_integration` · `credential_confinement_test.cpp` |
| `tests/credential_confinement.rs` | `m04_confined_adoption_rpc_removal` | `platform.engine_integration` · `credential_confinement_test.cpp` |
| `tests/credential_confinement.rs` | `m04_confined_import_endpoint_removal` | `platform.engine_integration` · `credential_confinement_test.cpp` |
| `tests/credential_confinement.rs` | `m04_confined_candidate_scope_refusals` | `platform.engine_integration` · `credential_confinement_test.cpp` |
| `tests/credential_confinement.rs` | `m04_confined_candidate_http_uncertainty_never_promotes` | `platform.engine_integration` · `credential_confinement_test.cpp` |
| `tests/fixed_effects.rs` | `refresh_owner_start_and_stop_use_only_the_selected_profile` | `broker.contracts` · `fixed_effects_test.cpp` |
| `tests/fixed_effects.rs` | `restart_family_has_remote_stop_not_transient_owner_stop` | `broker.contracts` · `fixed_effects_test.cpp` |
| `tests/fixed_effects.rs` | `update_runs_only_the_fixed_cli_update_effect` | `broker.contracts` · `fixed_effects_test.cpp` |
| `tests/fixed_effects.rs` | `wrong_profile_is_denied_before_any_fake_codex_launch` | `broker.contracts` · `fixed_effects_test.cpp` |
| `tests/gateway_reload_confinement.rs` | `gateway_reload_child` | `platform.engine_integration` · `gateway_reload_confinement_test.cpp` (macOS only) |
| `tests/gateway_reload_confinement.rs` | `confined_gateway_reload_composes_reads_state_and_narrow_removals` | `platform.engine_integration` · `gateway_reload_confinement_test.cpp` (macOS only) |
| `tests/ipc_reply.rs` | `oversized_auth_status_reply_is_delivered_under_bounded_reply_limit` | `broker.contracts` · `broker_transport_test.cpp` |
| `tests/ipc_reply.rs` | `directional_request_and_reply_limits_are_exact_and_directional` | `broker.contracts` · `ipc_test.cpp` |
| `tests/ipc_reply.rs` | `typed_process_and_http_replies_preserve_bytes_and_flags` | `broker.contracts` · `ipc_test.cpp` |
| `tests/ipc_reply.rs` | `fragmented_header_and_large_concurrent_reader_preserve_payload` | `broker.contracts` · `ipc_test.cpp` |
| `tests/ipc_reply.rs` | `descriptor_is_transferred_once_with_cloexec_under_partial_send` | `broker.contracts` · `ipc_test.cpp` |
| `tests/ipc_reply.rs` | `backpressure_child_worker` | `platform.confinement` · `launch_test.cpp` |
| `tests/ipc_reply.rs` | `current_thread_backpressure_releases_and_cleans_stalled_child` | `platform.confinement` · `launch_test.cpp` |
| `tests/ipc_reply.rs` | `original_request_controls_http_body_allowance_and_flags_cannot_upgrade_it` | `broker.contracts` · `broker_test.cpp` |
| `tests/ipc_reply.rs` | `capacity_above_ordinary_limit_roundtrips_through_transport_supervisor_and_runtime` | `broker.contracts` · `broker_transport_test.cpp` |
| `tests/maintenance_confinement.rs` | `maintenance_child` | `platform.engine_integration` · `maintenance_confinement_test.cpp` |
| `tests/maintenance_confinement.rs` | `m03_confined_recover_state_write_and_removal` | `platform.engine_integration` · `maintenance_confinement_test.cpp` |
| `tests/maintenance_confinement.rs` | `m03_confined_restart_fallback_state_write_and_removal` | `platform.engine_integration` · `maintenance_confinement_test.cpp` |
| `tests/maintenance_confinement.rs` | `m03_confined_state_policy_rule_removal` | `platform.engine_integration` · `maintenance_confinement_test.cpp` (macOS only) |
| `tests/maintenance_confinement.rs` | `m03_confined_restart_recovery_grant_removal` | `platform.engine_integration` · `maintenance_confinement_test.cpp` |
| `tests/maintenance_confinement.rs` | `m03_confined_stale_clear_requires_host_view_absence` | `platform.engine_integration` · `maintenance_confinement_test.cpp` |
| `tests/maintenance_confinement.rs` | `m03_confined_pid_bound_socket_publication_accepts_distinct_marker` | `platform.engine_integration` · `maintenance_confinement_test.cpp` |
| `tests/platform_broker.rs` | `broker_transfers_one_rpc_descriptor_and_runs_the_real_upgrade` | `broker.contracts` · `broker_test.cpp` |
| `tests/platform_broker.rs` | `prepared_confined_worker_authenticates_and_gets_a_real_broker_reply` | `platform.confinement` · `launch_test.cpp` (original outer-sandbox availability check) |
| `tests/platform_broker.rs` | `actual_helper_bootstrap_args_mismatch_exits_78_before_context` | `platform.confinement` · `launch_test.cpp` |
| `tests/platform_broker.rs` | `actual_helper_wrong_nonce_returns_supervisor_error_before_context` | `platform.confinement` · `launch_test.cpp` |
| `tests/platform_broker.rs` | `broker_denies_an_unsupported_fixed_operation_before_effect` | `broker.contracts` · `broker_test.cpp` |
| `tests/platform_broker.rs` | `bound_socket_read_and_publish_are_closed_and_pid_bound_in_real_dispatch` | `broker.contracts` · `broker_test.cpp` |
| `tests/platform_entrypoints.rs` | `dev_binaries_fail_closed_without_an_immutable_release_manifest` | `platform.contracts` · `platform_entrypoints_test.cpp` |
| `tests/platform_entrypoints.rs` | `helper_entrypoint_rejects_an_eighteenth_verb_before_launch` | `platform.contracts` · `platform_entrypoints_test.cpp` |
| `tests/platform_entrypoints.rs` | `controller_entrypoint_rejects_flags_before_launch` | `platform.contracts` · `platform_entrypoints_test.cpp` |
| `tests/platform_gateway_health.rs` | `gateway_health_child` | `platform.engine_integration` · `platform_gateway_health_test.cpp` |
| `tests/platform_gateway_health.rs` | `gateway_health_stalled_child` | `platform.engine_integration` · `platform_gateway_health_test.cpp` |
| `tests/platform_gateway_health.rs` | `confined_gateway_health_reads_through_broker_and_synthetic_loopback` | `platform.engine_integration` · `platform_gateway_health_test.cpp` |
| `tests/platform_gateway_health.rs` | `confined_gateway_setup_failure_is_not_confinement_and_releases_listener` | `platform.engine_integration` · `platform_gateway_health_test.cpp` |
| `tests/platform_gateway_health.rs` | `confined_gateway_worker_deadline_reaps_worker_and_releases_listener` | `platform.engine_integration` · `platform_gateway_health_test.cpp` |
| `tests/platform_gateway_health.rs` | `confined_gateway_capacity_above_budget_remains_unknown_with_same_three_reads` | `platform.engine_integration` · `platform_gateway_health_test.cpp` |
| `tests/platform_grants.rs` | `all_seventeen_verbs_get_only_their_declared_endpoint_and_fixed_families` | `platform.contracts` · `platform_grants_test.cpp` |
| `tests/platform_grants.rs` | `write_scope_is_the_exact_profile_and_state_for_mutating_verbs` | `platform.contracts` · `platform_grants_test.cpp` |
| `tests/platform_grants.rs` | `controller_has_closed_effects_and_writes_only_its_state_root` | `platform.contracts` · `platform_grants_test.cpp` |
| `tests/platform_grants.rs` | `removing_gateway_read_from_cycle_changes_the_grant_predicate` | `platform.contracts` · `platform_grants_test.cpp` |
| `tests/platform_grants.rs` | `inspect_has_primary_metadata_visibility_but_no_rpc_permission` | `platform.contracts` · `platform_grants_test.cpp` |
| `tests/platform_grants.rs` | `cycle_and_inspect_do_not_receive_bound_socket_repairs` | `platform.contracts` · `platform_grants_test.cpp` |
| `tests/platform_grants.rs` | `retained_call_families_and_owner_capabilities_are_exact` | `platform.contracts` · `platform_grants_test.cpp` |
| `tests/platform_grants.rs` | `fixed_operation_needs_remain_exhaustive_and_narrow` | `platform.contracts` · `platform_grants_test.cpp` |
| `tests/platform_grants.rs` | `bound_socket_pid_range_is_platform_bounded` | `platform.contracts` · `platform_grants_test.cpp` |
| `tests/platform_grants.rs` | `gateway_reload_receives_passive_read_and_only_the_fixed_mac_plist` | `platform.contracts` · `platform_grants_test.cpp` |
| `tests/platform_grants.rs` | `gateway_pool_repair_uses_only_the_primary_consumer` | `platform.contracts` · `platform_grants_test.cpp` |
| `tests/platform_release.rs` | `immutable_release_verify_select_and_rollback_bind_exact_abi_bytes` | `platform.release` · `release_test.cpp` |
| `tests/platform_release.rs` | `rollback_refuses_copied_manifest_at_unverified_previous_target` | `platform.release` · `release_test.cpp` |
| `tests/platform_release.rs` | `rollback_refuses_alias_and_tampered_canonical_previous_without_selector_changes` | `platform.release` · `release_test.cpp` |
| `tests/platform_release.rs` | `release_path_rejects_relative_pin_and_wrong_target` | `platform.release` · `release_test.cpp` |
| `tests/platform_release.rs` | `tampered_manifest_abi_evidence_or_policy_is_refused` | `platform.release` · `release_test.cpp` |
| `tests/platform_socket_capability.rs` | `broker_socket_metadata_is_profile_only_and_fail_closed` | `broker.contracts` · `socket_capability_test.cpp` |
| `tests/platform_socket_capability.rs` | `inspect_metadata_succeeds_but_never_grants_rpc` | `broker.contracts` · `socket_capability_test.cpp` |
| `tests/platform_socket_capability.rs` | `external_metadata_is_presence_only_for_a_valid_wrong_peer_record` | `broker.contracts` · `socket_capability_test.cpp` |
| `tests/platform_socket_capability.rs` | `external_metadata_refuses_unsafe_directory` | `broker.contracts` · `socket_capability_test.cpp` |
| `tests/platform_socket_capability.rs` | `confined_linux_socket_metadata_child` | `platform.engine_integration` · `socket_confinement_test.cpp` (Linux only) |
| `tests/platform_socket_capability.rs` | `confined_linux_metadata_hides_external_target_but_worker_probe_succeeds` | `platform.engine_integration` · `socket_confinement_test.cpp` (Linux only) |
| `tests/platform_socket_capability.rs` | `confined_linux_missing_record_stays_present_and_probe_succeeds` | `platform.engine_integration` · `socket_confinement_test.cpp` (Linux only) |
| `tests/platform_socket_capability.rs` | `confined_mac_fd_ws_child` | `platform.engine_integration` · `socket_confinement_test.cpp` (macOS only) |
| `tests/platform_socket_capability.rs` | `confined_mac_fd_to_ws_initializes_under_real_seatbelt` | `platform.engine_integration` · `socket_confinement_test.cpp` (macOS only) |
| `tests/platform_socket_capability.rs` | `missing_pid_record_is_denied_on_macos` | `broker.contracts` · `socket_capability_test.cpp` (macOS only) |
| `tests/platform_socket_capability.rs` | `direct_in_home_socket_still_initializes` | `broker.contracts` · `socket_capability_test.cpp` |
| `tests/platform_socket_capability.rs` | `in_home_symlink_still_initializes` | `broker.contracts` · `socket_capability_test.cpp` |
| `tests/platform_socket_capability.rs` | `selected_outside_home_symlink_initializes_after_peer_and_record_checks` | `broker.contracts` · `socket_capability_test.cpp` |
| `tests/platform_socket_capability.rs` | `wrong_peer_pid_is_refused` | `broker.contracts` · `socket_capability_test.cpp` |
| `tests/platform_socket_capability.rs` | `wrong_path_pid_against_the_pid_record_is_refused` | `broker.contracts` · `socket_capability_test.cpp` |
| `tests/platform_socket_capability.rs` | `unexpected_external_symlink_target_is_refused` | `broker.contracts` · `socket_capability_test.cpp` |
| `tests/platform_socket_capability.rs` | `regular_file_at_the_fixed_socket_path_is_refused` | `broker.contracts` · `socket_capability_test.cpp` |
| `tests/platform_socket_capability.rs` | `another_profiles_pid_record_does_not_authorize_the_selected_profile` | `broker.contracts` · `socket_capability_test.cpp` |
| `tests/platform_socket_capability.rs` | `attacker_writable_target_directory_is_refused` | `broker.contracts` · `socket_capability_test.cpp` |
| `tests/pool_repair_confinement.rs` | `pool_repair_child` | `platform.engine_integration` · `pool_repair_confinement_test.cpp` (macOS only) |
| `tests/pool_repair_confinement.rs` | `pool_repair_reads_only_the_primary_consumer_under_real_confinement` | `platform.engine_integration` · `pool_repair_confinement_test.cpp` (macOS only) |
| `tests/recovery_safety.rs` | `m03_maintenance_grants_are_state_only` | `platform.engine_integration` · `maintenance_confinement_test.cpp` |
| `src/bin/watchdog-platform-canary.rs` | `broker_dispatch_requires_the_explicit_fixture_argument_and_marker` | `platform.confinement` · `launch_test.cpp` |
| `tests/release_abi.rs` | `actual_cross_built_linux_artifacts_have_the_required_gnu_abi` | `platform.release` · `release_abi_test.cpp` (historical Linux artifact presence) |
| `tests/release_abi.rs` | `actual_macos_artifact_has_arm64_platform_and_system_dylibs` | `platform.release` · `release_abi_test.cpp` (historical macOS artifact presence) |
| `tests/release_abi.rs` | `incompatible_or_malformed_linux_fixtures_are_rejected` | `platform.release` · `release_abi_test.cpp` (historical Linux artifact presence) |
| `tests/release_abi.rs` | `incompatible_or_malformed_macos_fixtures_are_rejected` | `platform.release` · `release_abi_test.cpp` (historical macOS artifact presence) |
| `tests/release_abi.rs` | `linux_parser_cannot_be_used_as_a_mac_parser_and_vice_versa` | `platform.release` · `release_abi_test.cpp` (both historical artifacts present) |
| `tests/release_abi.rs` | `actual_vps_debug_artifact_is_not_available_locally` | `platform.release` · `release_abi_test.cpp` (historical VPS artifact presence) |

## Needed from other phases

- The credentials phase supplies an `AccessEnvelopeEncoder` to `run_helper_entry` for its concrete `credentials::AccessEnvelope`. The platform validates the resulting typed wire shape and the original Import binding. Direct helper filesystem reads also need to use the discovered account directory when the primary account is an alias.
- The helper and controller executable owners can call `run_helper_entry` and `run_controller_entry` with their engines. Phase 0's installed shells still implement its pinned smoke contract. Phase 2 exercises the entry functions through C++ fixture executables and the real engines through offline Rust peers.
- The release and packaging owner supplies the existing policies, bridge, binaries and manifest under the immutable release layout. The verifier enforces the original Linux system-library allowlist and glibc ceiling of 2.36. A developer preset build alone supplies no claim of release ABI compatibility.
- The checked-in presets define configure presets only. Build and test verification addresses the corresponding build directories directly.

## Verification
## Follow-ups from Rust main after this port

This bundle was cut before these Rust main commits; they are not ported here and must be included in the Phase 5/6 scope.

- `b5dfe41` (PR #3) and `8a21147` (PR #4): controller owner takeover/handover, credential access and inspection changes, helper credential operations, and broker home authorization for the new owner.
- `a7ea9d8` (PR #7), `d87fd93` (PR #9) and `d2baa7f` (PR #10): fixed `gateway-ensure` and `gateway-restart` verbs plus broker operations, controller start/restart reservations and alerts, helper gateway reads, transport endpoint changes, and the VPS health-200-over-wrapped-lsof rule.


All verification used offline Rust fixtures, local processes, Unix socketpairs or ephemeral loopback peers. The fixtures used fabricated credential data. The existing service unit still launches the selected native release through `safepi` and grants write access to the watchdog state directory. The port exercises the actual grant, worker and broker paths under a temporary home.

| Linux ARM64 configuration | Result |
| --- | --- |
| GCC 16.0.1 with libstdc++, Debug and Release | 24/24 CTests in each configuration, including the 18 Phase 0 and Phase 1 entries. The six Phase 2 entries ran 188 Linux cases. The platform and its tests compile with `-Wall -Wextra -Wshadow -Wconversion -Werror`. |
| Clang 21.1.8 with libc++, ASan and UBSan | 24/24 CTests. All 48 assertions also passed in the opt-in Linux namespace canary. The test parents retain LeakSanitizer. The three instrumented Linux fixture workers omit its exit scan because the enforced seccomp filter denies the required `ptrace` call. |
| GCC 13.4.0 with libstdc++, Release and `WATCHDOG_BUILD_TESTS=OFF` | Built the production library and all four executable targets. Cargo is a test-fixture dependency. |
| Darwin ARM64 | Checked the Mach-O verifier with synthetic binaries and the worker link order with an ARM64 Darwin link fixture. Actual macOS runtime and Seatbelt enforcement await CI. |

From `cpp/`, the GCC preset commands are

```sh
for profile in linux-arm64-debug linux-arm64-release; do
  CC=gcc-16 CXX=g++-16 cmake --preset "$profile" &&
    CARGO_NET_OFFLINE=true cmake --build "build/$profile" --parallel 2 &&
    ctest --test-dir "build/$profile" --output-on-failure || exit 1
done
build/linux-arm64-debug/src/platform/watchdog_confinement_tests \
  --no-skip --test-case=started_canaries_prove_namespace_seccomp_and_permission_removal
```

Release built its Rust engine fixtures from the locked crate. Debug and the sanitizer run reused the same five Linux peers via `WATCHDOG_ENGINE_FIXTURES`. macOS also builds the gateway-reload and pool-repair peers. The sanitizer configuration used `-fsanitize=address,undefined -fno-omit-frame-pointer` for C and C++, `-stdlib=libc++` for C++, and `ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1` for CTest.

All 14 public platform headers compiled individually with GCC/libstdc++ and Clang/libc++. The base-to-head audit counted 99 changed paths, each below 40 KiB. The integration change to `cpp/CMakeLists.txt` is a single `add_subdirectory(src/platform)`. The Rust oracle, foundation interfaces, vendored dependencies and deployment paths match the base revision.

### Rust oracle

The selected Rust runs used `cargo test --locked --offline --manifest-path native/Cargo.toml` with `CARGO_TARGET_DIR="$PWD/cpp/build-rust"`, `CARGO_BUILD_JOBS=2` and short temporary socket paths under `/tmp`. The target directory was removed after verification.

| Selector | Linux result |
| --- | --- |
| `--lib platform::` | 71 passed. The unguarded `removed_roots_become_empty_parameters_in_the_immutable_profile` test unwraps the unavailable Seatbelt backend and fails on Linux. The C++ case exercises the original parameter assertions on macOS and the unavailable result on Linux. Re-running the other 71 Rust cases passed. |
| `--bin watchdog-platform-canary` and all 16 integration suites named in the map, excluding the mixed `recovery_safety` suite | 91 passed. The platform-specific cases kept their native gates. |
| `--test recovery_safety m03_maintenance_grants_are_state_only` | 1 passed. |
| `--test confinement_linux -- --ignored` | 1 passed with rootless bubblewrap and kernel seccomp. |

The historical Linux and macOS audit artifacts were absent at the paths in `release_abi.rs`. Their original presence checks are preserved. Synthetic ARM64 ELF and Mach-O fixtures exercise wrong targets, loader and library policy, version evidence, truncation and tampered manifests locally.

### Readback and negative controls

| Path exercised | Observed result |
| --- | --- |
| IPC and wire | Requests are capped at 320 KiB and supervisor replies at 8,454,144 bytes. The Rust-compatible 2 MiB capacity fixture encodes to 8,388,751 bytes. Partial sends transfer the descriptor once. Oversized and malformed receives close the descriptor. An oversized escaped value sends no frame bytes or descriptor. Restoring full-string serialization in a scratch copy raised the largest generic rejection allocation from zero to 62,914,561 bytes on a fabricated 32 MiB string. |
| Role and fixed effects | A fabricated Codex executable and a pinned gateway runtime supplied the observed argv, environment and release path. Giving Cycle the bound-socket read in a scratch build failed the exact grant test. The selected-profile owner fixture checks broker refusal, then reads the retained executor's alias `CODEX_HOME` and both argument vectors back. Restoring canonical resolution failed its readback. |
| Account admission and sockets | A real Unix peer completed WebSocket initialization over the authenticated descriptor. The broker refused changed PID records, an unsafe socket directory, wrong profiles and absent grants. Three scratch controls removed active membership, retirement checking and alias socket resolution. Each failed its matching fixture. Missing-primary Import requires the absence sentinel and trusted absence of the primary credential and retirement marker. The Rust multi-profile roles retain their original two slots. |
| Confinement | The opt-in Linux canary exercised filesystem access, network isolation, inherited descriptors and the syscall filter. The kernel denied new sockets, exec and namespace clone flags, allowed ordinary fork and returned ENOSYS on clone3. Removing the socket filter rule failed the targeted errno assertion. The Rust backend uses seccompiler to emit classic BPF. The C++ backend installs the equivalent BPF through the kernel interface. The plan also rejects embedded NULs with Rust's path error. Its negative control accepted the truncated prefix. |
| Darwin worker linkage | The Darwin CMake link places installed OpenSSL archives before transitive dylibs when the archives are available. The generated Mach-O fixture had no external OpenSSL load command. Moving the dylib ahead of the archives restored its load command. Workers use the immutable Seatbelt policies in the verified release. |
| Release | The Rust schema-2 golden manifest matches the C++ serialization. The verifiers agreed on 75 manifest variants, 21 mode changes and three umasks. The reader checks unknown fields with serde's ignored-value syntax and strictly decodes known fields. Ten mixed C++/Rust process trials exercised selector locking and rollback. A forced publication failure preserved the expected selector state on retry. A scratch control removing the NUL check from the write path created a file at the truncated prefix and failed the readback assertion. |
| HTTP | Local peers exercised safe headers, informational responses, chunking, EOF, redirects, TLS trust, SAN-only peer identity and one deadline through handshake and response. Replies at 256 KiB and 2 MiB were complete. One extra byte set truncation. The TLS identity control accepted a common-name-only fixture before the SAN-only check and refused it afterwards. |
| Confined engines and resources | The Rust engines ran through the C++ supervisor, grants, launch and transport. With a recording port refusing effects, both engines returned their documented degraded results with zero repairs, shares or notifications. A fabricated cgroup provided the exact limits, counters and missing-value report. |
