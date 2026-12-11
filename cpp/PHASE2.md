# C++ Phase 2

Base `b9a85ad5051588d12368c60b26e716704e1fc02e` on `cpp-port`. After a restart, read this checklist and `git log --oneline` before resuming. The behavior oracle is the Rust tree at that revision.

## Checklist

- [x] Inventory the modules, public interfaces and Rust test cases.
- [x] Port the bounded wire protocol, directional framing and descriptor transfer.
- [x] Port role and verb grants and fixed effects. The supervisor owns nonce authentication in the next step.
- [x] Port the supervisor, worker runtime and host-local socket resolution.
- [x] Port the worker launch, Linux filter and namespaces, and macOS policies.
- [x] Port release manifests, ABI parsing, hash verification and release selection.
- [x] Port HTTP transport with fixed endpoints, one deadline and per-request bounds.
- [x] Port execution-scope resource accounting.
- [ ] Run the Rust oracle, Debug and Release CTest, sanitizer checks and path audit.

## Module map

The `watchdog_platform` static library builds on `watchdog_core`, `watchdog_io`, `watchdog_state` and the account registry. Its interfaces live under `cpp/include/watchdog/platform/` in the namespace `watchdog::platform`. Engines receive the frozen `core::RuntimePort`. The supervisor owns the filesystem, subprocesses, network destinations and capability checks.

| Rust source under `native/src/` | C++ sources under `cpp/src/` | Public header | Contract |
| --- | --- | --- | --- |
| `platform/broker/wire.rs` | `broker/` | `wire.hpp` | Tagged serde requests and replies, ordered fields, raw process bytes, HTTP status, safe headers and truncation. |
| `platform/ipc.rs` | `ipc/` | `ipc.hpp` | Private Unix stream, directional frame budgets, exact reads and optional SCM_RIGHTS with close-on-exec ownership. |
| `platform.rs` | `platform/` | `platform.hpp` | Entrypoint grammar, identity, sealed helper context, 17 verb grants, roots, fixed operations, endpoint families and profile selection. |
| `platform/broker.rs`, `broker/client.rs` | `broker/` | `broker.hpp`, `client.hpp` | Nonce bootstrap, request ordering and budget, dispatch, private descriptor handoff and synchronous worker port. |
| `platform/broker/home.rs` | `broker/` | `home.hpp` | Generation-bound usage, Import candidate binding, trusted gateway token lookup and socket metadata/peer checks. |
| `platform/broker/fixed.rs`, `fixed/{daemon,update,gateway,socket}.rs`, `fixture_fixed.rs` | `broker/fixed*` | `fixed.hpp` | Registered service and Codex argv, exact update environment, pinned external repair bridge, PID-bound socket publication and finite debug replies. |
| `platform/{launch,linux,macos}.rs` | `platform/` | `launch.hpp`, `confinement.hpp` | Private channel and nonce, immutable worker identity, bounded launch, bubblewrap, seccomp and immutable per-verb Seatbelt policies. |
| `platform/release.rs`, `release/{abi,elf,macho}.rs` | `release/` | `release.hpp` | Schema-2 manifests, actual file hashes, ARM64 ABI parsing, lock, expected-current CAS, verified selection and rollback. |
| `platform/transport.rs` | `platform/transport*` | `transport.hpp` | Closed HTTP methods and destinations, verified TLS, safe headers, no redirects or proxies, 25-second total deadline, 256 KiB or 2 MiB reply. |
| `platform/resource.rs` | `platform/` | `resource.hpp` | Read the worker's own cgroup v2 path and report exact limits, observed counters and unavailable values. |

## Rust to C++ test map

Each row names the Rust case and its planned C++ suite. Fixture subprocess entries are invoked by their parent cases. Hardware and OS gates come from the Rust tests. The mixed integration tests run the existing Rust engines as isolated peers of the C++ test parent.

| Rust file | Rust case | C++ suite or integration dependency |
| --- | --- | --- |
| `src/platform/broker/client.rs` | `missing_provider_key_roundtrips_without_becoming_permission_denial` | Broker |
| `src/platform/broker/client.rs` | `socket_state_refuses_an_attached_descriptor` | Broker |
| `src/platform/broker/fixed/daemon.rs` | `launcher_argv_is_registered_and_bounded` | Fixed effects |
| `src/platform/broker/fixed/gateway.rs` | `external_repair_uses_pinned_bun_fixed_leaf_and_bridge` | Fixed effects |
| `src/platform/broker/fixed/gateway.rs` | `external_repair_refuses_non_external_profiles` | Fixed effects |
| `src/platform/broker/fixed/gateway.rs` | `selector_escape_is_refused` | Fixed effects |
| `src/platform/broker/fixed/gateway.rs` | `relative_selector_reaches_only_the_pinned_external_bridge` | Fixed effects |
| `src/platform/broker/fixed/socket.rs` | `clear_requires_the_exact_unchanged_symlink_snapshot` | Fixed effects |
| `src/platform/broker/fixed/socket.rs` | `regular_file_destination_is_never_cleared_or_replaced` | Fixed effects |
| `src/platform/broker/fixed/socket.rs` | `replacement_refuses_a_concurrent_destination_change` | Fixed effects |
| `src/platform/broker/fixture_fixed.rs` | `finite_plan_rejects_unsupported_phases_and_over_budget_outputs` | Fixed effects |
| `src/platform/broker/fixture_fixed.rs` | `legacy_subprocess_entry_refuses_when_fixture_mode_is_active` | Fixed effects |
| `src/platform/broker/generation_tests.rs` | `round1_usage_generation_and_token_mismatches_refuse_before_http` | Broker |
| `src/platform/broker/generation_tests.rs` | `round1_usage_wire_requires_digest_and_never_accepts_account_headers` | Broker |
| `src/platform/broker/home.rs` | `ownership_guard_rejects_a_mismatched_uid` | Broker |
| `src/platform/broker/home.rs` | `pid_record_recheck_detects_a_changed_pid` | Broker |
| `src/platform/broker/home.rs` | `missing_record_is_classified_only_on_linux` | Broker |
| `src/platform/broker/home.rs` | `identity_recheck_rejects_parent_link_and_socket_changes` | Broker |
| `src/platform/broker/home.rs` | `pid_record_must_be_a_private_regular_file` | Broker |
| `src/platform/broker/home.rs` | `backlog_socket_connect_child` | Broker |
| `src/platform/broker/home.rs` | `every_socket_connect_branch_is_bounded_on_current_thread` | Broker |
| `src/platform/broker/home.rs` | `pending_connection_obeys_deadline_while_executor_keeps_polling` | Broker |
| `src/platform/broker/tests.rs` | `closed_reply_round_trips_through_the_channel` | Broker |
| `src/platform/broker/tests.rs` | `supervisor_serves_a_bootstrap_response` | Broker |
| `src/platform/broker/tests.rs` | `fixed_argv_is_constructed_from_closed_values_only` | Broker |
| `src/platform/broker/tests.rs` | `missing_executable_and_pid_records_fail_before_effects` | Broker |
| `src/platform/broker/tests.rs` | `isolated_updater_fixture_uses_only_its_owned_executable_trap` | Broker |
| `src/platform/broker/tests.rs` | `malformed_worker_frames_reject_unknown_fields_and_operations` | Broker |
| `src/platform/broker/tests.rs` | `closed_reply_round_trips_through_json` | Broker |
| `src/platform/broker/tests.rs` | `worker_network_goes_through_the_finite_closed_broker` | Broker |
| `src/platform/broker/tests.rs` | `a_missing_endpoint_grant_is_denied_before_transport` | Broker |
| `src/platform/broker/tests.rs` | `rpc_descriptor_is_transferred_once_and_upgrades` | Broker |
| `src/platform/broker/tests.rs` | `first_request_must_authenticate_with_the_launch_nonce` | Broker |
| `src/platform/broker/tests.rs` | `out_of_order_worker_request_closes_the_channel` | Broker |
| `src/platform/broker/tests.rs` | `m04_candidate_wire_refuses_caller_supplied_account_headers` | Broker |
| `src/platform/broker/wire.rs` | `socket_state_wire_is_exact` | Wire and IPC |
| `src/platform/broker/wire.rs` | `maximum_capacity_http_serialization_fits_and_roundtrips_without_raising_frame_limit` | Wire and IPC |
| `src/platform/broker/wire.rs` | `capacity_headers_cannot_exceed_the_existing_encoded_frame_guard` | Wire and IPC |
| `src/platform/broker/wire.rs` | `http_reply_metadata_cannot_select_a_capacity_allowance` | Wire and IPC |
| `src/platform/ipc.rs` | `bounded_frame_round_trip_and_descriptor_contract` | Wire and IPC |
| `src/platform/ipc.rs` | `wrong_descriptor_count_is_rejected_without_leaking` | Wire and IPC |
| `src/platform/launch.rs` | `prepared_worker_carries_a_random_nonce_only_in_private_launch_env` | Launch and confinement |
| `src/platform/launch.rs` | `worker_launch_requires_a_worker_grant_and_matching_platform` | Launch and confinement |
| `src/platform/linux.rs` | `plan_unshares_network_and_never_binds_the_whole_home` | Launch and confinement |
| `src/platform/linux.rs` | `filter_denies_exec_and_socket_on_linux` | Launch and confinement |
| `src/platform/macos.rs` | `profiles_are_deny_default_and_never_grant_broad_execution_or_network` | Launch and confinement |
| `src/platform/macos.rs` | `removed_roots_become_empty_parameters_in_the_immutable_profile` | Launch and confinement |
| `src/platform/macos.rs` | `capability_removal_selects_a_stricter_profile` | Launch and confinement |
| `src/platform/release/tests.rs` | `verification_binds_actual_abi_files_and_rejects_tamper` | Release |
| `src/platform/release/tests.rs` | `binary_abi_parser_accepts_arm64_macho_and_rejects_elf_target` | Release |
| `src/platform/release/tests.rs` | `selection_and_rollback_reverify_immutable_abi_manifests` | Release |
| `src/platform/release/tests.rs` | `rollback_resolves_relative_previous_at_selector_parent_and_publishes_verified_root` | Release |
| `src/platform/resource.rs` | `fabricated_scope_reads_actual_limits_and_leaves_missing_values_explicit` | Resource |
| `src/platform/resource.rs` | `cgroup_escape_is_rejected` | Resource |
| `src/platform/tests/controller_lock.rs` | `confined_controller_lock_child` | Launch and confinement |
| `src/platform/tests/controller_lock.rs` | `actual_controller_lock_confinement_and_permission_removal` | Launch and confinement |
| `src/platform/tests.rs` | `grant_roots_cannot_escape_home_through_a_symlink` | Platform grants |
| `src/platform/tests.rs` | `bound_socket_effects_require_the_exact_process_and_socket_capabilities` | Platform grants |
| `src/platform/tests.rs` | `cycle_listener_capability_has_a_removable_negative_control` | Platform grants |
| `src/platform/tests.rs` | `helper_context_requires_the_exact_cycle_read_capability` | Platform grants |
| `src/platform/tests.rs` | `real_engines_return_documented_degraded_evidence_without_mutations` | Platform grants |
| `src/platform/transport.rs` | `gateway_token_is_the_only_credential_and_missing_key_is_distinct` | Transport |
| `src/platform/transport.rs` | `usage_sends_only_the_bearer_and_derived_account_and_redacts_reply` | Transport |
| `src/platform/transport.rs` | `system_one_request_keeps_the_exact_typed_shape` | Transport |
| `src/platform/transport.rs` | `stalled_server_is_cancelled_at_the_request_deadline` | Transport |
| `src/platform/transport.rs` | `redirects_are_returned_but_never_followed` | Transport |
| `src/platform/transport.rs` | `admin_identity_uses_the_retained_overage_usage_endpoint` | Transport |
| `src/platform/transport.rs` | `admin_identity_without_admin_token_is_denied` | Transport |
| `src/platform/transport.rs` | `admin_identity_non_200_is_returned_without_following` | Transport |
| `src/platform/transport.rs` | `notification_default_topic_is_never_used` | Transport |
| `src/platform/transport.rs` | `admin_capacity_accepts_exact_budget_and_truncates_one_extra_byte` | Transport |
| `src/platform/transport.rs` | `other_gateway_reads_keep_the_exact_ordinary_body_limit` | Transport |
| `tests/amendment_f.rs` | `release_layout_is_full_sha_platform_scoped_and_symlink_safe` | Phase 1 core / state / I/O (see PHASE1.md) |
| `tests/amendment_f.rs` | `local_pi_is_an_execution_target_not_a_model_host` | Phase 1 core / state / I/O (see PHASE1.md) |
| `tests/amendment_f.rs` | `closed_network_requests_and_diagnostics_are_secret_redacted` | Phase 1 core / state / I/O (see PHASE1.md) |
| `tests/amendment_f.rs` | `helper_run_keeps_timeout_truncation_missing_and_valid_states_distinct` | Phase 1 core / state / I/O (see PHASE1.md) |
| `tests/amendment_f.rs` | `process_and_request_debug_do_not_emit_raw_secret_bytes` | Phase 1 core / state / I/O (see PHASE1.md) |
| `tests/amendment_f.rs` | `credential_debug_redacts_tokens_and_envelope_auth` | Credentials phase (credential diagnostics) |
| `tests/amendment_f.rs` | `verified_socket_shape_is_narrow` | Phase 1 core / state / I/O (see PHASE1.md) |
| `tests/amendment_f.rs` | `platform_entrypoints_are_no_arg_and_exact_seventeen_verbs` | Platform grants |
| `tests/amendment_f.rs` | `cycle_listener_reads_map_only_to_read_capability` | Platform grants |
| `tests/amendment_f.rs` | `platform_handshake_rejects_mixed_protocol_identity` | Platform grants |
| `tests/amendment_f.rs` | `notification_profile_contract_is_slash_based_and_key_shape_stays_stable` | Phase 1 core / state / I/O (see PHASE1.md) |
| `tests/confinement_linux.rs` | `started_canaries_prove_namespace_seccomp_and_permission_removal` | Launch and confinement |
| `tests/confinement_macos.rs` | `started_canaries_prove_allow_deny_and_permission_removal` | Launch and confinement |
| `tests/credential_confinement.rs` | `m04_credential_child` | Confined helper integration |
| `tests/credential_confinement.rs` | `m04_confined_primary_adoption_and_unrelated_denial` | Confined helper integration |
| `tests/credential_confinement.rs` | `m04_confined_missing_store_import_uses_candidate_identity` | Confined helper integration |
| `tests/credential_confinement.rs` | `m04_confined_adoption_rpc_removal` | Confined helper integration |
| `tests/credential_confinement.rs` | `m04_confined_import_endpoint_removal` | Confined helper integration |
| `tests/credential_confinement.rs` | `m04_confined_candidate_scope_refusals` | Confined helper integration |
| `tests/credential_confinement.rs` | `m04_confined_candidate_http_uncertainty_never_promotes` | Confined helper integration |
| `tests/fixed_effects.rs` | `refresh_owner_start_and_stop_use_only_the_selected_profile` | Fixed effects |
| `tests/fixed_effects.rs` | `restart_family_has_remote_stop_not_transient_owner_stop` | Fixed effects |
| `tests/fixed_effects.rs` | `update_runs_only_the_fixed_cli_update_effect` | Fixed effects |
| `tests/fixed_effects.rs` | `wrong_profile_is_denied_before_any_fake_codex_launch` | Fixed effects |
| `tests/gateway_reload_confinement.rs` | `gateway_reload_child` | Confined helper integration |
| `tests/gateway_reload_confinement.rs` | `confined_gateway_reload_composes_reads_state_and_narrow_removals` | Confined helper integration |
| `tests/ipc_reply.rs` | `oversized_auth_status_reply_is_delivered_under_bounded_reply_limit` | Wire and IPC |
| `tests/ipc_reply.rs` | `directional_request_and_reply_limits_are_exact_and_directional` | Wire and IPC |
| `tests/ipc_reply.rs` | `typed_process_and_http_replies_preserve_bytes_and_flags` | Wire and IPC |
| `tests/ipc_reply.rs` | `fragmented_header_and_large_concurrent_reader_preserve_payload` | Wire and IPC |
| `tests/ipc_reply.rs` | `descriptor_is_transferred_once_with_cloexec_under_partial_send` | Wire and IPC |
| `tests/ipc_reply.rs` | `backpressure_child_worker` | Wire and IPC |
| `tests/ipc_reply.rs` | `current_thread_backpressure_releases_and_cleans_stalled_child` | Wire and IPC |
| `tests/ipc_reply.rs` | `original_request_controls_http_body_allowance_and_flags_cannot_upgrade_it` | Wire and IPC |
| `tests/ipc_reply.rs` | `capacity_above_ordinary_limit_roundtrips_through_transport_supervisor_and_runtime` | Wire and IPC |
| `tests/maintenance_confinement.rs` | `maintenance_child` | Confined helper integration |
| `tests/maintenance_confinement.rs` | `m03_confined_recover_state_write_and_removal` | Confined helper integration |
| `tests/maintenance_confinement.rs` | `m03_confined_restart_fallback_state_write_and_removal` | Confined helper integration |
| `tests/maintenance_confinement.rs` | `m03_confined_state_policy_rule_removal` | Confined helper integration |
| `tests/maintenance_confinement.rs` | `m03_confined_restart_recovery_grant_removal` | Confined helper integration |
| `tests/maintenance_confinement.rs` | `m03_confined_stale_clear_requires_host_view_absence` | Confined helper integration |
| `tests/maintenance_confinement.rs` | `m03_confined_pid_bound_socket_publication_accepts_distinct_marker` | Confined helper integration |
| `tests/platform_broker.rs` | `broker_transfers_one_rpc_descriptor_and_runs_the_real_upgrade` | Broker |
| `tests/platform_broker.rs` | `prepared_confined_worker_authenticates_and_gets_a_real_broker_reply` | Broker |
| `tests/platform_broker.rs` | `actual_helper_bootstrap_args_mismatch_exits_78_before_context` | Broker |
| `tests/platform_broker.rs` | `actual_helper_wrong_nonce_returns_supervisor_error_before_context` | Broker |
| `tests/platform_broker.rs` | `broker_denies_an_unsupported_fixed_operation_before_effect` | Broker |
| `tests/platform_broker.rs` | `bound_socket_read_and_publish_are_closed_and_pid_bound_in_real_dispatch` | Broker |
| `tests/platform_entrypoints.rs` | `dev_binaries_fail_closed_without_an_immutable_release_manifest` | Launch and confinement |
| `tests/platform_entrypoints.rs` | `helper_entrypoint_rejects_an_eighteenth_verb_before_launch` | Launch and confinement |
| `tests/platform_entrypoints.rs` | `controller_entrypoint_rejects_flags_before_launch` | Launch and confinement |
| `tests/platform_gateway_health.rs` | `gateway_health_child` | Confined helper integration |
| `tests/platform_gateway_health.rs` | `gateway_health_stalled_child` | Confined helper integration |
| `tests/platform_gateway_health.rs` | `confined_gateway_health_reads_through_broker_and_synthetic_loopback` | Confined helper integration |
| `tests/platform_gateway_health.rs` | `confined_gateway_setup_failure_is_not_confinement_and_releases_listener` | Confined helper integration |
| `tests/platform_gateway_health.rs` | `confined_gateway_worker_deadline_reaps_worker_and_releases_listener` | Confined helper integration |
| `tests/platform_gateway_health.rs` | `confined_gateway_capacity_above_budget_remains_unknown_with_same_three_reads` | Confined helper integration |
| `tests/platform_grants.rs` | `all_seventeen_verbs_get_only_their_declared_endpoint_and_fixed_families` | Platform grants |
| `tests/platform_grants.rs` | `write_scope_is_the_exact_profile_and_state_for_mutating_verbs` | Platform grants |
| `tests/platform_grants.rs` | `controller_has_closed_effects_and_writes_only_its_state_root` | Platform grants |
| `tests/platform_grants.rs` | `removing_gateway_read_from_cycle_changes_the_grant_predicate` | Platform grants |
| `tests/platform_grants.rs` | `inspect_has_primary_metadata_visibility_but_no_rpc_permission` | Platform grants |
| `tests/platform_grants.rs` | `cycle_and_inspect_do_not_receive_bound_socket_repairs` | Platform grants |
| `tests/platform_grants.rs` | `retained_call_families_and_owner_capabilities_are_exact` | Platform grants |
| `tests/platform_grants.rs` | `fixed_operation_needs_remain_exhaustive_and_narrow` | Platform grants |
| `tests/platform_grants.rs` | `bound_socket_pid_range_is_platform_bounded` | Platform grants |
| `tests/platform_grants.rs` | `gateway_reload_receives_passive_read_and_only_the_fixed_mac_plist` | Platform grants |
| `tests/platform_grants.rs` | `gateway_pool_repair_uses_only_the_primary_consumer` | Platform grants |
| `tests/platform_release.rs` | `immutable_release_verify_select_and_rollback_bind_exact_abi_bytes` | Release |
| `tests/platform_release.rs` | `rollback_refuses_copied_manifest_at_unverified_previous_target` | Release |
| `tests/platform_release.rs` | `rollback_refuses_alias_and_tampered_canonical_previous_without_selector_changes` | Release |
| `tests/platform_release.rs` | `release_path_rejects_relative_pin_and_wrong_target` | Release |
| `tests/platform_release.rs` | `tampered_manifest_abi_evidence_or_policy_is_refused` | Release |
| `tests/platform_socket_capability.rs` | `broker_socket_metadata_is_profile_only_and_fail_closed` | Broker |
| `tests/platform_socket_capability.rs` | `inspect_metadata_succeeds_but_never_grants_rpc` | Broker |
| `tests/platform_socket_capability.rs` | `external_metadata_is_presence_only_for_a_valid_wrong_peer_record` | Broker |
| `tests/platform_socket_capability.rs` | `external_metadata_refuses_unsafe_directory` | Broker |
| `tests/platform_socket_capability.rs` | `confined_linux_socket_metadata_child` | Broker |
| `tests/platform_socket_capability.rs` | `confined_linux_metadata_hides_external_target_but_worker_probe_succeeds` | Broker |
| `tests/platform_socket_capability.rs` | `confined_linux_missing_record_stays_present_and_probe_succeeds` | Broker |
| `tests/platform_socket_capability.rs` | `confined_mac_fd_ws_child` | Broker |
| `tests/platform_socket_capability.rs` | `confined_mac_fd_to_ws_initializes_under_real_seatbelt` | Broker |
| `tests/platform_socket_capability.rs` | `missing_pid_record_is_denied_on_macos` | Broker |
| `tests/platform_socket_capability.rs` | `direct_in_home_socket_still_initializes` | Broker |
| `tests/platform_socket_capability.rs` | `in_home_symlink_still_initializes` | Broker |
| `tests/platform_socket_capability.rs` | `selected_outside_home_symlink_initializes_after_peer_and_record_checks` | Broker |
| `tests/platform_socket_capability.rs` | `wrong_peer_pid_is_refused` | Broker |
| `tests/platform_socket_capability.rs` | `wrong_path_pid_against_the_pid_record_is_refused` | Broker |
| `tests/platform_socket_capability.rs` | `unexpected_external_symlink_target_is_refused` | Broker |
| `tests/platform_socket_capability.rs` | `regular_file_at_the_fixed_socket_path_is_refused` | Broker |
| `tests/platform_socket_capability.rs` | `another_profiles_pid_record_does_not_authorize_the_selected_profile` | Broker |
| `tests/platform_socket_capability.rs` | `attacker_writable_target_directory_is_refused` | Broker |
| `tests/pool_repair_confinement.rs` | `pool_repair_child` | Confined helper integration |
| `tests/pool_repair_confinement.rs` | `pool_repair_reads_only_the_primary_consumer_under_real_confinement` | Confined helper integration |
| `tests/recovery_safety.rs` | `m03_maintenance_grants_are_state_only` | Confined helper integration |
| `src/bin/watchdog-platform-canary.rs` | `broker_dispatch_requires_the_explicit_fixture_argument_and_marker` | Launch and confinement |
| `tests/release_abi.rs` | `actual_cross_built_linux_artifacts_have_the_required_gnu_abi` | Release |
| `tests/release_abi.rs` | `actual_macos_artifact_has_arm64_platform_and_system_dylibs` | Release |
| `tests/release_abi.rs` | `incompatible_or_malformed_linux_fixtures_are_rejected` | Release |
| `tests/release_abi.rs` | `incompatible_or_malformed_macos_fixtures_are_rejected` | Release |
| `tests/release_abi.rs` | `linux_parser_cannot_be_used_as_a_mac_parser_and_vice_versa` | Release |
| `tests/release_abi.rs` | `actual_vps_debug_artifact_is_not_available_locally` | Release |

## Needed from other phases

- The credentials phase owns the concrete `AccessEnvelope` behind the frozen runtime interface. The broker needs its typed encoder when the helper engine submits an Import candidate.
- Engine integration fixtures need real controller and helper dispatch. Phase 0 currently reserves their executable targets and pins their unresolved behavior in its smoke tests.
- The checked-in presets define configure presets only. Build and test verification can address the corresponding build directories directly.

## Verification

The first Linux ARM64 Debug checkpoint passed 19/19 CTests with GCC 16. The broker suite checks the 320 KiB request and 8,454,144-byte reply frame limits, independent stream truncation flags, malformed tags, partial sends and descriptor ownership. The 2 MiB capacity fixture encodes to 8,388,751 bytes. Rust serde also supplied the expected access-envelope field order and number spelling.

The grant and fixed-effect checkpoint passed 20/20 Debug CTests. Tests executed a fabricated updater and selected gateway runtime, checked the written argv and release path, and refused a changed runtime digest. A build-only negative control added the bound-socket read to Cycle after checking the mutation anchor occurred exactly once. The narrow Cycle test then failed.

The supervisor checkpoint passed 20/20 Debug CTests. A real Unix peer completed the WebSocket initialize exchange through an authenticated broker descriptor. A changed PID, writable external socket directory, wrong profile and missing grant exercised the distinct refusal paths. The fixed-effects tests read the arguments and environment back from a fabricated Codex executable.

The launch checkpoint passed 21/21 Debug CTests. The opt-in Linux namespace test passed all 48 assertions under rootless bubblewrap. The worker installed classic seccomp BPF with the same syscall rules as the Rust seccompiler backend. The kernel rejected new sockets, exec and namespace clone flags, permitted ordinary fork, and returned ENOSYS for clone3. A build-only negative control removed the socket rule and failed the targeted errno test. The macOS implementation selects the original immutable policy files from the verified release.

The release checkpoint passed 22/22 Debug CTests, including 19 verifier cases. The schema-2 golden manifest came from the Rust fixture. Selector alias, changed policy, modified ELF or Mach-O evidence and changed binary bytes are refused. The real historical artifact tests retain their original file-presence gates. Synthetic ARM64 ELF and Mach-O fixtures exercise those ABI rules on both systems.

HTTP uses the frozen I/O descriptor, ada, llhttp, OpenSSL and the system resolver (Asio when available). Offline peers exercised the original 11 transport cases, early hints, chunking, EOF-delimited and incomplete responses, header injection, TLS trust and deadlines spanning handshake and body. A common-name-only synthetic server was accepted before the SAN-only check and refused after it. All network peers were local fixtures. The tests invoked no inference, sent no real notifications and contacted no monitored host. An isolated build of this checkpoint passed 25/25 CTests, including the unchanged Rust engines behind the C++ supervisor.

The two-engine recording fixture uses the C++ channel and a port that records and refuses effects. The unchanged helper and controller returned the expected degraded results, including zero repairs, shares and notifications. All 24 CTests passed after this C++ integration case replaced the separate Rust-only test command.

Profile-scoped helper entry admits the request against the target account registry. The grant carries the discovered credential and socket paths, including a selected primary alias. A missing primary Import requires the absence sentinel and trusted absence of both the credential and the retirement marker. The Rust multi-profile role grants retain their two policy slots. Three checked negative controls removed active membership, marker checking and alias socket resolution in turn. Each failed its matching fixture.

The Darwin link prefers the installed OpenSSL archives so workers can load under the release's existing Seatbelt policy. An ARM64 Mach-O link fixture and its CMake link commands were checked on Linux. The generated worker had no external OpenSSL load command. Putting the dylib ahead of the archives restored that load command. macOS CI exercises the actual worker and policy.

Both the generic IPC channel and the typed broker count escaped strings, byte arrays and nested objects against the transmitting end's frame budget as they encode. A rejected frame sends zero bytes and transfers zero descriptors. Instrumentation on a fabricated 32 MiB string observed no allocation for generic rejection. Restoring full-string serialization caused a 62,914,561-byte allocation in the same test. The request convenience API also verifies both socket deadlines and descriptor ownership on the reply.
