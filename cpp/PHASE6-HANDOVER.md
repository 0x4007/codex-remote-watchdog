# C++ credential-owner handover

The C++ base is `abc63ded6ba023991237a4b234013664b2df244e`. The fetched Rust reference is `992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1`. Its handover changes are `b5dfe41` and `8a21147`. Verification uses generated credentials, disposable homes and recording runtimes.

## Restart checklist

- [x] Read the repository instructions, decisions, Phase 5 and Phase 6 parity reports. Fetch and identify the Rust reference. Inventory both commits and compare the ten requested behaviors.
- [x] Port the envelope and helper import. The three focused wire cases and seven helper handover cases passed in the Linux ARM64 Release build.
- [x] Check the broker candidate gate and confined promotion. The Linux fixture ran the C++ helper with its import grant and a recording transport, then read back the promoted leaf, mode and bindings. The refusal fixtures preserved the original file.
- [x] Port owner selection, generation evidence, bounded refresh ordering and credential-alert recovery. The focused controller cases passed on Linux ARM64.
- [x] Replay the named selection, cycle, helper and confinement regressions on the admitted base. Each reproduced a behavioral assertion failure. The Rust encoder reproduced all three wire fixtures byte for byte.
- [x] Build the clean Release preset and pass the two-cycle regression for an unadvanced refresh followed by handover during cooldown.
- [x] Run the focused tests and the full Linux ARM64 Release CTest suite. Record the behavior-to-test map, toolchain, results and verification limits.

Rust distinguishes a missing profile in an observed host from an unobserved host. Only the former proves absence. A successful refresh of unexpired access triggers inspection. Without proven advancement Rust retains the old observation and uses the persisted attempt and last-refresh times as sharing evidence. A usable unexpired access token can therefore remain quiet while its refresh chain is ineligible as a donor.

Rust's helper checks the previous binding and generation when switching an existing external consumer. A renewal by the same owner uses the existing binding and import CAS. The broker separately requires a bound external destination's current owner to match the candidate. Its handover exception applies to a native destination. The helper and broker tests exercise these distinct rules.

## Behavior and coverage

Paths in the C++ column are relative to `cpp/`. Rust function names refer to the pinned `native/src/` tree.

| # | Rust behavior | C++ implementation | Regression evidence |
| --- | --- | --- | --- |
| 1 | `controller/engine.rs::run_cycle` reserves and runs the single proactive refresh before choosing donors. | `src/controller/engine.cpp::run_cycle` | `refused_owner_refresh_hands_over_and_clears_the_login_alert` checks the refresh target, call count and order relative to export. |
| 2 | `controller/refresh.rs::attempt_proactive_refresh` inspects after either successful result. An advanced generation needs same-account readback and valid access. `sharing.rs::refresh_attempt_did_not_advance` uses the saved attempt across cycles. | `src/controller/refresh.cpp::attempt_proactive_refresh`, `update_refreshed_observation`; `src/controller/sharing.cpp::refresh_attempt_did_not_advance` | `successful_refresh_of_unexpired_access_reinspects_before_sharing`, `expired_access_clears_only_after_the_same_generation_is_read_back`, `m04_failed_attempt_evidence_survives_the_refresh_cooldown`, `persisted refresh failure evidence uses the exact age and advance thresholds` |
| 3 | Sharing receives current refresh failures. A verified handover records the repaired destination/profile. The alert stage filters that pair. | `include/watchdog/controller/sharing.hpp::ShareReport`, `src/controller/sharing.cpp::maintain_shared_access`, `src/controller/engine.cpp::run_cycle` | Both `refused_owner_refresh_*` cycle cases. The positive seeds a prior credential alert and checks its removal. The different-account case requires a recorded VPS refresh and an actionable VPS login alert. |
| 4 | `controller/sharing.rs::owner_needs_rebinding`, `candidates_for` and `select_candidate` distinguish unknown observations, evidence against the owner, and eligible validated native donors. | `src/controller/sharing.cpp::owner_needs_rebinding`, `select_share_owner` | `m04_refused_refresh_on_the_owner_hands_over_to_a_fresher_same_account_host`, `m04_different_account_never_receives_the_owner_credential`, `owner rebinding requires evidence on the established target and profile` and the owner-selection cases below |
| 5 | `controller/sharing.rs::maintain_shared_access` visits VPS, Mac and Pi as destinations. | `src/controller/sharing.cpp::maintain_shared_access` | The full-cycle success case runs with both a VPS and a Pi destination. `owner change imports the exact destination generation even when the access leaf matches` checks the Pi import and its separate adopt request. |
| 6 | `native_binding` derives the native file's owner from its target/profile and identity. The controller removes a stale consumer entry even if sharing cannot proceed. | `src/controller/sharing.cpp::native_binding`, `maintain_shared_access` | The full-cycle success checks that the outgoing handover names the native owner despite a conflicting saved binding. `refused_owner_refresh_never_copies_a_different_account` checks stale-entry removal when there is no eligible donor. |
| 7 | `credentials.rs::AccessEnvelope` admits optional handover only on import. Previous host and profile are closed types. Previous SHA-256 is exactly 64 lowercase hex characters. | `include/watchdog/credentials/owner_handover.hpp`, `src/credentials/credentials.cpp::decode_envelope`, `AccessEnvelope::has_valid_shape`, `to_json`, `src/controller/sharing_wire.cpp::access_request_bytes` | `handover_wire_matches_rust_serde_fixtures`, `controller import bytes match the Rust handover golden`, the malformed/duplicate/null wire tests, and `handover_is_refused_on_every_non_import_access_operation` |
| 8 | `credentials/access.rs::import_shared_access` checks identity and exact generation before replacing native ownership. An external owner change must identify the recorded owner. The helper passes its admitted execution target. | `src/helper/credential_ops.cpp::credential_operation`, `src/credentials/access.cpp::import_shared_access`, `check_destination_owner` | `owner_handover_demotes_the_failed_native_generation_to_the_working_leaf`, `owner_handover_refuses_a_stale_generation_witness`, `handover_external_import_requires_the_recorded_owner_and_generation`, and the refusal cases below |
| 9 | `platform/broker/home.rs::usage_candidate_from_import` derives usage identity from the candidate, checks destination account/user and import CAS, and requires the native target's exact previous host/profile/SHA with a different incoming owner. | `src/broker/home_credentials.cpp::usage_candidate_from_import`, `access_binding` | `usage candidate requires a matching native owner handover and destination identity`, `m04_confined_managed_owner_handover_uses_candidate_identity`, and `m04_confined_managed_owner_handover_refusals_preserve_the_store` |
| 10 | `controller/sharing.rs::rebind_owners` updates saved bindings for observed external consumers matching previous owner, profile, account and user. On recovery the existing credential-alert path clears the superseded alert. | `src/controller/sharing.cpp::rebind_owners`, `maintain_shared_access`, `src/controller/engine.cpp::run_cycle` and the existing `src/controller/alerts.cpp::report_host_local_credentials` | The positive cycle reads back the replacement owner for the native destination and a second observed external profile, preserves a different user's binding, checks the applied event, and verifies the prior alert is gone with zero notification requests. |

With a recorded attempt and a known last refresh, the Rust failure predicate requires an age of at least two refresh intervals and an attempt more than 60 seconds after the last refresh. A missing last-refresh time also satisfies the predicate when an attempt exists. A donor needs a current valid verdict, unexpired access, a refresh token, hashes for its generation and leaf, and the selected account. A destination with an existing credential must match the donor's account and user. For an absent file Rust uses the configured account pin first, followed by the established binding and destination metadata.

`unadvanced refresh permits same-account handover on the next cooldown cycle` runs the controller twice against the same state store. The first cycle reads back an unchanged native generation after a successful refresh response. A validated donor appears in the next five-minute cycle. The test reads back the new binding and checks that the controller issued no second refresh or notification.

The broker and helper cases use different generation values at the destination and donor. The confined test admits the normal import grant against a private home, bootstraps the C++ fixture worker, invokes the helper and uses a recording transport. It checks the credentials supplied for the usage check while the old destination still exists. After promotion it checks the exact access-only leaf, mode 0600, and both binding files.

## Rust test inventory and base replay

All six `controller/sharing/owner_selection.rs` tests have same-named counterparts in `tests/controller/sharing_test.cpp`. The rewritten `m04_unknown_owner_does_not_rebind_without_a_proven_failure` retains the old unknown and unobserved-host refusals and exercises an invalid observed owner with a usable alternate. `m04_usable_established_owner_survives_a_fresher_alternate` and `m04_unbound_consumer_retains_fresh_same_account_selection` retain their original outcomes.

The two new `controller/sharing/wire_contract.rs` cases exercise real helper export and import in `tests/helper/helper_access_test.cpp`. The three existing wire cases for exact-leaf import, malformed/old wire refusal and independent native preservation remain covered in `tests/controller/sharing_wire_test.cpp`. The two `tests/controller_cycle.rs` regressions run through `run_cycle` in `tests/controller/sharing_cycle_test.cpp`. The new `tests/credential_confinement.rs` regression runs through C++ worker confinement in `tests/platform/credential_confinement_test.cpp`.

The other Rust test edits initialize `handover: None` in pre-existing fixtures. C++ defaults that trailing member to absent and omits it on the wire. The counterparts exercise credential policy and typed SSH argv in `tests/credentials/credentials_test.cpp` and `tests/io/ssh_test.cpp`, export in `tests/helper/helper_access_test.cpp`, adoption in `tests/helper/probe_test.cpp`, and candidate and pool confinement in `tests/platform/{credential_confinement_test,pool_repair_confinement_test}.cpp`. The pool confinement cases are macOS-specific. The golden tests check legacy import and export bytes with the member absent.

A second Release build used a detached checkout of `abc63de` with the regression tests overlaid. A test-only overload forwarded the new failures argument to the original six-argument selector by dropping that argument, which the old controller could not consume. The production selection logic was the base version. For the two helper wire tests, the base fixture emitted the new JSON member through its existing flattened extra fields. The base engine, filesystem importer and broker ran their original implementations.

| Base regression | Observed result before the port |
| --- | --- |
| Refused owner selection | Returned the VPS. The test required the Pi. |
| Failed attempt during cooldown | Returned the VPS despite the persisted attempt and six-day-old generation. The test required the Pi. |
| Different-account selection | Returned the refused VPS when the only alternative belonged to the other account. The test required an empty result. |
| Two full cycles | The repair cycle performed zero imports and requested a login alert. The different-account cycle already refused the copy, but retained a stale consumer entry for the observed native destination. |
| Two helper wire tests | The exact generation failed to promote. The stale witness received the unconditional native-preservation refusal. |
| Confined managed import | Issued zero usage requests, left the native credential in place and created no new owner binding. |

The cross-account cycle supplies matching validation receipts for both synthetic generations and asserts that one refresh actually ran. This exercises the refusal that the Rust test names. Its original fixture's default validation SHA differs from both observed SHAs.

## Wire fixtures and refusals

The three files in `tests/fixtures/handover/` contain compact JSON with no trailing newline. A Rust peer linked to the pinned `watchdog_native` and `serde_json` libraries constructed each envelope, encoded it with `serde_json::to_vec` and decoded it with `parse_access_only_request`. Its separately generated files matched the checked-in bytes. The C++ tests parse and re-encode the same bytes, including the flattened binding extras, optional auth timestamp and handover field order.

| Rust-generated file | SHA-256 |
| --- | --- |
| `import-handover.json` | `3ea213454790fdf0bad7bb074fd15bb3e82cdd37e7f11ed65b199db9c222db98` |
| `import-no-handover.json` | `06c4edf862b05ec328c7f1f67164a46c71bcd543ebb52567dcf818bf93fa36c8` |
| `export-no-handover.json` | `ace69c3b82495d5fa4ab5ff6e1fe2d47173f734e95747c35c52facee70141614` |

The helper refusal tests snapshot the disposable home's paths, contents, inodes, modes and modification times. They cover the wrong previous SHA, previous owner, proposed owner equal to the native owner, different account or user, and a witness on export, adopt or gateway-pool-repair. They also cover retrying the original successful import with the old CAS and delivering an old external-owner witness after a same-owner renewal with the new CAS. The broker tests independently refuse mismatched evidence. `usage candidate retains the existing owner check for an external destination` covers the Rust broker limit on changing an already-bound external file.

## Linux ARM64 verification

The local Linux ARM64 `linux-arm64-release` run on 2026-12-12 passed 36/36 CTests. The configure, build and test logs contained zero warnings. [Local Release evidence](tests/port/REPORT.md#linux-arm64-release)

Ubuntu 26.04 AArch64 used Clang 21.1.8, GNU ld 2.46, CMake 4.5.1, Ninja 1.13.2 and the repository's checksum-verified Jammy ARM64 sysroot. The Rust peer used the locked Cargo dependencies offline. The repository supplies a Release configure preset. Its documented CTest entry point is `ctest --test-dir BUILD --output-on-failure`. [Release build instructions](LINUX-ARM64-RELEASE.md)

The clean Release build passed all 30 focused cases across the controller (16), helper (7), credential wire (3), broker (2) and confined worker (2). At the pinned Rust revision, all 11 owner-selection and wire-contract tests and both `refused_owner_refresh` controller-cycle tests passed offline.

Eight separate builds removed one guard each from a disposable copy of the corresponding translation unit. Each mutation required its text anchor to occur exactly once, then replaced the object in a copy of its Release archive and relinked the test executable. Every control produced a failed test assertion.

| Removed check | Test that failed |
| --- | --- |
| Previous native generation matches | `owner_handover_refuses_a_stale_generation_witness` |
| Previous external generation matches | `handover_replay_after_external_generation_advances_preserves_the_new_leaf` |
| Handover allowed only on import | `handover_is_refused_on_every_non_import_access_operation` |
| Previous owner is the broker target | `usage candidate requires a matching native owner handover and destination identity` |
| Previous generation matches at the broker | The same broker test |
| Donor matches the selected account pin | `m04_different_account_never_receives_the_owner_credential`, with an absent destination |
| Import required on an owner change with equal leaf bytes | `owner change imports the exact destination generation even when the access leaf matches` |
| Repaired destination/profile filtered before alerting | `refused_owner_refresh_hands_over_and_clears_the_login_alert` |

The original stock Release build emitted a deprecation from libstdc++ 12's own temporary-buffer implementation and an unused C++ static-link flag on the C-only stack guard test. The clean verification build scoped the vendor deprecation exemption to that one stdlib header, promoted project deprecations to errors, and applied the static-link flag to C++ links. The configure, build and test logs contained zero warnings. All four production executables matched the SHA-256 of the preceding Release build. The original clean suite included `platform.engine_integration` and `apps.bundle_artifacts`.

The following commands reproduce the diagnostic settings after preparing the verified sysroot and Rust fixture workers with the linked instructions. Use an absolute temporary `work` directory outside the checkout. Cargo's offline setting applies during all builds and tests.

```sh
cat > "$work/stdlib-diagnostics.map" <<'MAP'
[deprecated-declarations]
src:*/include/c++/12/bits/stl_tempbuf.h
MAP
export CARGO_HOME="$work/cargo" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
cmake -S cpp --preset linux-arm64-release -B "$work/release/build" \
  -DWATCHDOG_ARM64_SYSROOT="$work/release/sysroot" \
  -DWATCHDOG_BUILD_TESTS=ON -DWATCHDOG_ENGINE_FIXTURES="$work/engine-fixtures" \
  "-DCMAKE_CXX_FLAGS_RELEASE=-O3 -DNDEBUG -Werror=deprecated-declarations --warning-suppression-mappings=$work/stdlib-diagnostics.map" \
  "-DCMAKE_EXE_LINKER_FLAGS=--ld-path=/usr/bin/ld.bfd -pie -Wl,-z,relro" \
  -DCMAKE_CXX_STANDARD_LIBRARIES=-static-libstdc++
cmake --build "$work/release/build" --target watchdog_gateway_rust_peer --parallel 1
cmake --build "$work/release/build" --parallel 2
ctest --test-dir "$work/release/build" --parallel 2 --output-on-failure
```

The confined handover worker used the real broker, worker sandbox and admitted primary profile with a synthetic home, recording transport and fixed helper clock. The existing transport suites used their own disposable HTTP/TLS and Unix-socket peers. Hosted CI on the result commit, macOS ARM64 execution and live fleet recovery remain unverified. The diff from `abc63de` is confined to the assigned C++ paths.
