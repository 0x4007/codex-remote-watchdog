# Rust corpus coverage

- [x] Fetch and read the production Rust reference. Compare its module and integration-test inventory with the branch.
- [x] Verify and commit the module and test maps.
- [x] Run the source checker and its temporary missing-mapping control.
- [x] Add the checker to both CI jobs and parse the workflow.
- [x] Check the phase documents against source and observed results.
- [x] Run the full Linux ARM64 Release CTest suite, check diagnostics and audit changed paths.

## Source inventory

Run from the repository root with Python 3.9 or later.

```sh
python3 -B cpp/tests/port/check_corpus.py
python3 -B cpp/tests/port/check_corpus.py --self-test
```

The module map covers 75 Rust files. Eight modules have a direct `#[cfg(test)]` declaration. Two additional files inherit that declaration from their parents, `platform/tests.rs` and `platform/broker/tests.rs`. The partial CLI entry identifies the two selector verbs that still return 64. [Module map](module-map.json)

The test map covers 256 annotated functions in 35 integration files. A string names an exact C++ `TEST_CASE` in the row's listed files. There are 249 exact functions, including one baseline split across two same-named C++ cases. Six further functions map to C++ cases with different names. The lock fixture shares its parent's contention case and the redaction test requires both halves of a split. The remaining function, `replay_cycle_sequence`, drives the standalone comparison with `cpp-oracle`. [Test map](test-map.json)

The self-test runs the checker on a temporary map with one Rust function removed. It requires exit 1 and a diagnostic naming that function. The source inventory includes platform-specific and opt-in tests. The two opt-in confinement canaries carry doctest's skip decorator. [Source checker](check_corpus.py) · [Confinement cases](../platform/confinement_test.cpp)

Both ARM64 CI jobs declare the checker and its negative control as the first step after checkout. A local PyYAML parse verified the step and its working directory in each job. The same check passed from a read-only source archive in an isolated network namespace with an empty temporary directory. [C++ workflow](../../../.github/workflows/cpp.yml)

The maps describe the Rust files committed alongside the C++ port. On 2026-12-12, the fetched production reference had the same 75 module paths, with 34 integration files and 258 annotations. The branch adds the standalone replay oracle, retains four older seventeen-verb test names, and predates three mainline handover tests. All three handover tests have exact C++ names. [Controller cases](../controller/sharing_cycle_test.cpp) · [Confined handover case](../platform/credential_confinement_test.cpp)

## Linux ARM64 Release

The local 2026-12-12 run used the `linux-arm64-release` preset on Ubuntu 26.04.1 AArch64 with Clang 21.1.8, GNU ld 2.46, CMake 4.5.1 and Ninja 1.13.2. All eleven Jammy archives passed the repository's SHA-256 checks. The build used the documented libstdc++ header diagnostic settings, two build jobs and offline Rust fixture workers. Configure, fixture, build and test logs contained zero warnings. [Release inputs](../../LINUX-ARM64-RELEASE.md) · [Diagnostic settings](../../PHASE6-HANDOVER.md#linux-arm64-verification)

```text
$ ctest --test-dir "$work/release/build" --parallel 2 --output-on-failure
100% tests passed out of 36
```

The 36 CTests include `apps.linux_stack_guard` from the fleet Release preset, `apps.bundle_artifacts`, `platform.engine_integration` and `controller.gateway_rust_parity`. The standalone Debug replay also matched the active gateway on seven events and five calls in each engine, with zero differing paths. Hosted macOS Seatbelt execution remains unverified in this review. [Stack-guard registration](../apps/bundle-apps.cmake) · [Replay results](../../PHASE6-PARITY.md#linux-arm64-replay-results) · [macOS evidence limits](../../PHASE6-ACCOUNTS.md#unproven-on-this-runner)
