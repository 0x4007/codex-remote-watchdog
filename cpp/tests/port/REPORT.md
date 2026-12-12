# Rust corpus coverage

- [x] Fetch and read the production Rust reference. Compare its module and integration-test inventory with the branch.
- [x] Verify and commit the module and test maps.
- [x] Run the source checker and its temporary missing-mapping control.
- [x] Add the checker to both CI jobs and parse the workflow.
- [ ] Check the phase documents against source and observed results.
- [ ] Run the full Linux ARM64 Release CTest suite, check diagnostics and audit changed paths.

## Source inventory

Run from the repository root with Python 3.9 or later.

```sh
python3 -B cpp/tests/port/check_corpus.py
python3 -B cpp/tests/port/check_corpus.py --self-test
```

The module map covers 75 Rust files. Eight modules have a direct `#[cfg(test)]` declaration. Two additional files inherit that declaration from their parents, `platform/tests.rs` and `platform/broker/tests.rs`. The partial CLI entry identifies the two selector verbs that still return 64. [Module map](module-map.json)

The test map covers 256 annotated functions in 35 integration files. A string names an exact C++ `TEST_CASE` in the row's listed files. There are 249 exact functions, including one baseline split across two same-named C++ cases. Six functions have explicit target names. The lock fixture shares its parent's contention case and the redaction test requires both halves of a split. The remaining function, `replay_cycle_sequence`, drives the standalone comparison with `cpp-oracle`. [Test map](test-map.json)

The self-test runs the checker on a temporary map with one Rust function removed. It requires exit 1 and a diagnostic naming that function. The source inventory includes platform-specific and opt-in tests. The two opt-in confinement canaries carry doctest's skip decorator. [Source checker](check_corpus.py) · [Confinement cases](../platform/confinement_test.cpp)

Both ARM64 CI jobs run the checker and its negative control immediately after checkout. A local PyYAML parse verified the step and its working directory in each job. The same check passed from a read-only source archive in an isolated network namespace with an empty temporary directory. [C++ workflow](../../../.github/workflows/cpp.yml)

The maps describe the Rust files committed alongside the C++ port. On 2026-12-12, the fetched production reference had the same 75 module paths, with 34 integration files and 258 annotations. The branch adds the standalone replay oracle, retains four older seventeen-verb test names, and predates three mainline handover tests. All three handover tests have exact C++ names. [Controller cases](../controller/sharing_cycle_test.cpp) · [Confined handover case](../platform/credential_confinement_test.cpp)
