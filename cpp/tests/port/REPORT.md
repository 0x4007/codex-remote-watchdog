# Rust corpus coverage

- [x] Fetch and read the production Rust reference. Compare its module and integration-test inventory with the branch.
- [x] Verify and commit the module and test maps.
- [ ] Run the source checker and its temporary missing-mapping control.
- [ ] Add the checker to both CI jobs and parse the workflow.
- [ ] Check the phase documents against source and observed results.
- [ ] Run the full Linux ARM64 Release CTest suite, check diagnostics and audit changed paths.

The maps describe the Rust files committed alongside the C++ port. At review time, `origin/main` had the same 75 module paths. Its integration suite had 34 files and 258 annotations. The branch adds the standalone replay oracle, retains four older seventeen-verb test names, and predates three mainline handover tests. All three handover tests have exact C++ names. The checker reads the local tree so a fresh checkout can verify the maps offline.
