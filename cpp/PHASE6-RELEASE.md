# Fleet release bundle verification

The C++ release base is `9f6da9fd81455e139ae7938964821a09e52dc434`. The Rust release operator on the fetched production `origin/main` is `992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1`. Each hosted build must resolve production main again. Rust remains the fleet implementation until cutover.

## Release checklist

- [x] Read the release and operator contracts and build the independent Rust operator on Ubuntu 26.04 AArch64.
- [x] Configure the release preset with static libstdc++ on C++ links and the Phase 6 diagnostic mapping for Jammy's `bits/stl_tempbuf.h`. A project-source deprecation still fails the build.
- [x] Configure and build the four native Linux Release targets from the checksum-locked Jammy sysroot.
- [x] Run Rust-first bundle acceptance on actual compiler output, including the ABI and inventory checks. The operators agreed on all four ABI reports and the 12 payloads at `3294d1f`. Both rejected a same-size change to `run-helper`.
- [x] Exercise the one-shot scope sampler with synthetic accounting records. Six offline tests covered the launcher argv, scope values, bounded output, medians, peak and failure exits.
- [x] Parse both hosted job definitions, including archive checksum verification and action pins. Reversing the verifiers, invoking an in-stage verifier, moving the action pin to a tag or running the sampler live each failed the workflow test.
- [x] Run the full Linux Release CTest. All 36 passed at `9d82bd7`. The Linux release commands also ran from a separate clean checkout. The archived manifest matched the original and both operators accepted the unpacked payloads.
- [ ] Obtain hosted workflow artifacts for the result commit on both platforms.
- [ ] Obtain separately authorized Pi resource samples and fleet Mac load evidence.
