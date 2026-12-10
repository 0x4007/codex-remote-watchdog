# C++ Phase 0

Base commit `cd6108fd4ee4490beca8eea245ebed4b6a68faec` on `cpp-port`.
Use `git rev-parse HEAD` for the current checkout. The final verification
record will name the tested implementation commit.

## Checklist

- [x] Read the native foundation, release decisions, architecture and operations contracts.
- [x] Create the Ninja project, four ARM64 presets, nine archives and four unresolved programs.
- [x] Vendor doctest and exercise all four programs.
- [ ] Implement dynamic account discovery, markers and account fixtures.
- [ ] Implement bounded JSON parity comparison and exercise a real mismatch.
- [x] Define and validate both ARM64 CI jobs.
- [ ] Record the final Linux build, tests, local stage and tracked path checks.

## Build checkpoint

On Linux AArch64, `cmake -S cpp --preset linux-arm64-debug` and
`cmake --build cpp/build/linux-arm64-debug --parallel 2` built nine static
libraries and four executables. Each program returned 78 with no arguments,
0 for `--version` alone and 78 for `--version extra`. The compiler selected
by the runner was GNU C++ 15.2.0.

`phase0.smoke` passed in CTest for all four programs, including the extra
argument case. The vendored doctest v2.5.3 header and MIT license match the
upstream hashes recorded in `third_party/doctest/README.md`.

The workflow parsed locally with PyYAML. Its three triggers select builds on
`ubuntu-24.04-arm` and `macos-15`. Each job checks the machine architecture,
uses the pinned checkout action with read-only contents permission, and runs
its matching Debug preset with CTest.

## Needed from the foundation phase

No cross-boundary edits are required for the skeleton.

## Not done

macOS ARM64 CI is pending a branch push. Runtime ports, release packaging,
release ABI verification and production activation are outside Phase 0.
