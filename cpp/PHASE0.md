# C++ Phase 0

Base commit `cd6108fd4ee4490beca8eea245ebed4b6a68faec` on `cpp-port`.
Use `git rev-parse HEAD` for the current checkout. The final verification
record will name the tested implementation commit.

## Checklist

- [x] Read the native foundation, release decisions, architecture and operations contracts.
- [x] Create the Ninja project, four ARM64 presets, nine archives and four unresolved programs.
- [x] Vendor doctest and exercise all four programs.
- [x] Implement dynamic account discovery, markers and account fixtures.
- [x] Implement bounded JSON parity comparison and exercise a real mismatch.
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

## Account matrix

`accounts.registry` passed on Linux ARM64. All cases use generated homes and
state roots in the build directory.

| Fixture | Observed result |
| --- | --- |
| `.codex`, `.codex-pavlovcik`, `.codex-ubiquity` | Three profiles in ID order with the expected auth, config and native socket paths. |
| Add `.codex-team/auth.json` between two calls | The same running test binary discovers `team` on the second call. |
| Invalid ID, traversal, separator or nested profile | Invalid IDs are refused, matching malformed directories produce typed diagnostics, and scanning stays at direct children. |
| Missing auth, symlinked auth or directory, wrong file type | Missing auth is ignored. Malformed entries get diagnostics and the valid sibling is returned. |
| Group/other-writable or unreadable directory | Diagnostic identifies the failing entry. The valid primary survives. |
| Both spellings of primary, in either creation order | `.codex` wins. The `.codex-primary` duplicate is diagnosed. The alias alone is accepted. |
| Retired marker on `team`, including simultaneous silence | `team` is omitted. A snapshot verifies the names, file bytes, modes and mtimes under both roots. |
| Retired malformed entry and retired primary aliases | Retirement is checked once per ID before account inspection. Only the active sibling appears, with no diagnostic for retired accounts. Both retirement regression tests failed against the prior implementation. |
| Silence marker on `pavlovcik` | The profile is returned with `silent=true`. With no marker the same ID has `silent=false`. |
| Malformed or inaccessible marker | Unknown retirement withholds the affected profile. Unknown silence keeps the profile silent. |
| Supplied roots | A missing state root stays absent. A missing home or symlinked root gets a diagnostic. Ancestors supplied by the caller are trusted. |

## Parity controls

The direct `/bin/cat` comparison returned 0. The fixture helper changed
`"ready"` to `"busy"` and the harness returned exactly 1. Its first
difference was `$.results[0].status`, with both values in the diagnostic.
The integrated suite passed all 15 CTest entries, including 13 parity cases
for normalization, numeric precision, missing fields, both streams,
truncation refusal, child status and deadlines.

## Needed from the foundation phase

No cross-boundary edits are required for the skeleton.

## Not done

macOS ARM64 CI is pending a branch push. Runtime ports, release packaging,
release ABI verification and production activation are outside Phase 0.
