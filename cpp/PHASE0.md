# C++ Phase 0

Branch `cpp-port`, verified on 2026-12-10.

| Revision | SHA |
| --- | --- |
| Base | `cd6108fd4ee4490beca8eea245ebed4b6a68faec` |
| Tested implementation head | `f42e0ac1e41bb79248c462ab4a7f1a81da5b24d9` |

The documentation-only commit immediately after the tested head records
these results. `git rev-parse HEAD` identifies the checkout including this report.

## Checklist

- [x] Read the native foundation, release decisions, architecture and operations contracts.
- [x] Create the Ninja project, four ARM64 presets, nine archives and four unresolved programs.
- [x] Vendor doctest and exercise all four programs.
- [x] Implement dynamic account discovery, markers and account fixtures.
- [x] Implement bounded JSON parity comparison and exercise a real mismatch.
- [x] Define and validate both ARM64 CI jobs.
- [x] Record the final Linux build, tests, local stage and tracked path checks.

## Files changed

| Directory | Files |
| --- | --- |
| `.github/workflows/` | `cpp.yml` |
| `cpp/` | `.gitignore`, `CMakeLists.txt`, `CMakePresets.json`, `PHASE0.md`, `README.md` |
| `cpp/cmake/` | `profiles.cmake` |
| `cpp/include/watchdog/accounts/` | `registry.hpp` |
| `cpp/src/accounts/` | `registry.cpp` |
| `cpp/src/apps/phase0/` | `main.cpp`, `phase0_unresolved.cpp` |
| `cpp/tests/accounts/` | `registry_test.cpp` |
| `cpp/tests/smoke/` | `phase0_test.cpp` |
| `cpp/parity/skeleton/` | `CMakeLists.txt`, `fixture.json`, `fixture_helper.cpp`, `harness.cpp`, `json.cpp`, `json.hpp`, `process.cpp`, `process.hpp`, `verify_parity.cmake` |
| `cpp/third_party/doctest/` | `doctest.h`, `LICENSE.txt`, `README.md` |

## Linux ARM64 verification

The runner used Ubuntu 26.04.1 LTS on AArch64, CMake 4.5.1, Ninja 1.13.2
and GNU C++ 15.2.0 for Debug. From the repository root, the clean build and
local install used these commands.

```sh
cmake -S cpp --preset linux-arm64-debug
cmake --build cpp/build/linux-arm64-debug --target clean
cmake --build cpp/build/linux-arm64-debug --parallel 2
ctest --test-dir cpp/build/linux-arm64-debug --output-on-failure
cmake --install cpp/build/linux-arm64-debug --prefix cpp/build/phase0-stage
```

All 15 CTest entries passed. The build produced nine static libraries and
the stage contained exactly four ARM64 executables in `bin/`. Each staged
file matched the corresponding build output byte for byte.

```sh
set -eu
build=cpp/build/linux-arm64-debug
for app in run-controller run-helper watchdog-native-ops watchdog-platform-canary; do
  status=0
  "$build/$app" || status=$?
  test "$status" -eq 78
  "$build/$app" --version
  cmp "$build/$app" "cpp/build/phase0-stage/bin/$app"
done
```

All four default invocations wrote `phase0 unresolved` to stderr and exited
78. All four version invocations wrote `watchdog-cpp phase0` to stdout and
exited 0. `phase0.smoke` also checked the unused stream was empty and
`--version extra` returned 78. The vendored doctest v2.5.3 header and MIT
license matched the upstream hashes in `third_party/doctest/README.md`.

The Release preset also passed all 15 tests with GNU C++ 13.4.0.

```sh
cmake -S cpp --preset linux-arm64-release -DCMAKE_CXX_COMPILER=/usr/bin/g++-13
cmake --build cpp/build/linux-arm64-release --parallel 2
ctest --test-dir cpp/build/linux-arm64-release --output-on-failure
```

Compiler commands contained `-std=c++20` and
`-Wall -Wextra -Wshadow -Wconversion -Werror`. A separate Linux Clang 21.1.8
syntax check covered the sources and tests using libc++ 21.1.8 headers
extracted from the distro package into the build directory. Configuring
with `WATCHDOG_BUILD_TESTS=OFF` also built the libraries and four programs.

```sh
clang++ -std=c++20 -nostdinc++ \
  -isystem cpp/build/clang-libcxx-check/sysroot/usr/lib/llvm-21/include/c++/v1 \
  -Wall -Wextra -Wshadow -Wconversion -Werror -Icpp/include \
  -isystem cpp/third_party/doctest -fsyntax-only cpp/src/accounts/registry.cpp \
  cpp/src/apps/phase0/*.cpp cpp/parity/skeleton/*.cpp cpp/tests/accounts/*.cpp cpp/tests/smoke/*.cpp
cmake -S cpp -B cpp/build/no-tests -G Ninja -DCMAKE_BUILD_TYPE=Release -DWATCHDOG_BUILD_TESTS=OFF
cmake --build cpp/build/no-tests --parallel 2
```

## Account matrix

`accounts.registry` passed all 14 doctest cases on Linux ARM64. They use
generated homes and state roots in the build directory.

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
`"ready"` to `"busy"` and the harness returned exactly 1.

```sh
set -eu
parity_dir=cpp/build/linux-arm64-debug/parity/skeleton
"$parity_dir/watchdog-parity" --fixture cpp/parity/skeleton/fixture.json \
  --rust-command /bin/cat --cpp-command /bin/cat
status=0
"$parity_dir/watchdog-parity" --fixture "$parity_dir/mismatch.json" \
  --rust-command /bin/cat --cpp-command "$parity_dir/watchdog-parity-fixture" || status=$?
test "$status" -eq 1
```

```text
Mismatch at $.results[0].status
Rust: "ready"
C++: "busy"
```

The 13 parity CTests include normalization of reordered objects and all five
volatile fields, preservation of `timestamp_ms`, exact large numbers, missing
versus null, a path with spaces, both stream caps, child exits and deadlines.

## Workflow and scope

PyYAML parsed the workflow. Local checks confirmed push, pull request and
manual triggers, the `ubuntu-24.04-arm` and `macos-15` runner labels and
matching Debug presets. Both checkout steps use the 40-character SHA
`de0fac2e4500dabe0009e67214ff5f5447ce83dd`. The workflow requests read-only
contents access, disables credential persistence and references no secrets.
macOS ARM64 runtime verification is pending CI after a push.

```sh
git diff --check
git diff --check cd6108fd4ee4490beca8eea245ebed4b6a68faec..HEAD
git diff --name-only cd6108fd4ee4490beca8eea245ebed4b6a68faec..HEAD
git status --porcelain --untracked-files=all
```

Both whitespace checks passed. The base-to-head diff contained the 25 owned
paths above. The implementation checkout was clean and build output stayed
under the ignored `cpp/build/` directory.

## Needed from the foundation phase

The build, registry and offline fixture tools are self-contained within the
Phase 0 paths.

## Not done

Hosted CI awaits a branch push. Full Rust/C++ behavior comparison awaits
ported runtime operations and their offline fixture adapters. Controller,
helper and platform effects, schema-2 packaging, release ABI verification
and deployment belong to later work.
