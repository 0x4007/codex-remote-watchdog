# C++ Phase 5 — native applications and staged bundles

All four executables now run their native entry points. The original Linux ARM64 Debug run passed 33/33 CTests. The original Release binaries required GLIBC 2.34 and had a direct dependency outside the fleet allowlist. Packaging refused them with exit 66 and left the target directory absent. Independent Rust and C++ operators verified the Linux and macOS fixture bundles. [Linux ARM64 fleet release and reproduction](LINUX-ARM64-RELEASE.md)

The local Linux ARM64 `linux-arm64-release` run on 2026-12-12 passed 36/36 CTests. The configure, build and test logs contained zero warnings. [Local Release evidence](tests/port/REPORT.md#linux-arm64-release)

| Revision | Git object |
| --- | --- |
| Reviewed Phases 0–4 | `0a163ab3f4c6971baa5fd846d6af3dfd779ae4e2` |
| Tested Phase 5 implementation | `a8da90440f5c550aa3ff09f3a37276fbf6e10be0` |
| Tested source tree | `287c7b9bb5e1bf9399e2b6a740aeebabba34a8cc` |
| Rust mainline used for comparison | `992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1` |

## Executable evidence

| Program | Entry contract | Exercised offline |
| --- | --- | --- |
| `run-controller` | Accepts no arguments. A supervisor binds its executable to the immutable release path and role, verifies the release and prepares the existing grant. The worker requires the FD 3 handshake before calling `run_cycle` with a file state store, broker runtime and system clock. It flushes the public worker journal. | A real Linux worker ran in Bubblewrap with a synthetic Pi state directory and a recording broker. Both due hosts timed out at the recording peer. The test read back the journal and both host records. Tests also cover damaged state, mismatched bootstrap, displaced executables and the bare-build release refusal. |
| `run-helper` | Parses 19 verbs. The platform admits the selected profile, enforces the 256 KiB stdin limit and bootstraps the worker. The worker dispatches with the verified invocation and capabilities, account registry and access-only envelope encoder. A completed dispatch emits one newline-terminated helper envelope. | All 19 argv forms reached the private worker boundary. Real Linux workers returned `inspect` JSON for a synthetic account, reported a broker-denied gateway pool read as unknown, and refused a Pi update before any broker effect. Confined gateway service workers exercised the exact read and effect grants against a recording broker. |
| `watchdog-native-ops` | Supports native `manifest`, `verify`, `abi`, and `resource`. The C++ packager uses `bundle-manifest` and `bundle-verify`. Selector verbs exit 64. | Tests used real file hashes and ABI parsers on a disposable release, compared manifest bytes, rejected altered files, exercised a closed stdout pipe and read a synthetic cgroup through the actual `resource` CLI. |
| `watchdog-platform-canary` | Reads or creates fixed fixture leaves, connects to a fixture Unix socket, exchanges ping/pong on an inherited unnamed Unix stream and accepts exactly `/usr/bin/true` for `exec`. The broker canary requires both the worker marker and `broker-bootstrap`. | Disposable file/socket fixtures, a positive FD 3 bootstrap followed by a typed denial, and Linux seccomp on/off controls for real syscalls. The Rust-only `tokio` operation exits 65 on Linux and 64 on macOS. |

Invalid argv returns 64. For the engines, invalid input or state returns 65, top-level denied or unresolved work returns 78, and other worker failures return 1. A helper can return 0 with negative evidence in its envelope. For example, the pool fixture returned `state=unknown`. The helper target defaults to the local platform's supervised host. An explicit matching `vps` or `mac` is accepted. Linux also accepts `pi` for internal helper work. A malformed target, a cross-platform target, or a malformed worker marker fails before dispatch. The controller worker is Pi-only. The C++ operator and canary reject trailing operands that the Rust reference ignores.

The canary accepts `read`, `written` and `fixture.sock` leaves in privately owned fixture directories under `/tmp/watchdog-{linux,mac}-canary-XXXXXX`, including the native `home/.codex` and `outside` test layout. Writes create a new file. The fixture result records the started marker, syscall result and errno. The existing namespace and Seatbelt library suites use their Phase 2 fixture worker.

## Build and verification commands

These commands record the original Phase 5 build at `a4ad0d8899b54fd5f80e5406743b85952cea4a5f`. Run from the repository root. The runner was Ubuntu 26.04.1 AArch64 with glibc 2.43, CMake 4.5.1, Ninja 1.13.2 and Bubblewrap. Debug used GCC 15.2.0. The five mixed-engine Rust test peers were built once and reused in Release. The dependency preparation command was `CARGO_HOME="$PWD/cpp/build/cargo-home" cargo fetch --locked --manifest-path native/Cargo.toml --target aarch64-unknown-linux-gnu`. Compilation and runtime comparisons used the populated cache offline.

```sh
export CARGO_HOME="$PWD/cpp/build/cargo-home"
export CARGO_NET_OFFLINE=true
cmake -S cpp --preset linux-arm64-debug -DOPENSSL_USE_STATIC_LIBS=TRUE
cmake --build cpp/build/linux-arm64-debug --parallel 2
ctest --test-dir cpp/build/linux-arm64-debug --output-on-failure
```

Release used Clang 21.1.8, GNU ld 2.46 and a workspace-local AArch64 sysroot. For this run, `dpkg-deb -x` unpacked ARM64 packages verified against the signed Ubuntu Jammy and Jammy Updates indexes under `cpp/build/jammy/sysroot`. The inputs were libc6 and libc6-dev 2.35-0ubuntu3.19, linux-libc-dev 5.15.0-208.218, libgcc-12-dev, libgcc-s1, libstdc++-12-dev and libstdc++6 12.3.0-1ubuntu1~22.04.3, libssl-dev and libssl3 3.0.2-0ubuntu1.31, and zlib1g-dev and zlib1g 1:1.2.11.dfsg-2ubuntu9.2. The extraction command for each downloaded package was `dpkg-deb -x "$archive" "$PWD/cpp/build/jammy/sysroot"`. The deprecation warning override below accommodates libstdc++ 12's own use of a deprecated temporary-buffer function in `std::stable_sort`.

```sh
sysroot="$PWD/cpp/build/jammy/sysroot"
export PKG_CONFIG_SYSROOT_DIR="$sysroot"
export PKG_CONFIG_LIBDIR="$sysroot/usr/lib/aarch64-linux-gnu/pkgconfig:$sysroot/usr/share/pkgconfig"
cmake -S cpp --preset linux-arm64-release \
  -DCMAKE_C_COMPILER=/usr/bin/clang-21 -DCMAKE_CXX_COMPILER=/usr/bin/clang++-21 \
  -DCMAKE_SYSROOT="$sysroot" \
  -DCMAKE_C_COMPILER_EXTERNAL_TOOLCHAIN="$sysroot/usr" \
  -DCMAKE_CXX_COMPILER_EXTERNAL_TOOLCHAIN="$sysroot/usr" \
  -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY \
  -DCMAKE_CXX_FLAGS=-Wno-error=deprecated-declarations \
  -DCMAKE_EXE_LINKER_FLAGS=-static-libstdc++ -DOPENSSL_USE_STATIC_LIBS=TRUE \
  -DWATCHDOG_ENGINE_FIXTURES="$PWD/cpp/build/linux-arm64-debug/platform-engine-fixtures"
cmake --build cpp/build/linux-arm64-release --parallel 2
ctest --test-dir cpp/build/linux-arm64-release --output-on-failure
```

The four Rust entry-point source files match between the reviewed base and the mainline reference. The original Phase 5 executable comparison built that exact mainline from the local Git object store. It compared process exit codes and both output streams, recorded the original 17/19-verb difference and used the Rust operator to verify both C++ fixture manifests. The current comparison requires agreement on all 19 verbs. Worker comparisons supplied a real Unix FD 3 and withheld the nonce. The Rust worker assumes FD 3 is already owned at entry. The C++ worker also handles an absent descriptor with exit 78.

```sh
mkdir -p cpp/build/main-oracle-src
git archive 992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1 -- native verification scripts/native-cycle \
  | tar -x -C cpp/build/main-oracle-src
CARGO_TARGET_DIR="$PWD/cpp/build/main-oracle-target" cargo build --locked --offline --jobs 2 \
  --manifest-path cpp/build/main-oracle-src/native/Cargo.toml --bins
python3 -B cpp/tests/apps/rust_cli_parity.py cpp/build/linux-arm64-release cpp/build/main-oracle-target/debug
```

## Packaging contract

`scripts/cpp-build-stage BUILD_DIR STAGE_DIR` builds the Release targets and copies the actual CMake output paths. It checks the source revision and configured toolchain before and after the build. The build stage contains the four programs, source and tree SHAs, C/C++ compiler and linker identities with tool digests, and a `build-files` receipt of SHA-256, byte size and name for each compiler output.

`scripts/cpp-package create OPS_BIN TARGET BUILD_STAGE OUTPUT_DIR` requires an independently supplied host verifier, the trusted build inputs and a new `<full-source-sha>/<target>` output. It takes the complete policy tree, launcher, bridge and Cargo.lock from that commit's local Git objects. It checks the named tree, copies into a private directory, measures the four ELF or Mach-O images and writes schema 2. Before publishing the directory by exclusive rename, it checks the exact inventory, modes, hashes, sizes, parsed ABI, provenance and compiler-output receipt. `cpp-package verify` repeats those checks and emits the manifest. The verifier must be outside the candidate and the build stage. The build-stage receipt and verifier are caller trust inputs.

The release root contains the four binaries (0555), `native-cycle` (0755), `ops/gateway-repair-bridge.mjs` (0444), all six `policies/macos/*.sb` files (0444) and `.release.json` (0444). The manifest covers all 12 payload files. The schema-2 `rustc` field records `not used (C++)` and the original `cargoLockSha256` field binds the pinned Rust reference lock. The build-stage metadata stays outside the release. Invalid script usage returns 64, an existing output returns 65, and unusable or mismatched inputs return 66.

These were the local staging commands. The first two also exercised the production target graph with tests disabled. The final command returned 66 for the produced Linux artifacts.

```sh
cmake -S cpp --preset linux-arm64-release -DWATCHDOG_BUILD_TESTS=OFF
stage=$(scripts/cpp-build-stage cpp/build/linux-arm64-release cpp/build/phase5-final/compiler-output)
ops="$PWD/cpp/build/linux-arm64-debug/watchdog-native-ops"
sha=$(cat "$stage/source-sha")
output="$PWD/cpp/build/phase5-final/packages/$sha/linux-arm64"
scripts/cpp-package create "$ops" linux-arm64 "$stage" "$output"
```

For an admitted stage, use `scripts/cpp-package verify "$ops" linux-arm64 "$stage" "$output"`. The offline CTests create a second bundle at another path and require byte-identical manifests. They also compare all bytes to the pinned assets and check refusals for missing, extra, linked, writable, tampered and wrong-architecture entries. Replacing a binary with a different same-architecture input after compilation fails even on the first packaging attempt. Regenerating a manifest against a different build fails readback against the original one.

## Measured artifacts

`readelf -W -h -l -d -V` and the independent operators inspected the actual files. All eight images were AArch64 ELF64 PIE with `/lib/ld-linux-aarch64.so.1` as `PT_INTERP` and no RPATH or RUNPATH.

| Executable | Debug GLIBC | Release GLIBC | Release bytes | Release SHA-256 |
| --- | --- | --- | ---: | --- |
| `run-controller` | 2.38 | 2.34 | 9,783,416 | `b0d802e47ae1c48eeff5fcbaa0b28ab7451382367d160c89cd04e28084bc6b86` |
| `run-helper` | 2.38 | 2.34 | 9,710,896 | `c328aec3682730e90975e55f228fa2c48bf28cd4a48ec9460eee46adf2fd1ea1` |
| `watchdog-native-ops` | 2.38 | 2.34 | 6,440,648 | `d6fe3fb48c69f71a6f9dcd14181d148bd3aa83e17abf36c3371b0d37efb4fa0c` |
| `watchdog-platform-canary` | 2.38 | 2.34 | 7,369,560 | `31d7de9a3642006bd183a5069386a15ab344b3764bde01b32dd4c17ddd10bf5b` |

Debug exceeds the GLIBC 2.36 ceiling and requires GLIBCXX 3.4.32. The original Release links the static C++ and TLS archives and has a highest GCC version need of 4.5.0. Its four `DT_NEEDED` entries are `libm.so.6`, `libgcc_s.so.1`, `libc.so.6` and `ld-linux-aarch64.so.1`. The fixed ABI policy rejects the last entry as a direct dependency. The version-needs table attributes `__stack_chk_guard@GLIBC_2.17` to that loader. Both the Rust and C++ operators refused each original Release file. The fleet preset now requires `apps.bundle_artifacts` to package the real applications successfully. [Linux ARM64 fleet release](LINUX-ARM64-RELEASE.md)

The positive package tests use fabricated ABI images. For the implementation commit above, Linux fixture manifest SHA-256 was `6bfc62a0f73273416d699d96aef5c45a65de1a54eba98c9a2b50a245561faf8e` (GLIBC 2.17). macOS fixture manifest SHA-256 was `91a50aba52afc84203bcf67c7f0e6e542f0e82065210bff8f5a8d591d6c54692` (macOS minimum 11.0). Both recorded policy hash `8c2eb23b66fa4d14e293b7ea177369727cf3a1d11ff10898924e900bb2bff678` and ABI-policy hash `71d51175eb5a7a4c549c331d882596af2bd5cebff2953949627cb0d23628667d`.

In negative controls, removing the matching executable/role check admitted the displaced path, removing the worker Pi update refusal produced a broker request, and removing the leaf no-follow flag let the canary read a synthetic symlink. Removing the build-receipt comparison let a changed binary package. Each source anchor matched exactly once and each corresponding assertion failed. The recorded CTest results use the restored guards.

## Gateway recovery

The C++ controller and helper implement the gateway uptime path from Rust PRs #7, #9 and #10. For an applicable gateway the cycle reads the fixed VPS unit or Mac job and checks loopback `/health`. On the VPS a 200 resolves an empty listener table. A healthy cycle records `action=none` in its controller event and reports the unit's status in the worker journal. After one host cadence of deployment grace, two down observations of an inactive unit qualify for `gateway-ensure`. Three down observations of an active unit qualify for `gateway-restart`. Schema 1 records the per-host reservation before dispatch, for one hour on start and six hours on restart. A start result awaits the next observation for verification. Restart results use the existing notification ledger immediately.

The controller counts an applicable gateway as down on `unavailable`, `job_unknown` or any explicit non-200 health result. It uses the last learned unit state across down cycles. An unknown unit qualifies for ensure after two cycles and grace. Both recovery verbs can be attempted regardless of advertisement. The helper rereads the fixed unit or job before any service operation. An unreadable unit returns `state-unknown` with no service effect. If an older helper cannot parse the verb, the controller records `helper-error` and retains the reservation. [Decision table and verification](PHASE6-GATEWAY-EDGE.md)

In the local Linux ARM64 Release run, `controller.gateway_rust_parity` matched both controllers on 26 synthetic cycles. It compared recovery events, reservations, pending verification, notification payloads and typed effects. The sequence included failed starts, a retry at exactly one hour, a refused restart after a state change, alert suppression and verified recovery. Both native CI jobs include this CTest. An existing checkout of `992fd045` can be supplied through `WATCHDOG_GATEWAY_RUST_REFERENCE` for an offline build with a populated Cargo cache. [Scripted sequence](tests/gateway_parity/sequence.json) · [Comparator](tests/gateway_parity/compare.py)

## Parity follow-up and acceptance

- The merged C++ owner-handover port runs proactive refresh before sharing. Replacing a failed native owner requires a validated same-account donor and passes the importer and broker checks for the previous owner and destination generation. The controller, helper and broker cases use synthetic evidence. [Handover verification](PHASE6-HANDOVER.md)
- The Mac supervisor discovers accounts once per account-dependent helper launch. The worker derives its paths from the validated snapshot, and inspect and cycle carry silence markers through to refresh and credential alerts. Unmarked Pavlovcik retains the fixed policy. Hosted macOS ARM64 Debug execution remains unverified for three Seatbelt cases. Inspect must read two and three accounts with home enumeration and sibling reads denied. Removing the third read grant must hide only that account. The refusal cases cover malformed snapshots, redirected roots, a missing selected profile and retirement after admission. [Account evidence](PHASE6-ACCOUNTS.md) · [Seatbelt cases](tests/platform/launch_test.cpp)
- The macOS ARM64 workflow is configured to run a real `run-helper gateway-pool` fixture under Seatbelt. The fixture checks one upstream health read through a recording broker and a typed `unknown` pool on denial. The corresponding Linux fixture uses Bubblewrap. Hosted execution of this Seatbelt case, native macOS artifact measurements, a complete supervisor launch from an ABI-admitted release and fleet acceptance remain unverified. [Worker fixture](tests/apps/worker_apps_test.cpp) · [CI workflow](../.github/workflows/cpp.yml)
