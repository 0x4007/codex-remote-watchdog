# Native release selection and rollback

The C++ port starts at `9f6da9fd81455e139ae7938964821a09e52dc434`. The behavior reference is the Rust operator and release library on `origin/main` at `992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1`. [Rust CLI](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/bin/watchdog-native-ops.rs) · [Rust selectors](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/platform/release.rs#L510)

## Trusted verifier

1. Build from the reviewed commit and retain the compiler-output receipt from `scripts/cpp-build-stage`. Supply a separately trusted, host-native C++ operator to `scripts/cpp-package create` and `verify`. The packager checks that the verifier is outside the build stage and bundle and does not alias a candidate executable. The receipt binds the four compiled binaries. The commit supplies the launcher, bridge, lockfile and complete policy tree. [Release build](LINUX-ARM64-RELEASE.md) · [Packager](../scripts/cpp-package)
2. On the target, the trust anchor is the previously accepted, independently installed `$HOME/.local/lib/codex-remote-watchdog/tools/watchdog-native-ops`. The fixed-host installer checks that it is an executable regular file and rejects a symlink at that path. It stages into a private home on the destination filesystem, calls that tool's `verify` there, then moves the admitted bundle to `releases/SHA/TARGET`. The verifier checks the schema-2 identity, complete inventory, file digests, executable requirements, measured ABI and whole-tree policy digest. `native-install publish` also verifies at the final location before selecting. [Fixed-host installer](../scripts/native-install) · [Release verification](src/release/release.cpp)
3. Tool promotion is a separate operation. Verify the final bundles for both platforms with the trusted old verifier, bind the new tool bytes to the verified manifest entry, and independently read back the promoted executable and selectors. The promotion contract requires same-device staging, a complete durable receipt and terminal success. Once accepted, the independent C++ tool can perform later selections and rollbacks without Rust. Files under `current`, `previous` and `releases` are data throughout verification. [Tool promotion and rollback decision](../DECISIONS.md#rollback-and-tool-promotion-bind-the-verified-object--2026-10-20) · [Promotion preconditions](../native/ops/README.md#promotion-operator-v2-limitations)

## Selector commands

Use the target's absolute home. `SHA` is the full 40-character lowercase Git SHA. `POLICY` is the 64-character lowercase SHA-256 of the entire packaged policy tree. `TARGET` is exactly `linux-arm64` or `macos-arm64`. Both commands below invoke the independent operator.

```sh
base="$HOME/.local/lib/codex-remote-watchdog"
ops="$base/tools/watchdog-native-ops"
"$ops" select "$HOME" "$SHA" "$POLICY" "$TARGET" "$EXPECTED_CURRENT" "$POLICY"
"$ops" rollback "$HOME" "$EXPECTED_CURRENT"                 # use verified previous policy
"$ops" rollback "$HOME" "$EXPECTED_CURRENT" "$PREV_POLICY"  # also require an independent policy pin
```

The corresponding fixed-host commands are `scripts/native-install select HOST SHA POLICY EXPECTED_CURRENT` and `scripts/native-install rollback HOST EXPECTED_CURRENT [PREV_POLICY]`. They derive the home, target and tool path for `pi`, `mac` or `vps`. The standalone `scripts/native-select` and `scripts/native-rollback` wrappers can also take an independently trusted tool via `WATCHDOG_NATIVE_OPS`. [Host commands](../scripts/native-install) · [Standalone operators](../native/ops/README.md#verify-select-rollback)

`EXPECTED_CURRENT` is the observed target of the `current` symlink. Pass `-` or `none` to require its absence. For `select`, the first policy forms part of the release pin and the final policy must equal the independently recomputed digest. After verification, the operator acquires `$base/.delivery.lock`, compares the expected current target, saves an existing target in `previous`, and atomically replaces `current` with a symlink to the verified root. Success prints that absolute root and a newline. On the first selection in a fresh installation, `previous` remains absent. [C++ release library](src/release/release.cpp) · [Selector wrapper](../scripts/native-select)

For `rollback`, the operator takes the delivery lock and checks the same expected-current precondition. A native `previous` must exist. A relative target resolves from the selector's parent. Its manifest identifies the release pin, and a supplied policy must match the predecessor's policy. The operator verifies the immutable release again and requires its root to match the previous target. A copied manifest, an alias to the verified directory or changed payload bytes cannot authorize rollback. Success records the displaced current target in `previous` and prints the restored absolute root and a newline. The direct CLI refuses a missing native previous with exit 64. The host wrappers identify that case separately with exit 69 and direct the operator to the recorded legacy TypeScript/helper rollback procedure. [Rollback wrapper](../scripts/native-rollback) · [Legacy rollback decision](../DECISIONS.md#native-publication-uses-schema-2-immutable-bundles-and-a-distinct-first-legacy-rollback--2026-10-19)

An installed native Rust release qualifies as the predecessor of a C++ release. Both direct CLIs consume the positional operands and ignore trailing ones. A bare `rollback HOME` checks for an absent current target just like `rollback HOME -`.

## Controller quiet window

Before activation **or rollback**, establish that the old cycle and its payload have settled. Acquire the exclusive flock on the **same permanent inode** at `$HOME/.local/state/codex-remote-watchdog/cycle.lock` and hold it through the selector read, command and readback. It is a private, owner-held, single-link regular file with mode 0600. Contention means wait. The file's existence or age cannot establish idleness. A legacy `lock.d` requires explicit reconciliation after settlement.

The host operator holds `cycle.lock`. The selector CLI takes `.delivery.lock` internally to serialize CAS and link updates. Its first use can create the lock file even when the CAS refuses. Leave both lock files in place and release ownership by closing the descriptors. While still holding the cycle lock, read back both selectors against the expected outcome. Each link replacement uses an atomic rename. Reconcile actual selector state before retrying an interrupted command or one whose output was lost. [Quiet-window rule](../native/ops/README.md#verify-select-rollback)

## Offline verification

Run from the repository root with the Linux ARM64 Release build, Rust engine fixtures and locked Cargo cache prepared under an external `work` directory. These commands build the four reference executables from the pinned Git object. Both comparison scripts construct their own synthetic releases. [Release inputs](LINUX-ARM64-RELEASE.md) · [Warning-free Release flags](PHASE6-HANDOVER.md#linux-arm64-verification)

```sh
reference=992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1
mkdir -p "$work/oracle-src"
git archive "$reference" -- native verification scripts/native-cycle | tar -x -C "$work/oracle-src"
export CARGO_HOME="$work/cargo" CARGO_NET_OFFLINE=true
CARGO_TARGET_DIR="$work/oracle-target" cargo build --locked --offline --jobs 2 \
  --manifest-path "$work/oracle-src/native/Cargo.toml" --bins
cpp_bin="$work/release/build"
rust_bin="$work/oracle-target/debug"
ctest --test-dir "$cpp_bin" --output-on-failure -R '^(apps\.ops_cli|platform\.release)$'
python3 -B cpp/tests/apps/selector_cli_parity.py "$cpp_bin" "$rust_bin"
python3 -B cpp/tests/apps/rust_cli_parity.py "$cpp_bin" "$rust_bin"
ctest --test-dir "$cpp_bin" --parallel 2 --output-on-failure
```

The selector comparison passed all 48 cases across synthetic Linux ARM64 ELF and macOS ARM64 Mach-O releases. Each peer verified a Rust-produced manifest and a C++-produced manifest. The comparison checked exact path bytes within each home, exit status, and the raw target and metadata of both selectors on refusal. A Linux trace of the comparison recorded 54 executions of each independent operator, zero candidate executions and zero network syscalls. The existing four-program CLI comparison and all four pinned Rust release unit tests also passed. [Selector comparison](tests/apps/selector_cli_parity.py) · [Operator tests](tests/apps/ops_cli_test.cpp)

On Ubuntu 26.04.1 ARM64 the targeted `apps.ops_cli` and `platform.release` tests passed, followed by **36/36 Release CTests**. Configuration, compilation and CTest emitted zero warnings with the pinned Jammy sysroot, Clang 21.1.8 and GNU ld 2.46. Running the new lifecycle test against the original C++ operator from `9f6da9f` failed on the first select with its original “unavailable in this build” diagnostic.

A disposable local home also exercised `scripts/native-select`, `scripts/native-rollback` and the local Pi branch of `scripts/native-install select|rollback` using only a separately placed C++ tool. Both rollback wrappers returned 69 after the first selection. Later selects and rollbacks produced the expected paths or wrapper JSON and the expected symlink pair.

With an empty home, Rust and C++ both refuse select and rollback with exit 64, empty stdout and no filesystem changes. Their I/O diagnostics on stderr differ. Rust includes the OS error number and, for a missing release component, its path. The C++ release library discards that path when constructing its layout error. [C++ error conversion](src/release/release.cpp)

## Cutover checklist

- [x] Fetch and read the pinned Rust operator, release library, host wrappers and cutover decisions.
- [x] Restore direct C++ selector commands and replace the unavailable-command assertions with verified lifecycle and refusal tests.
- [x] Compare Rust and C++ selector stdout, status and symlinks on equivalent disposable homes.
- [x] Run the targeted operator and release tests, the existing CLI parity suite and the full Linux ARM64 Release CTest suite.
- [ ] **Real-host rehearsal** remains a separate operator exercise. Confirm the installed independent tool and final bundle on the target, observe old-cycle and payload settlement, hold the permanent cycle lock through select and readback, and observe a natural scheduled cycle. Rehearse a verified native rollback under the same quiet-window and CAS rules, or use the recorded legacy procedure for a first cutover. Target execution, tool promotion and fleet cutover require separate evidence.
