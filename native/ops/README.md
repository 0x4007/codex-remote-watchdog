# Native platform operations

These explicit build/operator commands compile prepared source, package immutable releases, or verify/select/rollback native release paths as named. They do not download dependencies, start/restart services, notify, or mutate credentials. Never compile on the production Pi; production activation remains separately gated.

## Build once on the proven macOS builder

`scripts/native-build-linux` freezes the existing Rust 1.86 and Zig 0.16 route.
It refuses a non-arm64 macOS host, a wrong tool version, a missing Linux GNU
std, a missing lockfile, a missing pinned bridge, a non-task build root, or an
unprepared offline Cargo cache. Wrappers and all Cargo/Zig/TMP outputs stay under
the caller-provided build root.

```bash
scripts/native-build-linux SOURCE_ROOT BUILD_ROOT STAGE_DIR
```

The source must contain `native/ops/gateway-repair-bridge.mjs`; the bridge is
pinned into the release at `ops/gateway-repair-bridge.mjs`. The script writes
`rustc-version`, `compiler-identity`, `linker-identity`, and
`build-provenance.txt` into the stage.

## Package immutable releases

```bash
OPS_BIN=/path/to/verified/host-native/watchdog-native-ops \
  scripts/native-package SOURCE_SHA TREE_SHA linux-arm64 STAGE_DIR OUTPUT_DIR
scripts/native-package SOURCE_SHA TREE_SHA macos-arm64 STAGE_DIR OUTPUT_DIR
```

The output must be `<full-source-sha>/<target>` and must not already exist.
Packaging rechecks actual ELF/Mach-O ABI with the host verifier, requires the
bridge and build provenance, and writes a schema-2 manifest with binary metadata,
file hashes, toolchain/linker evidence, source/tree/lock/policy hashes, and the
ABI-policy hash. `OPS_BIN` must name an existing verified host-native
`watchdog-native-ops` when the target differs from the builder, such as packaging
`linux-arm64` on macOS; otherwise the candidate stage tool is used only by the
builder that produced it.

Both platform bundles hash the whole packaged policy tree, including policies used by the other platform. A policy edit can therefore change both platform policy hashes. After final source/policy changes, recompute both complete package/manifest/policy hashes and verify them with the trusted old verifier before promoting any new independent tool; earlier per-target hashes and candidate self-verification are insufficient.

## Verify, select, rollback

```bash
WATCHDOG_NATIVE_OPS=/path/to/verified/watchdog-native-ops \
  scripts/native-select HOME SHA POLICY_SHA256 linux-arm64 EXPECTED_CURRENT
WATCHDOG_NATIVE_OPS=/path/to/verified/watchdog-native-ops \
  scripts/native-rollback HOME EXPECTED_CURRENT
```

Pass `-` as EXPECTED_CURRENT only when no current native selector is expected. Fixed-host stage/verify/publish operations use `scripts/native-install` as documented in the root README; selection and rollback preserve expected-current CAS.

Controller activation or rollback requires an established quiet boundary: first prove the old cycle and its payload have settled, then acquire and hold the same permanent private state-root `cycle.lock` flock through the selector change. Retain `.delivery.lock` and expected-current CAS for delivery serialization. Never unlink `cycle.lock`, infer idleness from path presence or age, or reclaim legacy `lock.d` automatically; reconcile that marker explicitly after the old cycle settles. These are operator prerequisites, not a claim that the selector CLI acquires the cycle lock itself.

Selection and rollback execute only the independently supplied verified ops tool, never `current/watchdog-native-ops`. Selection uses the exact predecessor and `.delivery.lock`, and atomically updates `current`/`previous`. Rollback resolves a relative previous selector against its parent, requires its target to equal the fully verified immutable release root, publishes only that root and refuses if expected current changed. A first native selection has no native predecessor: native rollback is unavailable and the recorded historical legacy TypeScript/helper rollback recipe must be used. The retired source and operators remain Git-reachable at `8674131d07b492506b7dc9a3d3ec6e4af6a7ad30`; source cleanup preserves installed legacy copies. A native previous selector exists only after a later native selection.

## Promotion operator v2 limitations

The separately reviewed promotion operator v2 has P2 limitations tracked in [#47](https://github.com/0x4007/codex-remote-watchdog/issues/47) and [#48](https://github.com/0x4007/codex-remote-watchdog/issues/48). Before any promotion, prove that each private publication/binding path and its destination tools directory are on the same device, or refuse the layout before any target advances. Successful staging alone does not establish rename compatibility.

Capture receipts in regular durable files. Accept promotion only with terminal success, the complete matching receipt and independent exact tool/selector readback. A broken receipt pipe may exit 120 rather than the advertised uncertainty code; treat every abnormal or unknown result as requiring reconciliation before retry, cleanup or downgrade. Preserve invocation evidence and retained old tools/selectors until exact state is established. These safeguards do not claim the existing operator has crash-safe transactional receipts or that the underlying P2 defects are fixed.

## ABI policy

See `native/ops/ABI.md`. Linux releases must be ELF64 little-endian AArch64 PIE
with `/lib/ld-linux-aarch64.so.1`, actual GLIBC needs at most 2.36, only the fixed
system dependency set, and no RPATH/RUNPATH. macOS releases must be arm64
Mach-O `MH_EXECUTE`, platform macOS, minimum OS no greater than the selected
host, system dylibs only, and no RPATH/RUNPATH. Verification re-parses these
tables from the actual bytes; caller metadata is never accepted as binary proof.

## Platform canaries

The ignored integration tests are the intentionally gated real-enforcement
checks. Run them outside an outer coding sandbox on the target OS:

```bash
CARGO_HOME=/tmp/watchdog-audit-20261019/cargo-home-platform \
CARGO_TARGET_DIR=/tmp/watchdog-audit-20261019/target-platform \
cargo test --locked --offline --manifest-path native/Cargo.toml \
  --test confinement_macos -- --ignored --test-threads=1 --nocapture
```

```bash
CARGO_HOME=/tmp/watchdog-audit-20261019/cargo-home-platform \
CARGO_TARGET_DIR=/tmp/watchdog-audit-20261019/target-platform \
cargo test --locked --offline --manifest-path native/Cargo.toml \
  --test confinement_linux -- --ignored --test-threads=1 --nocapture
```

Linux requires bubblewrap and the target's seccomp syscall table. A test that
cannot start the worker prints the exact limitation; a launch failure is never
counted as a permission denial.

## Resource policy

`native-cycle` is designed to run inside the installed safepi wrapper and create the existing sibling resource scope with MemoryHigh=96M, MemoryMax=160M, MemorySwapMax=64M, CPUQuota=25%, TasksMax=64, RuntimeMaxSec=240s and TimeoutStopSec=30s. Scope readback reports available limits and usage. These configured values do not prove enforcement or measured Rust memory before final target activation and a complete scheduled cycle; shared safepi defaults and VPS caps are unchanged.

## Repair provider credential and failure alerts

The watchdog reads only `UOS_AI_TOKEN` for its fixed `~liquid/d1-ultra-latest` route through the Ubiquity AI gateway at `POST https://ai.ubq.fi/v1/decisions`. Set it in the existing watchdog-owned environment file; do not publish or print its value. A missing key makes no provider request. Provider failures send a safe alert with host, model, failure class, observed HTTP status, truncation, deferred outcome and next eligible routing time. Each durable attempt has a separate notification identity, while duplicate delivery of that attempt is suppressed. Missing gateway catalog keys are repaired by the fixed `config-ensure` action: it only adds absent keys, never rewrites an explicit setting, and preserves a backup. The one-hour repair cooldown, 25-second request deadline, 256 KiB response limit and 0.60 confidence threshold remain unchanged. Tests and health checks never submit inference.
