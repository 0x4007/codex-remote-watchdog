# macOS helper account admission

The comparison uses C++ base `abc63ded6ba023991237a4b234013664b2df244e` and Rust `992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1`, fetched with `git fetch origin main`. The Rust helper library was built from an unmodified export of that revision. The fixtures use disposable homes, synthetic stores, injected clocks and recording runtimes.

## Work checklist

- [x] Read the release notes, CI configuration and pinned Rust source. Rust `host::PROFILES` orders `primary` before `pavlovcik` and derives both paths without listing the home.
- [x] Confirm the original C++ worker calls `AccountRegistry::discover`, the macOS plan has one secondary read slot, and profile summaries omit the registry's silence flag.
- [x] Implement bounded account discovery, canonical encoding and fail-closed decoding.
- [x] Bind the Mac helper's snapshot and exact profile grants to the same launch. Preserve first-import admission and the authenticated worker bootstrap.
- [x] Project marked profiles into inspect and cycle observations. Verify unmarked Pavlovcik behavior and Rust profile order.
- [x] Exercise two-account and three-account fixtures, narrow grant controls and malformed snapshots. Add hosted macOS Seatbelt coverage.
- [x] Run the targeted and full Linux ARM64 Release tests, review all changed paths and record evidence and limits.

## Account discovery and confinement

On the original branch, scoped supervisor admission listed the home. The worker then listed it again for 11 verbs, including unscoped `inspect` and `cycle`. Seatbelt's helper policies permit file metadata and specific read roots. They do not grant the home as a directory listing. The controller already parsed a profile's `silent` field and applied the Pavlovcik fallback when absent. The helper omitted the field.

On the Mac, `WorkerGrant::admit_at` captures the active registry before confinement. `prepare` builds the Seatbelt command and the private child environment from that grant. `WATCHDOG_ACCOUNT_SNAPSHOT` carries a version, ordered account IDs, one silence bit per ID and an end delimiter. The environment is replaced at launch. Helper stdin and public helper argv have no snapshot parameter. The worker checks the FD 3 nonce, release target, role and argv before `helper_context` decodes the snapshot against the target's fixed home.

The limit is 32 accounts and 1,127 encoded bytes. IDs occupy one path component of up to 32 ASCII characters. The worker derives `.codex` for Primary and `.codex-<id>` for named accounts, plus the fixed auth and socket leaves. Missing, empty, partial, duplicate, unordered, unsafe and oversized snapshots fail with exit 78. An interrupted home listing cannot authorize a partial result. Unknown selected arguments retain the existing invalid-entrypoint refusal. The Mac refuses the noncanonical `.codex-primary` alias and duplicate Primary directories. The Linux launcher retains its registry and alias admission. The eight fixed verbs — `logs`, `update`, `recover`, `config-ensure`, `gateway-reload`, `gateway-pool`, `gateway-ensure` and `gateway-restart` — require no account snapshot.

For the two original accounts, `prepare` passes the original verified Seatbelt profile with `-f`. Inspect, probe, cycle and validate-all can require additional account read roots. For these launches only, `apply_snapshot_paths` extends the existing secondary read filter in the verified `read.sb` and supplies each additional config directory through its own `-D` argument. The policy text contains generated parameter keys. The function requires a unique secondary read filter and checks the resolved grant roots. Selected verbs retain the existing single-profile read and write slots. Home listing, sibling reads, RPC, metadata and writes each retain their own grant checks.

## Rust behavior and evidence

The dispatch comparison in `tests/helper/dispatch_test.cpp` is named `two-account dispatch matches the pinned Rust paths, wire replies and profile reads`. It covers each of the following 11 verbs using both a decoded snapshot and a registry listing. For each case it compares the full JSON value, the SHA-256 of the compact stdout line including its newline, and the ordered socket and usage requests. The only substituted value is the private fixture's absolute path to the synthetic CLI. [Rust fixture adapter](tests/helper/account_snapshot_oracle.rs) · [Captured responses](tests/helper/account_snapshot_parity_wire.inc)

| Rust behavior | C++ implementation | Synthetic evidence |
| --- | --- | --- |
| `host::PROFILES` orders Primary before Pavlovcik and fixes the config, auth and socket paths. Retired Ubiquity is excluded. | `src/accounts/registry.cpp`, `AccountRegistry::discover_for_snapshot` and `AccountSnapshot::{from_discovery,decode}`. `HelperScope` in `src/helper/helper.cpp` preserves the Rust order for canonical accounts. | `accounts.registry` checks both paths and order, decodes after detaching the home, and adds a third account with retirement and silence controls. |
| Rust `platform::{read_profiles_for,rpc_profiles_for,finish_grant}` limits access by verb. Inspect has Primary socket metadata and no RPC. | `src/platform/platform.cpp`, `WorkerGrant::build`, and `src/platform/launch.cpp`, `prepare`. | `mac_account_admission_preserves_rust_profile_grants` checks read/write roots, RPC and metadata for all 11 verbs. `mac_account_admission_grants_dynamic_profiles_only_for_the_verb_that_uses_them` checks a third account in all-profile and selected scopes. |
| `inspect` and `cycle` report both profiles. Cycle joins pool lineage in profile order. `probe` reads Primary daemon evidence. | `src/helper/service.cpp`, `inspect`, `cycle`, `profile_summaries`, `pool_lineage`, and `src/helper/probe.cpp`, `probe_report`. | Dispatch comparison with an absent socket and a shared synthetic pool digest. Both lineage entries and both summaries appear in Rust order. |
| `validate` reads the selected generation. `validate-all` validates each profile in table order. | `src/helper/service.cpp`, `validate_profile`, `validate`, `validate_all`. | Dispatch comparison of both single-profile replies, ordered usage requests and the aggregate reply. The third-account test validates its actual synthetic store. |
| `refresh-profile` returns fresh for a recent rotation and defers a dormant owner without proof of a safe shutdown. | `src/helper/service.cpp`, `refresh_profile`. | Dispatch comparison of a fresh Pavlovcik and a dormant Primary with different generations and refresh timestamps. |
| Access-only `export` projects the selected Primary, `import` preserves an independent managed destination without a handover, and `adopt` requires a bound consumer. | `src/helper/credential_ops.cpp`, `credential_operation`, receives the admitted records from `apps::dispatch_helper_request`. | Dispatch comparison of an exported envelope and the two guarded refusals. `mac_account_admission_keeps_only_the_proven_first_primary_import_exception` checks a genuinely absent Primary, retirement, and generation conditions. |
| `restart-daemon` requires proven stale evidence. `gateway-pool-repair` requires a bound external consumer. | `src/helper/recovery.cpp`, `restart_daemon`, and `src/helper/gateway_ops.cpp`, `gateway_pool_repair`. | Dispatch comparison of both refusals and their envelopes. No service effect is requested. |
| Rust skips Pavlovcik in proactive refresh, local credential diagnosis and pool lineage alerts. The owner extends that policy to marked accounts. | `src/helper/service.cpp::profile_summaries` emits `silent: true` for a marker. `src/controller/model.cpp` parses it and `Observation::silent_profile` supplies the existing fallback. | `a third account reaches dispatch and silence changes on the next snapshot` checks both wire projections with and without the marker. `profile silence reaches refresh selection and credential alerts` exercises refresh, invalid-credential and lineage branches with a fake runtime and an unmarked Pavlovcik control. |

The owner's dynamic-account extension also has codec tests for truncated frames, invalid flags, separators, dot segments, control bytes, NUL, the retired ID, duplicate IDs, altered paths, noncanonical ordering, and both size limits. `Mac worker context refuses invalid account snapshots before dispatch` checks the typed refusal on Linux and macOS. First import carries a canonical Primary record only after checking registry diagnostics, absence and retirement. The worker repeats the fixed-directory ownership and retirement checks using metadata, so first import never falls back to ID-based home discovery. [Registry tests](tests/accounts/registry_test.cpp) · [First-import and grant tests](tests/platform/platform_grants_test.cpp)

## Verification

The local Linux ARM64 `linux-arm64-release` run on 2026-12-12 passed 36/36 CTests. The configure, build and test logs contained zero warnings. [Local Release evidence](tests/port/REPORT.md#linux-arm64-release)

All six targeted Linux AArch64 Release CTests passed in the original account verification. The full run included Bubblewrap, mixed Rust/C++ engine fixtures, gateway parity and fleet package acceptance. Final configure, build and test logs contained zero warnings. The build used Clang 21.1.8, CMake 4.5.1, Ninja 1.13.2, the pinned Jammy sysroot and two parallel jobs. The sysroot, build products, Rust reference build and generated homes were outside the checkout. [Pinned Release preparation](LINUX-ARM64-RELEASE.md)

Two local build settings address diagnostics from the original Release toolchain. A Clang warning mapping suppressed `deprecated-declarations` only inside libstdc++ 12's `bits/stl_tempbuf.h`, where `stable_sort` calls its own deprecated function. The static C++ runtime link option was passed through `CMAKE_CXX_STANDARD_LIBRARIES`, so the C-only stack guard test did not receive it. The repository's preset, application warning flags, hardening and ABI checks were preserved.

```sh
ctest --test-dir "$build" --parallel 2 --output-on-failure \
  -R '^(accounts.registry|platform.contracts|platform.confinement|helper.verbs|controller.contracts|apps.worker_contracts)$'
ctest --test-dir "$build" --parallel 2 --output-on-failure
```

Independent scratch builds removed individual source guards after asserting each edit matched once. The corresponding tests failed for removed name, size, ordering and derived-path checks, a fixed two-profile broad grant, widened scoped reads, missing first-import and selected-profile checks, a dropped silence marker, and loss of Primary-first order. On Linux, an additional isolated plan-construction check executed the Apple planning code for two and four accounts. It read back the original policy for two, the exact extra read filters for four, a selected team's read/write slots and exclusion after retirement. This check exercised planner output only.

## Regenerate the Rust fixture

With the locked Cargo dependencies available, run from the repository root. The adapter requires a new synthetic home and uses a recording runtime for every effect.

```sh
work=$(mktemp -d)
git archive 992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1 -- native verification scripts/native-cycle | tar -x -C "$work"
CARGO_TARGET_DIR="$work/target" cargo build --lib --locked --offline --jobs 2 \
  --manifest-path "$work/native/Cargo.toml" --message-format=json > "$work/artifacts.jsonl"
python3 -B - "$work" <<'PY'
import json, pathlib, sys
sys.path.insert(0, "cpp/scripts")
from prepare_engine_fixtures import compile_recording_peer
work = pathlib.Path(sys.argv[1])
messages = [json.loads(line) for line in (work / "artifacts.jsonl").read_text().splitlines()]
compile_recording_peer(pathlib.Path("cpp/tests/helper/account_snapshot_oracle.rs"),
                       work / "target", messages, "account_snapshot_oracle")
PY
"$work/target/account_snapshot_oracle" "$work/home" > "$work/wire.inc"
cmp "$work/wire.inc" cpp/tests/helper/account_snapshot_parity_wire.inc
```

## Unproven on this runner

- The macOS ARM64 workflow is configured to run `platform.confinement`. Its Seatbelt cases specify successful inspect of two and three accounts with home enumeration and sibling reads denied. Changing just the third read parameter must make that store unreadable. The cases also cover malformed snapshots, redirected roots, a missing selected profile and retirement after admission. The fixture reanchors the authenticated worker's records to a private synthetic home before calling production dispatch. Hosted macOS ARM64 results for these cases remain unverified. [CI workflow](../.github/workflows/cpp.yml) · [Seatbelt tests](tests/platform/launch_test.cpp) · [Fixture worker](tests/platform/account_snapshot_worker.cpp)
- The account oracle covers the listed fixture inputs and outputs. Successful daemon restart, first-import publication, credential adoption and external gateway repair remain outside this comparison. The merged owner-handover port has separate synthetic controller, wire, helper and broker coverage. [Handover verification](PHASE6-HANDOVER.md)
- A full launch from a fleet-installed release, live account material, hosted CI on this result and production cutover remain unverified.
