# C++ Phase 1

Base `e24b595fe7ac949e6c8ee349e48b104089896761` on `cpp-port`.
After a restart, read this checklist and `git log --oneline` before resuming.
The behavior oracle is the Rust source at the base revision. Phase 0 supplies
the account registry, compiler flags, doctest, presets and parity fixtures.

## Interface plan

Paths below are relative to `include/watchdog/`. Consumers link the named
static CMake target. Dependencies run from state and I/O to core, and from
core to accounts. The later engines consume typed ports synchronously. The
adapter performing an effect owns its deadline and resource cleanup.

| Rust module | Library | Public headers | Types and operations |
| --- | --- | --- | --- |
| `lib`, shared wire primitives | `watchdog_core` | `core/core.hpp`, `core/result.hpp`, `core/json.hpp` | C++20 typed success/error results and owning JSON values. Parse with simdjson. Preserve typed struct field order, sort serde map keys, retain full-width integers. |
| `host` | `watchdog_core` | `core/host.hpp` | Closed `HostId` (VPS, Mac), separate local Pi execution target, host config, timers, checked `ReleasePin`, native release resolution. Profile operations use the registry's validated `accounts::ProfileId` and discovered paths. |
| `verb` | `watchdog_core` | `core/verb.hpp` | Ordered 17-verb vocabulary, `VerbNeed`, `permissions_for`, validated `HelperInvocation` parsing and canonical remote arguments. |
| `protocol`, helper request | `watchdog_core` | `core/protocol.hpp`, `core/helper_call.hpp` | Probe, catalog, validation and version reports, tri-state optional fields, classification, typed JSON conversion, flattened `HelperEnvelope`. The broker JSON `HelperCall` contains a target, canonical invocation and bounded stdin. The process entry receives argv/stdin and returns JSON. |
| `runtime`, process/RPC port types | `watchdog_core` | `core/runtime.hpp`, `core/process.hpp`, `core/rpc.hpp` | Pure virtual clock, filesystem, process runner, RPC session and engine runtime contracts, typed network and fixed operations, `NativeIdentity`, `HelperRun`, redacted errors and diagnostics. Share the notification and decision data types across targets. |
| `state` | `watchdog_state` | `state/state.hpp` | `WatchdogState`, `FileStateStore`, RAII cycle lock, load/save, due hosts and slots, repair attempt/failure bookkeeping, sharing receipts and validation cache. Additive schema 1 retains flattened fields and legacy records. |
| `notifications` | `watchdog_state` | `state/notifications.hpp` | Stable issue keys and payload builders, `NotificationCooldown`, injected delivery. Hold the ledger lock from read through callback and atomic success receipt. |
| `router` | `watchdog_state` | `state/router.hpp` | Fixed reason mapping, decision endpoint/model constants, typed request builder, answer parser and pure `resolve_repair`. The controller owns attempt reservation and evidence checks before effects. |
| `process` | `watchdog_io` | `io/process.hpp`, `io/fd.hpp` | POSIX runner for `ProcessSpec`, capped stdout/stderr, total deadline, process group cleanup, single inherited worker descriptor. |
| `rpc` | `watchdog_io` | `io/rpc.hpp` | `RpcSession::connect_unix` and `from_stream` share the WebSocket upgrade. Request IDs, initialize/initialized ordering, notifications, close and absolute request deadlines follow the Unix app-server protocol. |
| `ssh` | `watchdog_io` | `io/ssh.hpp` | Pure `ssh_argv`, pinned per-host helper path, literal SSH options, selected VPS wrapper and write paths. |

Fresh state omits additive optional maps and emits the empty credential and
refresh ledgers. On loading an old state, five fixed faults across two hosts
inherit a positive legacy repair timestamp exactly once. Receipt migration
uses the original successful delivery timestamp. The open router fixture
uses the gateway decisions route and a 0.60 action threshold.

## Checklist

- [x] Read repository and Rust contracts, inspect the Phase 0 build and registry, plan the interfaces.
- [x] Pin and verify the four vendored dependencies and wire system dependency discovery.
- [x] Implement and test core contracts.
- [x] Implement and test state, notifications and routing.
- [x] Implement and test process, Unix RPC and SSH argument construction.
- [x] Run the focused Rust oracle and export synthetic wire fixtures.
- [ ] Record the Rust to C++ test mapping.
- [ ] Document the frozen interfaces for the three consuming phases.
- [ ] Verify Debug and Release, inspect compiler warnings, whitespace and changed paths.

## Needed from Phase 0 owner

The four presets currently configure build directories. The workflow builds
and runs CTest by directory. Matching build/test presets would also enable
`cmake --build --preset <name>` and `ctest --preset <name>`. There is no
sanitizer preset.

Linux uses the system OpenSSL development package. For an image without it,
add `libssl-dev` to the existing `apt-get install` line in the Linux job.
The macOS socket adapter can use CommonCrypto from the SDK. Subsequent phases
can link `watchdog_asio` when standalone Asio is installed (`libasio-dev` on
Ubuntu or `brew install asio` on macOS).

## Dependency verification

The four pinned release archives were downloaded once. Each vendor directory
records the archive URL, version, SHA-256 and source selection in
`PROVENANCE.md`. CMake configures from the checked-in sources. The Linux
Debug and Release dependency builds passed the 15 existing CTests. A local
consumer compiled all four public headers and exercised URL parsing, HTTP
parser initialization, JSON parsing and TOML parsing in memory.

## Rust oracle

The following selectors passed on Linux ARM64 with `CARGO_BUILD_JOBS=2` and
`CARGO_TARGET_DIR="$PWD/cpp/build-rust"`. Each row uses
`cargo test --locked --offline --manifest-path native/Cargo.toml`.

| Selector | Tests passed |
| --- | ---: |
| `--test state_roundtrip --test notification_cooldown --test router_protocol --test process_bounds --test rpc_unix --test protocol_redaction` | 50 |
| `--test amendment_f` | 11 |
| `--test credentials_ssh -- all_seventeen_helper_invocations_freeze_typed_ssh_argv malformed_or_free_form_helper_arguments_are_denied m04_missing_destination_sentinel_is_only_an_import_expected_hash` | 3 |
| `--lib host::tests::retired_ubiquity_is_not_in_the_active_profile_set` | 1 |
| `--lib platform::transport::tests::system_one_request_keeps_the_exact_typed_shape` | 1 |
| `--test ipc_reply original_request_controls_http_body_allowance_and_flags_cannot_upgrade_it` | 1 |
| `--test platform_grants` | 11 |
| `--test helper_probe -- probe_performs_the_real_upgrade_initialize_read_only_round_trip probe_metadata_error_is_helper_error_not_daemon_absent` | 2 |

An offline fixture generator linked the same compiled Rust crate and its
locked `serde_json`. It serialized synthetic values with
`serde_json::to_vec_pretty` for the probe report, the full ordered verb/need
table, a schema-1 state with an attempt, the gateway decision request and a
provider failure alert. The number corpus pairs each input spelling with its
serialized `serde_json::Value`, or null for a parse error. The generated Cargo
target directory was removed after verification.
