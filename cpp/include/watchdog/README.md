# Watchdog C++ foundation

Link `watchdog_core`, `watchdog_state` or `watchdog_io` and include headers
as `<watchdog/core/host.hpp>`, for example. State and I/O each link core.
Core links `watchdog_accounts`. All three expose C++20 source interfaces.
The wire and disk contracts are compatible with the native Rust watchdog.

## Core contracts

The umbrella header exposes the shared host, verb, JSON, protocol and runtime
types in `watchdog::core`. `Result<T, E>` owns either a value or its typed
error. Test the result before calling `value()`, dereferencing it or calling
`error()`. `Result<void, E>{}` denotes success. Error enums distinguish bad
input, deadlines, transport failures and policy refusals at the relevant
boundary. Engine-facing `RuntimeError` carries only a fixed category.
[core.hpp](core/core.hpp) · [result.hpp](core/result.hpp)

| Consumer needs | API |
| --- | --- |
| Select a supervised host | `parse_host_id`, `HostId`, `HOST_ORDER` and `host_config`. The ordered wire IDs are `vps`, `mac`. `ExecutionTarget::local_pi()` represents internal Pi work. |
| Resolve an immutable release | `ReleasePin::make(git_sha, policy_sha256, target)`, `release_root`, `resolve_native_release`, `NativeIdentity::compatible_with`. The resolver checks path ancestry and entry types under the caller's trusted home. The platform verifies hashes, permissions and the selected target. |
| Identify an account | `accounts::AccountRegistry::discover(home, state_root)` returns active `accounts::Profile` records. Use their validated `ProfileId`, actual paths and silence flags. This includes the primary-directory alias. |
| Describe helper authority | `ALL_VERBS`, `as_str`, `parse_verb`, `verb_needs`, `permissions_for`. Dispatch order and need order are part of the capability report. |
| Build helper arguments | `HelperInvocation::make`, `make_import`, `make_logs`, `parse` and `remote_args()`. The import absence sentinel has its own typed representation. Use the parse overload taking the active registry snapshot when admitting a profile-scoped command. |

The on-wire profile name is the registry ID. File discovery determines
membership, retirement and the actual home on the target. The syntax-only
parser also serves transports whose peer owns the registry. Canonical path
helpers take a trusted home and an ID. Prefer the discovered record when an
alias can select a different on-disk directory.
[host.hpp](core/host.hpp) · [registry.hpp](accounts/registry.hpp) · [verb.hpp](core/verb.hpp)

### JSON and helper protocol

`Json` owns all strings, numbers, arrays and object members. `parse_json`
returns `Result<Json, JsonError>`. A `get` lookup returns a pointer, so an
absent field is distinct from a present JSON null. `serialize_json` writes
compact JSON by default and accepts `JsonFormat::pretty`. Typed encoders
write fields in Rust declaration order. Use `sorted_json` for a generic
serde-style value, including recursive key ordering and duplicate-key
resolution. Programmatically supplied text must be valid UTF-8.
[json.hpp](core/json.hpp)

`to_json` and the corresponding `*_from_json` functions handle probe,
catalog, version and usage reports and the flattened `HelperEnvelope`.
`PresentOption<T>` retains all three wire states for `managedCodexVersion`,
`daemonCredential` and `catalog`. An empty outer optional omits the key. An
engaged outer optional with an empty inner optional emits null. `classify_probe`
gives precedence to timeout, then SSH exit 255, then the report status.
`ProbeReport::is_success()` requires both an OK status and remote-control
facts. The probe establishes read-only RPC reachability.
[protocol.hpp](core/protocol.hpp)

`HelperRequest::make` accepts an invocation and up to 256 KiB of optional
stdin. The helper executable receives canonical argv plus those bytes. Its
stdout contains the flattened response object. The worker/supervisor
`run-helper` JSON envelope is available as `HelperCall`. Its fields in wire
order are `id`, `op`, `target`, `args`, `stdin` and `deadline_ms`.
`helper_call_from_json` checks the field set, target, canonical invocation
and byte array. The broker authorizes the call under its grant and deadline
policy. `HelperRun::from_process` retains the process outcome and attempts to
parse the response after a complete, on-time stdout read. Use the provided
`debug_string` functions for diagnostics.
[helper_call.hpp](core/helper_call.hpp) · [protocol.hpp](core/protocol.hpp)

### Ports for engines and adapters

| Port | Contract |
| --- | --- |
| `Clock` | `wall_ms()` supplies signed Unix milliseconds for persisted cadence and cooldowns. `monotonic_ms()` measures elapsed time. `SystemClock` implements both. |
| `FileSystem` | Metadata inspection and canonicalization for native release resolution. Pass a fake to the three-argument resolver. |
| `ProcessRunner` | A trusted adapter accepts `ProcessSpec` and returns `Result<ProcessOutput, ProcessError>`. |
| `RpcPort` | The engine owns a session and calls `initialize`, `request`, `notify`, `notifications` and `close`. |
| `RuntimePort` | Inject `run_helper`, `network`, `rpc`, `socket_state` and `fixed_operation`. Calls complete synchronously. A socket lookup distinguishes verified presence, known absence and error. Its default result is unresolved. |

`NetworkRequest` and `FixedOperation` are closed variants. The platform
selects the executable or destination and enforces the grant. Network reply
caps are 256 KiB for ordinary requests and 2 MiB for admin capacity. The
network deadline is 25 seconds. `UsageCandidate` carries a validated profile
and an opaque, owned access envelope from the credentials phase. Raw process
buffers and provider bodies belong only to their explicit data paths.
[runtime.hpp](core/runtime.hpp) · [process.hpp](core/process.hpp) · [rpc.hpp](core/rpc.hpp)

## Durable state and notifications

`watchdog::state::FileStateStore` implements `StateStorePort` over paths
from `watchdog_paths(home)`. Keep the move-only guard returned by
`acquire_lock(now_ms)` alive across the cycle. Busy includes an existing
legacy `lock.d`. The permanent private `cycle.lock` inode is held with
nonblocking `flock`. Closing the descriptor releases ownership.
[state.hpp](state/state.hpp)

| Operation | Durable behavior |
| --- | --- |
| `load` / `save` | A missing file yields fresh schema 1. Load fills missing host defaults, filters malformed historical owner and timestamp entries, and retains additive fields. Save writes a private 0600 temporary file, syncs it, renames it over `state.json` and syncs its 0700 parent directory. |
| `due_hosts` / `advance_host_state` | Use the two supervised host slots and their wall-clock cadence. The next slot advances on an interval boundary. |
| `repair_attempt_due` / `record_repair_attempt` | Key the one-hour window by `host:fixed-fault`. Loading an absent `repairAttempts` map seeds ten keys when the old `repairAgent.lastMs` is positive. The legacy record remains available. |
| Decision failures | `record_decision_failure`, `mark_decision_failure_alerted` and `reset_decision_failure` mutate one attempt. The controller saves the reservation before requesting a decision or executing a verb. |
| Validation cache | Read failures distinguish I/O from malformed JSON. Malformed JSON yields an empty cache. Saving retains the newest eight generations and writes compact JSON to private `validation.json`. |

Schema maps use persisted string keys so historical profile IDs survive
registry changes. Access-owner bindings retain the primary-only sharing
policy. Unknown host entries survive as inert JSON alongside the typed VPS
and Mac records. Updating an existing repair attempt also preserves its
unknown fields.

The alert builders produce a `NotifyRequest` with `issueKey`, `title`,
`message`, `priority` and `tags`. Credential groups take deployed
`host/profile` strings and produce the persisted colon-delimited keys.
`NotificationCooldown::deliver_with_cooldown` accepts a sender returning
`Result<void, E>` and retains its error on failure. The exclusive ledger lock
covers the read, send and success receipt. A send is eligible again at six
hours exactly. `seed` merges the newest positive receipts and legacy alert
times. `deliver_notification` uses the injected runtime's fixed notification
request and records 2xx deliveries.
[notifications.hpp](state/notifications.hpp)

## Typed repair decisions

`rule_action` matches the ordered fixed reasons. `build_request` produces the
gateway decisions payload from `RepairStateFacts`. `parse_model_decision`
checks the choice and finite 0–1 confidence, and retains recognized
probability entries. `resolve_repair` accepts an optional reply already in
memory. Fixed reasons resolve directly. Confidence below 0.60 defers the
open case. The controller owns cooldown admission, proven stale-credential
evidence for restart, and selection of the helper effect. The sole model
route is the open repair escalation for a remaining `relay=errored` fault.

| Constant | Value |
| --- | --- |
| `GATEWAY_DECISION_ENDPOINT` | `https://ai.ubq.fi/v1/decisions` |
| `REPAIR_DECISION_MODEL` | `~liquid/d1-ultra-latest` |
| `REPAIR_DECISION_RESOLVED_MODEL` | `liquid/d1.3-ultra-20261130` |

The fixture and recording ports exercise routing offline.
[router.hpp](state/router.hpp)

## POSIX I/O adapters

`watchdog::io::PosixProcessRunner` implements the process port.
`run_bounded` starts a program with an argv array in its own process group.
Absent stdin opens the null device. A present environment replaces the
inherited environment. The runner pumps stdin, stdout and stderr together,
caps each captured output stream independently and drains excess bytes. The
deadline and direct child exit both trigger owned-group cleanup, with a
250 ms cleanup grace. Inspect `code`, `timed_out` and both truncation flags.
`run_bounded_with_fd` takes ownership of one `UniqueFd` and installs it at the
specified child descriptor.
[process.hpp](io/process.hpp) · [fd.hpp](io/fd.hpp)

`RpcSession::connect_unix(path, deadlines)` connects to an existing Unix
socket. `RpcSession::from_stream(UniqueFd, deadlines)` adopts the connected
stream from the broker. Both use the localhost WebSocket upgrade. Default
connect/handshake budgets are eight seconds and request/read/write budgets
are twelve seconds. Inbound frames and messages are bounded at 4 MiB. Request IDs
start at one. `initialize` reads its result before sending `initialized`.
One absolute request deadline covers writes, unrelated IDs, notifications
and control frames. `notifications()` borrows the newest 16 notifications.
Peer error messages are data. `error_message(RpcErrorKind)` supplies the
diagnostic category.
[rpc.hpp](io/rpc.hpp)

`ssh_argv(host, release, invocation)` returns the complete vector starting
with `/usr/bin/ssh`. It checks the release platform, emits the fixed target
and release-scoped helper, applies the selected VPS wrapper, and appends
canonical verb arguments. The SSH options set `BatchMode=yes`,
`ConnectTimeout=8`, `ServerAliveInterval=5`, `ServerAliveCountMax=1` and
`ConnectionAttempts=1`. The platform owns execution.
[ssh.hpp](io/ssh.hpp)
