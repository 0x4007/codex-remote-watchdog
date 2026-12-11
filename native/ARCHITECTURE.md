# Watchdog native foundation architecture

## Contract status

This document now records the integrated controller/helper/platform candidate plus the contract-v6 offline shared amendment.

- Integrated base/head: `d312be0c020ff571ab1b2d864bd6cf8d041303c8`, tree `209aad339b37547f1432b8ad25ca4ebfa2587790`.
- Original F amendment: `/tmp/watchdog-audit-20261019/next-partitions.md`, SHA256 `f568569ec7bdbc391470b694c352a8b335a5c69d714c3c3ff731524f561c6f62`.
- Current offline amendment input: `/tmp/watchdog-audit-20261019/shared-amendment-plan.md`.
- Contract v7 preserves the actual baseline boundary rather than inventing a new per-child sandbox inside managed Codex, updater, SSH, or service-manager processes. The controller, helper, and platform engines are present in this candidate. The retained fixed-operation bindings are implemented in the trusted broker, including PID-bound lsof/publication, selected-profile Codex actions, registered launcher/update operations and fixed gateway actions; the immutable gateway bridge composition is independently accepted under its matching-host fixture, while live gateway repair and final integrated deployment acceptance remain open. Completion retains the Rust engine's actual OS sandbox, the finite typed broker with exact program/argv/profile/host/network/capability gates and bounded output/deadlines/owned cleanup, the existing per-host/per-verb whole-invocation write wrappers, and PID/ownership/publication/RPC safety. No new Codex/updater/manager sandbox is required or claimed.
- TypeScript deletion, live actions, deployment, and full-runtime readiness are not claimed.

## Frozen file ownership

| Owner | Paths after F |
| --- | --- |
| Shared F | `native/Cargo.toml`, `native/Cargo.lock`, `native/src/{lib,host,verb,protocol,state,runtime,controller,helper,platform,process,rpc}.rs`, `native/ARCHITECTURE.md`, `DECISIONS.md` |
| Controller C | `native/src/controller.rs`, `controller/**`, `native/src/state.rs`, `native/src/notifications.rs`, `notifications/**`, `native/src/router.rs`, `router/**`, controller/state/notification/router tests |
| Helper H | `native/src/helper.rs`, `helper/**`, `native/src/credentials.rs`, `credentials/**`, `native/src/gateway.rs`, `gateway/**`, helper/credential/gateway/access tests |
| Platform P | `native/src/platform.rs`, `platform/**`, runtime implementations, `native/src/process.rs`, `native/src/rpc.rs`, `native/src/ssh.rs`, `native/src/bin/**`, `native/ops/**`, `native/policies/**`, platform/confinement/process/RPC/release tests, native launch scripts |
| Verification | `verification/**` and independent adapter tests assigned after C/H/P |

`lib.rs`, `host.rs`, `verb.rs`, `protocol.rs`, `Cargo.toml`, `Cargo.lock`, `ARCHITECTURE.md`, and retained `DECISIONS.md` content are frozen shared surfaces after evidence. A later interface change requires a serialized foundation amendment on canonical and invalidates the previous F receipt.

## Dependencies and narrow resolutions

All versions are locked for Rust 1.86 in `native/Cargo.lock`; no toolchain upgrade is implied.

| Crate | Version | Purpose |
| --- | --- | --- |
| `tokio` | 1.53.1 | runtime, Unix sockets, deadlines, process supervision |
| `tokio-tungstenite` | 0.29.0 | maintained WebSocket upgrade/framing, handshake feature only |
| `serde` / `serde_json` | 1.0.229 / 1.0.145 | wire and state JSON |
| `thiserror` | 2.0.21 | typed module errors; no blanket dynamic-error swallowing |
| `sha2` | 0.10.9 | metadata hashes |
| `libc` | 0.2.191 | exact spawned process-group signal |
| `fd-lock` | 4.0.4 | notification ledger exclusive lock |
| `reqwest` | 0.12.28 | future bounded HTTPS with `default-features=false`, `json`, `rustls-tls` |
| `base64` | 0.23.1 | future JWT segment decoding |
| `time` | 0.3.45 | future RFC3339 first-party timestamp parsing |
| `toml_edit` | 0.25.17 | future additive format-preserving config edits |
| `seccompiler` | 0.5.0 | Linux-target-only future seccomp construction; not compiled on this Mac |
| `tempfile` | 3.27.0 | test fixtures only |

Narrow dependency amendment: `reqwest 0.13.5` resolves ICU crates that require Rust 1.88, so F pins the current Rust-1.86-compatible `0.12.28` release and its documented `rustls-tls/json` features. The lock also pins `url 2.5.4`, `idna 1.0.3`, and `idna_adapter 1.1.0` to keep the graph on Rust 1.86 without changing TLS, redirect, or request semantics. `toml_edit`'s `+spec` build metadata is normalized in `Cargo.toml`; the locked artifact remains `0.25.17+spec-1.1.0`.

Official docs inspected: `https://docs.rs/tokio/1.53.1/tokio/`, `https://docs.rs/tokio/1.53.1/tokio/process/struct.Command.html`, `https://docs.rs/tokio-tungstenite/0.29.0/tokio_tungstenite/fn.client_async_with_config.html`, `https://docs.rs/libc/0.2.191/libc/fn.kill.html`, `https://docs.rs/fd-lock/4.0.4/fd_lock/struct.RwLock.html`, `https://docs.rs/reqwest/0.12.28/reqwest/`, `https://docs.rs/base64/0.23.1/base64/`, `https://docs.rs/time/0.3.45/time/`, `https://docs.rs/toml_edit/0.25.17+spec-1.1.0/toml_edit/`, and `https://docs.rs/seccompiler/0.5.0/seccompiler/`.

## Host and release identity

Model-facing `HostId` remains exactly `{vps, mac}`. Internal `ExecutionTarget` adds `LocalPi` without making the Pi a supervised/model-facing host. `LocalPi` has fixed home `/home/pi`.

`ReleasePin { git_sha, policy_sha256, target }` requires a full lowercase 40-character release SHA and 64-character policy hash. `NativeTarget` is exactly `linux-arm64` or `macos-arm64`.

Native releases live only at:

```text
<fixed-home>/.local/lib/codex-remote-watchdog/releases/<git-sha>/<platform>/
  run-controller
  run-helper
```

`resolve_native_release(home, pin)` resolves controller/helper once, rejects a mismatched platform, path escape, every symlink component, and non-regular entries. Byte/policy hashes and permissions are verified by the platform/delivery lane before use. Remote SSH helper paths are derived from the same pinned release layout; `host-helper.ts` and Deno are retained only in explicitly named `legacy_*` fields for rollback/audit and are not used by native execution.

`NativeIdentity` combines `ReleasePin` and `NATIVE_PROTOCOL_VERSION = 1`. `PlatformHandshake` rejects mixed protocol versions and `HelperContext` rejects a release target that differs from its execution target.

## Runtime effects boundary

`runtime.rs` is the only shared effect vocabulary. It contains no production implementation.

```rust
HelperRun { process: ProcessOutput, envelope: Option<HelperEnvelope> }
```

The process status, timeout, stream truncation, and parsed envelope remain independently observable. `HelperRun::from_process` does not parse an envelope after timeout or stdout truncation. The controller retains aggregate helper health separately from accepted observation facts and includes it in overall cycle health.

Closed network requests:

```rust
NetworkRequest::Usage { profile, access_token, expected_sha256 }
NetworkRequest::LatestStableRelease
NetworkRequest::SystemOne { typed_request }
NetworkRequest::Notify { request }
NetworkRequest::GatewayRead { kind }
```

`GatewayReadKind` is limited to `Models`, `AuthStatus`, `Health`, `AdminIdentity`, `AdminCapacity`, and `UpstreamHealth`. Request data cannot select a destination, URL, credential key, topic, environment value, or sandbox profile. `HttpReply` retains status, bounded body, safe `Location`/`Content-Type` headers, and truncation. `NETWORK_DEADLINE` is the existing 25-second process upper bound; a 100 ms virtual value remains test-only.

Closed fixed operations:

```text
VersionRead(Cli|ManagedPackage)
NativeOwnerDaemonStart(profile)
NativeOwnerDaemonStop(profile)
NativeRemoteEnable(profile)
NativeRemoteRecover(profile)
CodexUpdate
DaemonLauncher(Start|Stop|Restart|Kickstart)
GatewayListenerRead
GatewayJobRead
GatewayUnitRead
GatewayEnsureStart
GatewayRestart
BoundSocketRead { daemon_pid }
PublishBoundSocket { daemon_pid, VerifiedSocketPath }
MacGatewayDefinitionReload
ExternalOnlyGatewayPoolRepair
```

No fixed operation accepts an argv array, shell text, executable path, raw endpoint, or mutable confinement flag. `platform::fixed_operation_needs` is the authoritative operation-to-capability map: `BoundSocketRead` requires exactly `ProcessTable`; `PublishBoundSocket` requires `Socket` plus `ProcessTable`, never `ServiceRead`. Both are restricted to the Recover fixed-operation family, while Cycle and Inspect receive neither. External-only pool repair remains a closed operation; it cannot seed managed credentials or widen into peer collection.

Exact runtime port:

```rust
RuntimePort::run_helper(target, invocation, stdin, deadline) -> Future<Result<HelperRun, RuntimeError>>
RuntimePort::network(NetworkRequest) -> Future<Result<HttpReply, RuntimeError>>
RuntimePort::rpc(ProfileId) -> Future<Result<RpcSession, RuntimeError>>
RuntimePort::fixed_operation(FixedOperation) -> Future<Result<ProcessOutput, RuntimeError>>
```

These are RPIT futures with `Send`, intended for generic engines rather than boxed dynamic dispatch. `RuntimeError` has only fixed safe categories: unresolved, deadline, denied, invalid request, transport, protocol, truncated, and I/O. It carries no raw URL, body, argv, token, or host text.

`Clock` is injected for wall time and monotonic scheduling. `SystemClock` is the only shipped clock implementation.

Import submits a typed UsageCandidate before missing-store creation. The supervisor restricts it to the current Import profile, pinned account and expected SHA/absence and derives HTTP identity from the validated candidate; native-chain, user/workspace, stable-owner, file-backend and CAS checks remain. Adopt grants exactly the supported Primary reads, RPC/metadata and writes. Bound consumers keep compatible owners; generation validation selects a target/profile donor pair. The SSH absence sentinel is accepted only in Import's typed expected-hash slot. Usage validation requires expected_sha256; the broker reads one regular snapshot, checks both its digest and the request access token against that snapshot, and derives the account from the same bytes. Validate returns validatedSha256 only after same-generation readback. Caching and application require the observed donor profile/hash to match that readback and the verdict to be non-Unknown.

GatewayReload admits only passive AuthStatus before token lookup/transport. Cycle/GatewayReload read only the literal trusted Mac plist under existing trust checks; maintenance writes only state. Relative external-bridge .data/current resolves from the selector parent with immutable-child/Bun/bridge/leaf/argv checks retained. Debug-only synthetic scope support does not alter normal context construction or add a product CLI, environment or wire path. GatewayPoolRepair consumer reads and writes are restricted to Primary.

## Engine handshake

The exact entry signatures are frozen. The integrated candidate now contains real controller and helper bodies, not unresolved stubs. Offline fixtures use fabricated homes and recording ports returning `Denied`: helper Cycle yields a real unsuccessful envelope, and controller Cycle yields documented degraded evidence with zero applied share/repair effects. No denied effect is treated as success.

```rust
pub async fn run_cycle<S: ControllerStatePort, R: RuntimePort, C: Clock>(
    state: &S,
    runtime: &mut R,
    clock: &C,
) -> Result<CycleSummary, ControllerError>
```

```rust
pub async fn dispatch<R: RuntimePort, C: Clock>(
    context: &HelperContext,
    request: HelperRequest,
    runtime: &mut R,
    clock: &C,
) -> Result<HelperEnvelope, HelperError>
```

`CycleSummary` contains safe run metadata only. `ControllerError` and `HelperError` contain fixed categories; they never carry auth bytes or raw host output. The controller owns state/cadence/repair/notification behavior. The helper owns all 19 verb bodies. Platform owns real effects, binary assembly, and confinement. The real export→controller parser→import regression remains part of the shared library test set.

`HelperContext` is private-constructed inside the platform subtree and carries fixed target/home, pinned release and protocol identity, enforced capability set, and the selected invocation. It cannot be decoded from remote JSON or manufactured by an engine. `HelperRequest` limits stdin to 256 KiB. Controller accepts no external arguments; helper accepts exactly the existing 19-verb grammar and no twentieth verb.

Platform startup roles are `Controller`, `Helper`, `Supervisor`, and `Worker`. An unresolved backend has exit code 78 and no unconfined retry.

## State, scheduling, and notification compatibility

Schema version 1 remains additive. The new `repairAttempts` map is keyed by `<host>:<fixed-fault>` with `lastMs`, `runner`, `outcome`, and retained unknown fields. `FixedRepairFault` is exactly `pool-dead-slot`, `helper-error`, `repeated-probe-failure`, and `relay-errored`. A confirmed down gateway (`Unavailable`, `JobUnknown`, or non-200 `/health`) keeps separate host fields: `gatewayUnhealthyCycles`, the one-hour `gatewayEnsureAttemptMs`, the six-hour `gatewayRestartAttemptMs`, `gatewayEnsurePending`, `gatewayEnsureDetail`, and `gatewayUnitState`. A confirmed inactive/failed unit is started by `gateway-ensure` only on the second consecutive unobservable cycle and after a durable reservation; an active unit that still fails health for three consecutive cycles may be restarted by `gateway-restart` at most once per six hours. Both alerts are separate from the generic outage report and its delivery ledger. Deployment grace remains one cadence.

When `repairAttempts` is absent and legacy `repairAgent.lastMs` is valid, load seeds the fixed host/fault keys once with that timestamp. The existing one-hour window remains per key; later attempts affect one key only. The legacy `repairAgent` object is retained unchanged for rollback/audit. Unknown state fields remain preserved. Fresh `credentialAlerts` and `refreshAttempts` serialize as explicit empty maps; the additive repair map is omitted until initial migration.

Credential issue keys use the deployed `host/profile` input contract while preserving the existing colon-delimited persisted key shape. The separate six-hour successful-delivery ledger remains unchanged. A deferred native refresh remains refresh-unverified; absent owner state alone does not establish a sign-in failure, while independently invalid access retains sign-in precedence.

Repair attempts are saved before decision/helper/attempt-notification effects; failure refuses effects. Controller state replacement syncs file and parent directory, with modeled cancellation/reload proof rather than power-loss testing. Cycle admission holds permanent private `cycle.lock` by nonblocking flock; it never unlinks the file or age-reclaims legacy `lock.d`. Actual Controller-role Mac/Linux confinement proves same-inode contention/reacquisition and denial after removing only state-write access. Helper maintenance record proof covers actual write/readback and before-effect gating, without a crash-durability claim. Notification cooldown suppression retains a pending outage; only successful send marks it alerted. Update and daily refresh attempts also require a successful durable StatePort reservation before maintenance or owner contact. Failure refuses the effect. The fixed update operation supplies a fixed system `PATH` because the supported CLI invokes its installer through `sh` and `curl`; the CLI's observed `after` version, not helper exit alone, proves success. A successful update keeps the one-hour window; failed or interrupted updates increment a durable failure counter and retry after 5, 10, 20, 40, then at most 60 minutes, while a stable-version alert uses the ordinary six-hour successful-delivery ledger. The 24-hour host/profile refresh window is unchanged.

## Listener capability mapping

Cycle declares `ServiceRead` in addition to its existing read/socket/binary needs. `GatewayListenerRead`, `GatewayJobRead`, and `GatewayUnitRead` each require exactly `ServiceRead`; this is read-only lsof/launchctl/systemctl inspection and never a service mutation. `GatewayEnsureStart` and `GatewayRestart` require exactly `ServiceTools` and are reachable only from the dedicated `gateway-ensure` and `gateway-restart` verbs. `MacGatewayDefinitionReload` continues to require `ServiceTools`. A pure negative control removes `ServiceRead` and proves the listener operations are denied.

Recover uses separate `BoundSocketRead { daemon_pid }` authority instead of widening cycle. Lsof process records bind the exact PID independently of the validated directory marker, with ambiguous or malformed evidence refused. A valid PID gets discovery and guarded publication even when its alias dangles; unknown discovery preserves that alias. The no-PID fallback may clear only after broker proof of exact target absence and an unchanged owned link. Recovery completes only after connected relay readback; initialize alone is insufficient. Disabled/errored enablement keeps cooldown and a complete known-idle gate, refusing nonterminal or unknown thread lists. Missing/unknown owner sockets defer native refresh before launch; existing serving-home/account checks remain. Matching-platform synthetic acceptance does not claim live daemon repair.

## RPC and redaction

`RpcSession::from_stream(UnixStream, RpcDeadlines)` is the single upgrade/initialize path for a broker-supplied socket capability. `connect_unix` adds only the supervisor/fixture connect with its fixed asynchronous budget. Each request keeps one absolute monotonic deadline across send and the entire response loop; notifications, unrelated IDs and ping/pong do not renew it. Host `localhost`, no compression, 4 MiB message bounds, IDs, notification buffering, initialize/initialized ordering, disconnect handling and close remain intact.

`HelperEnvelope` Debug now emits only the recognized operation (or `<unrecognized>`), `ok`, detail presence, and field count. It never formats detail, unknown operation text, field keys, access/refresh values, nested objects, or arrays. Ordinary and pretty Debug are both covered by canary fixtures; serialization/deserialization remains the unchanged flattened wire shape including explicit nulls.

Secret-bearing `ExternalTokens`, `ExternalAuth`, `AccessEnvelope`, `HelperRequest`, `ProcessSpec`, `ProcessOutput`, `HelperRun`, `NetworkRequest`, and `HttpReply` types have redacted or length-only Debug implementations. Token, stdin, output body, and account identifiers are not emitted by arbitrary Debug formatting. Serialization remains the explicit wire/credential path.

## Later work and unresolved gates

- C implements the full retained controller cycle and accepted C surface.
- H implements all 19 helper verbs, credential identity/CAS/native ownership, gateway facts, and access-only behavior.
- P implements real bubblewrap/seccomp or Seatbelt enforcement, RPC capability transport, process supervision, binaries, resource scope, packaging, release selection, and platform negative controls.
- `BoundSocketRead` and `PublishBoundSocket` are implemented with supervisor-owned PID/current-lsof revalidation, exact destination ownership/type and concurrent-change guards, and recovery RPC readback. Selected-profile fixed effects and the Primary-only repair fallback are covered by focused fixtures. The controller-launched VPS wrapper retains the eight baseline-selected verbs around the entire remote supervisor; started write/deny/removal and nested-engine controls passed. This preserves v7 and adds no sandbox inside managed Codex, updater, service-manager or SSH descendants.
- No unresolved backend may report success. No engine may run unconfined as a fallback.
- Earlier Linux ARM64 compilation and real seccomp/Seatbelt canaries have component evidence; final integrated-source release build/ABI/target execution, production activation, TypeScript retirement and measured Rust resources remain separate gates. Immutable gateway bridge composition is independently accepted in the matching-host fabricated ICU fixture; live gateway repair and passive HTTP remain untested.

## Validation

Focused component gates run offline and serialized with the prepared task Cargo cache/target and no automatic installs:

```sh
cargo check --locked --offline --manifest-path native/Cargo.toml --all-targets
cargo test --locked --offline --manifest-path native/Cargo.toml --test credentials_ssh --test fixed_effects --test platform_broker --test platform_grants --test helper_access --test helper_recovery -- --test-threads=1
cargo test --locked --offline --manifest-path native/Cargo.toml --lib platform::broker::fixed -- --test-threads=1
node --test native/ops/gateway-repair-bridge.test.mjs
```

The focused tree covers the corrected tri-state wire fields, total process-group deadline and descendant cleanup, bounded stdout/stderr, release path/symlink rejection, local-Pi identity, closed network/fixed-operation types, real controller/helper degraded and denied-effect fixtures with no applied mutation, secret redaction, schema-1 repair-attempt migration/isolation, empty-map serialization, slash-profile notification keys, Mac listener read capability mapping, `from_stream`, and the prior state/notification/router/socket/access fixtures. Focused Mac fixed-effect/broker/helper/grant tests and the separate actual Linux wrapper controls passed on their frozen source; immutable gateway bridge composition also passed its matching-host fixture. These component receipts do not accept final integrated artifacts, production activation/deployment, live gateway repair/passive HTTP, or measured Rust memory.
