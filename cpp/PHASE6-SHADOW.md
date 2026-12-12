# Offline replay of recorded Rust cycles

The C++ base is `9f6da9fd81455e139ae7938964821a09e52dc434`. The Rust controller and sidecar oracle is fetched `origin/main` at `992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1`.

## Restart checklist

- [x] Read the repository instructions, decisions, release and Phase 6 reports. Inspect the fetched Rust controller, runtime and state and the existing C++ replay.
- [x] Implement RAM-backed sidecars using the production state decoder, validation codec and notification ledger. Share the legacy summary projection.
- [x] Implement the ordered observation runtime and check exact bytes, transport errors, request identity and unconditional effect denials against standalone ARM64 controls.
- [x] Verify production cycle execution and storage across a recorded sequence.
- [x] Validate the versioned record and compare the entire projected cycle, including ordered events and attempted effects.
- [x] Generate the bounded fixtures with the pinned Rust controller and check them against a fresh isolated Rust run.
- [x] Run those fixtures through the C++ adapter, including the field mismatch and the effect boundary.
- [x] Document one-shot Pi capture and export sanitization.
- [x] Document the input/output schema and natural-cycle acceptance commands.
- [x] Run the replay build, the four legacy cases, shadow comparisons and refusals, the pinned Linux ARM64 Release CTests and the owned-path check.

The repository currently lacks a one-shot producer on the Pi. Synthetic records exercise the consumer. The natural-cycle cutover gate still requires a separately authorized capture on the Rust controller host.

## Shadow-record v1

The JSON Schema describes the structural contract for an independent producer. The adapter also checks duplicate members, raw byte limits, the recorded clock and call sequence, effect identities and the actual projected values. [Machine-readable v1 schema](parity/full/shadow-record-v1.schema.json)

The top-level UTF-8 JSON object has exactly `format` (the string `shadow-record`), `version` (integer 1), `rustRevision` (the 40 lowercase hexadecimal characters of the deployed source commit), `initial`, and `cycles`. The last two members are the initial sidecars and an ordered array of 1–24 invocations. Each sidecar set has exactly `state`, `ledger`, and `validation`, each an object or null. Null means the corresponding leaf was absent. JSON object order and whitespace are immaterial for sidecars and results. Field presence, scalar type and array order participate in the comparison.

| Cycle member | Wire value |
| --- | --- |
| `wallMs` | Nonempty ordered array of the signed 64-bit Unix millisecond values returned by successive Rust `wall_ms()` calls, including admission, diagnostics and the final timestamp. Keep repeats and intra-cycle changes. |
| `monotonicMs`, `monotonicReads` | Unsigned millisecond sample at this invocation's boundary and the ordered array returned by controller `monotonic_ms()` calls. The array may be empty. Monotonic samples are relative to that worker's clock origin. |
| `lock` | `acquired` or `busy`, the single cycle admission result. A busy or idle cycle can have zero runtime calls and still has a Rust result. |
| `calls` | Ordered array of `{"request": …, "result": …}`. Repeated requests have separate slots. |
| `rust` | Exactly `summary`, `sidecars` and `attemptedEffects`. The sidecars are the actual readback immediately after this invocation. |

The summary contains `startedMs`, `finishedMs`, ordered `hostsChecked`, `overallStatus`, `notificationsSent`, `notificationsSuppressed`, `repairsAttempted`, `repairsDeferred`, `sharesApplied`, `poolFailures` and ordered `events`. Each event has its `action`, nullable `host`, `result` and `detail`, and the complete string-to-string `fields` map. The six counters are unsigned 32-bit values. Each attempted-effect entry contains exactly the corresponding request's `target`, `verb`, `profile` and `requestSha256`, in call order. An effect belongs here as soon as Rust attempts it.

### Requests and results

Every request carries `kind`, `target`, `verb`, `profile` and `requestSha256`. Helper requests also carry `args` (canonical `remote_args()`, starting with the verb), `deadlineMs` and `stdinSha256`. Targets are `vps`, `mac` or `pi` where applicable. Nullable profile and target members are explicit. The pinned Rust helper profiles are `primary` and `pavlovcik`. A SHA-256 is 64 lowercase hex characters. For absent helper stdin record null. For present stdin hash its exact bytes, including a present zero-length stream.

| Controller boundary | Request vocabulary | Permitted result |
| --- | --- | --- |
| Helper observation | `kind=helper`, `cycle`, `inspect`, `probe`, `validate` | `process` or typed `error` |
| Helper effect or sensitive access | `adopt`, `config-ensure`, `export`, `gateway-ensure`, `gateway-pool-repair`, `gateway-reload`, `gateway-restart`, `import`, `recover`, `refresh-profile`, `restart-daemon`, `update` | Sanitized `{effectOutcomeSha256, code, timedOut}` or typed `error`. An attempt stops replay. |
| Stable release observation | `kind=network`, `verb=latest-stable-release`, null target and profile | `http` or typed `error` |
| Notification or typed decision | `kind=network`, `verb=notify` (null target) or `system-one` (decision host), null profile | Sanitized `{effectOutcomeSha256}` or typed `error`. An attempt stops replay. |
| Local CLI version | `kind=fixed`, `target=pi`, `verb=cli-version`, null profile | `process` or typed `error` |

Compute `requestSha256` over compact UTF-8 JSON of all request members except the digest itself. Recursively sort object keys as in the pinned `serde_json::Value`, use its string escaping, retain array order and explicit nulls, and omit a trailing newline. In the **digest input only**, add `request` with the typed `NotifyRequest` projection for a notification, or `facts` with the typed `RepairStateFacts` for a decision. Only the digest leaves the producer. Neither projection includes HTTP authentication or the notification topic. The pinned controller supplies null for `daemonLogTail`. The attempted-effect identity therefore detects changes to arguments, deadline, stdin, notification contents and routing facts without disclosing them.

The complete result shapes for replayable calls are as follows.

```text
{"process":{"code":i32|null,"timedOut":bool,"stdoutHex":hex,"stderrHex":hex,
            "stdoutTruncated":bool,"stderrTruncated":bool,"durationMs":u64}}
{"http":{"status":u16,"bodyHex":hex,"headers":{...},"truncated":bool}}
{"error":"unresolved|deadline|denied|missing-api-key|invalid-request|transport|protocol|truncated|io"}
```

Hex is lowercase, two digits per byte, and preserves arbitrary binary data. HTTP headers may contain only `location` and `content-type`, each at most once with its exact safe string value. Reconstruct a `HelperRun` with `from_process` so the production parser sees the same bytes, exit status, duration and truncation evidence as Rust. A transport deadline error and a returned process with `timedOut=true` are distinct records.

For a successful transport returning an **effect** result, compute `effectOutcomeSha256` over compact sorted JSON of its safe completion metadata. For a process use `{code,timedOut,stdoutTruncated,stderrTruncated,durationMs}`. For HTTP use `{status,truncated}`. The helper result also exposes `code` and `timedOut` directly. A transport error carries only its typed category. The digest records what Rust observed. C++ never synthesizes an effect success or feeds an access envelope, model reply or delivery receipt back to the controller.

The vocabulary covers the pinned **controller's** runtime requests. Direct Usage or admin operations, other fixed-operation variants, socket/RPC entry points and helper-worker-only verbs have no replay handler. A new controller request requires a reviewed schema change or a new handler. Every call in a matching record must be requested once at its recorded position. A missing, additional, unsupported or effect-bearing request ends the comparison even when production code could recover from a runtime denial. [Runtime implementation](parity/full/shadow_runtime.cpp)

### Admission limits

| Scope | Inclusive maximum |
| --- | ---: |
| Entire regular JSON record, including whitespace | 8 MiB |
| Cycles per record | 24 |
| Serialized cycle including all call frames | 1 MiB |
| Raw `rust` projection per cycle and compact computed result | 256 KiB each |
| Each serialized state, ledger or validation leaf, including its in-memory writes | 256 KiB |
| Ordered helper/network/fixed calls and attempted-effect identities | 128 each per cycle |
| Wall-clock samples, monotonic reads and ordered events | 256 each per cycle |
| Decoded stdout, stderr or HTTP body | 256 KiB each |
| HTTP headers | 2 safe names, 8 KiB of UTF-8 per value |
| Helper arguments including verb | 4 strings of at most 64 bytes each |
| JSON nesting (root at depth 0), children per container, values per record | 32, 2,048, 262,144 |
| Public path, peer stdout and execution time | 512 bytes, 640 bytes, 15 seconds |

Limits apply together. For example, hex expansion of the two process streams and all call metadata must fit the enclosing cycle. Duplicate JSON members are invalid at any record depth. The retained observation bytes remain opaque until the production protocol parser consumes them. The shadow verifier writes mutations only to its private synthetic fixture directory.

## Run the offline comparisons

Use the repository's ARM64 dependencies, pinned Rust Git object and populated, locked Cargo cache. From the repository root run the following commands. The first verifier retains the original four-case interface. The shadow verifier also exercises malformed records, out-of-order or missing calls, preserved sidecars, withheld effects and the one-field negative control. [Build prerequisites](PHASE6-PARITY.md#run-on-linux-arm64) · [Release CTest instructions](LINUX-ARM64-RELEASE.md#build-and-validate-offline)

```sh
export CARGO_NET_OFFLINE=true
cpp/parity/full/build.sh
python3 -B cpp/parity/full/replay.py verify
python3 -B cpp/parity/full/verify_shadow.py

records=cpp/tests/fixtures/parity/shadow
python3 -B cpp/parity/full/replay.py shadow-accept "$records/healthy-24.json"
python3 -B cpp/parity/full/replay.py shadow "$records/owner-handover.json"
python3 -B cpp/parity/full/replay.py shadow "$records/gateway-maintenance.json"
python3 -B cpp/parity/full/replay.py shadow "$records/negative-control.json"  # expects exit 1
```

To reproduce the fixtures, `cpp/parity/full/shadow_fixture.sh --check` builds the synthetic recorder from the pinned Rust archive and checks the committed records. `--write` regenerates them. The recorder uses only fabricated inputs, a fake runtime and private, disposable Rust state files inside Bubblewrap. Rust iterates two post-denial credential events in hash-map order in the export tripwire. Regeneration checks the two possible orders at those two slots. The committed record retains the first Rust run's exact order and replay always compares ordered events.

| Fixture | Behavior exercised |
| --- | --- |
| `healthy-24` | 24 five-minute invocations, 102 ordered passive calls and 174 events. Release checks, generation validation and cache hits, a VPS failure sequence with a pre-existing delivery receipt, and Mac recovery. A returned process timeout includes binary stdout/stderr and truncation evidence. A later typed deadline error exercises the distinct transport path. |
| `owner-handover` | Five cycles observe an invalid former owner, a validated same-account successor and the destination's new external binding. The controller drops the stale binding, migrates the alert receipt, clears the recovered alert and reuses its validation cache. The separate export tripwire reaches the actual handover request. |
| `gateway-maintenance` | Ten cycles verify a pending ensure, learn inactive and active unit states and cross the ensure and restart thresholds with prior reservations. A seeded notification ledger exercises cooldown. Separate ensure and restart tripwires put each operation due. |
| `clock-and-lock` | One admitted cycle followed by a busy lock and an admitted cycle with no host due. The last two preserve all three sidecars. |
| `negative-control` | The first final VPS `nextDueMs` is one millisecond later than in `clock-and-lock`. All other fields match. |
| Five `*-tripwire` records | Rust's fake runtime records and denies exactly one export, gateway ensure, gateway restart, notification or decision. C++ checks the identity and stops at the attempt. |

### Comparison output

The launcher opens the supplied regular file once, read-only, and passes the descriptor as stdin to the isolated C++ peer. Bubblewrap provides the executable, its runtime libraries and `/dev/null`, a read-only root and a private network namespace. The state, ledger and validation images live in memory. The peer reuses the production notification migration, cooldown and validation-cache codecs. It carries the computed final state forward across invocations and never reseeds from the next Rust expectation. [State adapter](parity/full/shadow_store.cpp) · [Launcher](parity/full/shadow.py)

The public output is one line. A match exits 0 with the number of cycles. A behavioral divergence exits 1 with the first differing path. Incomplete evidence exits 2, and invalid input or a peer failure exits 3. Replay compares the summary (including events), then the three sidecars and effect identities. Within an object, it walks the sorted union of keys. Paths use zero-based array indexes and safe field names. For a dynamic key such as a generation digest or receipt, `@N` denotes its zero-based rank among those sorted keys. An attempted effect includes a fixed refusal reason. Values, raw helper diagnostics and private traces are excluded from the result.

```text
match cycles=24
mismatch /cycles/0/rust/sidecars/state/hosts/vps/nextDueMs
mismatch /cycles/0/calls/4/request effect-denied
incomplete /cycles short-window
```

### Natural-cycle acceptance

The host dependency is a separately authorized Pi producer with access to the running Rust worker's typed boundaries. A state directory copy or journal export alone leaves the gate pending. With an attested capture, check that `rustRevision` identifies the deployed Rust code and that the operator can account for all 24 consecutive natural invocations. A synthetic record can validate the software's gate logic only.

Run `python3 -B cpp/parity/full/replay.py shadow-accept PRIVATE_RECORD.json` offline. The acceptance result requires exactly 24 completed comparisons over one continuous in-memory state. Count every enrolled invocation, including any observed lock contention. Report the provenance and the number of busy/idle invocations with the result. Preserve an interrupted window or a divergence for investigation. Never manufacture a replacement cycle or submit a probe to complete the window. A new window needs a new one-shot capture. Cutover remains a separate owner decision.

## One-shot capture and export on the Pi

The capture boundary is the **Rust controller worker**. A producer needs access to the values already crossing its `Clock`, `ControllerStatePort` and `RuntimePort` during an ordinary invocation of `controller::run_cycle`. The process status, journal and final database files alone cannot reconstruct those values. The final Rust summary is the oracle. Generating that summary by running C++ would invalidate the comparison.

1. At a consistent boundary before the first enrolled invocation, read just the three leaves below the Rust watchdog state root, `~/.local/state/codex-remote-watchdog/`. Capture `state.json` as `state`, `notification-cooldowns.json` as `ledger`, and `validation.json` as `validation`. Preserve the complete JSON object, including additive fields. Encode an absent leaf as JSON null. Record a read error as an incomplete capture. A racing snapshot, a failed state save or a gap between the previous final snapshot and the next initial snapshot also makes the window incomplete.
2. Enroll the next 24 **consecutive natural invocations**. Record the deployed Rust source revision once and each worker's clock samples and actual admission outcome. Snapshot under the existing cycle's exclusion, including the final readback before another writer can enter. For a busy lock, retain that invocation and prove the three sidecars at its boundary are consistent. An unverifiable concurrent change invalidates the window. A recorder must observe the lock result without acquiring, forcing or removing the watchdog's real lock.
3. At the controller runtime boundary capture each ordered helper, network and fixed-operation request and its return, including failed calls. A worker's internal SSH, HTTP, RPC and filesystem traffic is below this boundary. For example, a remote `cycle` produces one `HelperRun`, even when that helper inspected a gateway internally. Take the result once, from the original call. Retain repeats as separate frames. Include the return of `run_cycle`, the ordered events, all three final sidecars and the ordered identities of attempted effects, even on a timeout, denial or failed delivery. Preserve the controller's original observation truncation flags. Exporter truncation loses evidence and invalidates the capture.
4. Apply the following admission and redaction rules **inside the trusted producer boundary**, before any bytes go to an export file, console, journal or repository. Capture at typed boundaries, with the normal Rust field vocabulary for the pinned revision. The producer needs no credential-store handles or ambient environment dump.
   - Copy the closed target, verb, profile and validated arguments. Hash helper stdin in memory and discard it. Preserve the distinction between absent stdin and an empty byte string. Store only the sanitized request identity for an effect, plus its closed completion metadata. Digest its outcome after projecting it to safe fields. This includes notification and decision calls, attempted or successful credential publication, updates and service operations. Raw **Usage/admin headers and export/import access envelopes contain bearer tokens and must never be committed**. Exclude authorization, API keys, cookies, URLs with credentials or private query parameters, notification topics, prompts, log tails, auth files, refresh/access tokens and original effect bodies in both directions.
   - For a passive helper frame inspect **both decoded byte streams**. Verify their verb-specific wire shape, free-text members and any preamble/trailing diagnostics locally. Check safe response headers and body separately for a network read. Hex is a reversible byte encoding. A key-name blacklist or a search over the encoded file cannot establish that its decoded strings are safe. Admit exact bytes only if every part is approved for the export audience. On unknown or unreviewable content, withhold the window. Dropping stderr, removing fields, trimming a newline or inventing a safe response changes the input.
   - Review dynamic keys and values in the three sidecars, helper output, and event fields for actual account/user/environment identifiers, machine names, private paths and identifying hashes. Use invented aliases and paths throughout **synthetic** fixtures. For private natural records keep only already-safe pseudonyms and opaque generation witnesses whose equality, lengths and roles retain the observed semantics. If the captured bytes require rewriting for release, that derivative can serve as a synthetic/redacted test with its own offline Rust oracle. It cannot establish equality for the original bytes. Keep natural records private and commit only synthetic fixtures.
   - Check byte/count caps as data arrives, before allocation or hex expansion. Check the final serialized sizes, exact record shape and one-to-one correspondence between effect requests and the attempt list. Any oversize, unsupported or missing item stops the export. Never use a digest as a substitute for a required passive observation.
5. Deliver one bounded JSON file to the offline reviewer through an approved private transfer. Only the three sidecars and the call/decision/clock frames described here belong in it. Remove private staging data when the review finishes. The producer disarms after the window or the first capture failure. It observes invocations the Pi was already going to run. It schedules no cycle, retry, notification, service restart or inference. A timer or service would turn this bounded export into ongoing collection of sensitive runtime data.

## Linux ARM64 verification

At implementation commit `5a99352`, the offline replay build succeeded. The positive comparisons matched all 42 synthetic cycles. The one-field negative control exited 1 at `/cycles/0/rust/sidecars/state/hosts/vps/nextDueMs`. The five independent effect attempts all exited 1 with `effect-denied`, including the notification and decision requests with their respective typed-payload digests. The refusal suite also forced a Rust-only effect, an unrecorded C++ effect, a changed identity, a missing initial cache, misordered and leftover calls, extra clock samples, malformed frames, size limits and a private key in a mismatch path.

The four legacy contracts and their missing-input control passed. The ten committed shadow files passed the local Draft 2020-12 schema check and regeneration against the locked Rust oracle. `git diff --check` passed and all 26 changed paths were within the assigned directories and report.

The pinned fleet Release build used Clang 21.1.8, GNU ld 2.46, CMake 4.5.1, Ninja 1.13.2 and the checksum-verified Jammy ARM64 sysroot. All 36 Release CTests passed with the documented CTest entry point. An extra outer Bubblewrap run prevented the existing confinement tests from creating their own namespaces. The ordinary full suite ran with its repository-provided fixture peers and isolation.

On the 24-cycle match and the denied decision control, `strace -ff -e trace=%file,%network,%process` showed zero network calls, child processes or filesystem mutations in the C++ peer after `execve("/shadow", …)`. Its only write-capable open was `/dev/null` for controller diagnostics. The verdict traveled over stdout. This evidence covers the synthetic consumer and leaves natural Pi capture and fleet acceptance pending.
