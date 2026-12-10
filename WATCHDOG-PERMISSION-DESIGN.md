# Watchdog permission design

Updated 2026-09-30 from upstream `acc4dfa`. The original GPT Pro job was replaced and answered, as recorded in `DECISIONS.md`. This document describes the implementation, not a claim of completed least-privilege confinement. Historical runtime observations below were not rerun by this patch.

**Status: partial hardening only.** Direct Deno grants and selected VPS filesystem write hardening, including pool repair exist. End-to-end descendant confinement, protected target-side dispatch, restricted SSH entry, and Mac isolation remain unimplemented/unverified. A green offline suite does not close those gaps.

## 1. The target permission model

`watchdog/verb_grants.ts` is the single source: `VERB_NEEDS` maps each of the 16 verbs to its needs, `permissionsFor(verb)` turns that into Deno flags, and `assertVerbGrant` refuses at spawn time. `assertVerbGrant` runs before the spawn it gates (controller.ts:345), not after. The helper reports its verbs; the controller compares them against `REQUIRED_VERBS` in `missingVerbs`. Both are test-seam exports rather than public API, which is a deliberate shape: the warning is exercised through them, so their names appearing only under the export block is expected.

Two needs were removed rather than added, which is the direction that matters:

- **`chatgpt` left `cycle`.** `cycle` reads the local pool and probes through the loopback socket; the upstream credential proof is `validate`'s job. A grant describing what the *system* can do is over-broad; one describing what the *code path* does is correct.
- **`codexCredentialsWrite` accepts a profile directory, not `.codex`.** The helper writes `.codex-pavlovcik` or `.codex-ubiquity`. A grant naming the whole `.codex` home was wider than any write performed.

The general rule, applied to every row: a verb is granted a need only if removing it makes that verb fail. `cycle` without `chatgpt` still works (verified live); `probe` without pool read still works because it never read the pool.

## 2. Composition rules

The controller builds argv from per-verb permissions plus host-derived scopes, and three properties keep a union from silently widening:

- **Each scope is built by one function and deduplicated.** `new Set(...)` on read, write and run scopes, so a path reachable from two sources is named once and no scope grows by accumulation.
- **No scope is emitted with an empty list**, because Deno reads a bare `--allow-read=` or `--allow-write=` as a grant of the whole filesystem rather than a no-op. Net, run, write and read are all guarded now. The read guard cannot fire: `readPaths` is built with four unconditional entries before any conditional scope, so it is never empty. That guard documents the invariant rather than closing a hole, and a negative control that removed it left the tests passing, so the tests are not regression protection for it. Recorded here because the earlier draft of this document called it the weakest point in the composition, which the negative control disproved.
- **The assertion runs before spawn, not after.** `runHelper` checks the direct Deno flags before wrapping/spawning. `allverbs_test.ts` composes every verb on both hosts and checks all declared needs. `minimal_test.ts` removes the actual interpreter or SSH permission and requires a named rejection. Executable membership uses exact comma-separated entries, not prefix/substring matches; `runner_map_test.ts` rejects lookalike binary paths and pins complete runner sets. This checks necessary grants, not OS isolation or the full semantics of every path.


The residual risk is that the table and the helper's actual behaviour drift apart. That is why the helper reports its verbs and the cycle warns on mismatch.

## 3. Descendants and operating-system enforcement

Deno flags restrict the helper's own operations. They do not restrict descendants launched through `--allow-run`. This applies to Codex, SSH, service managers and interpreters; it is not an interpreter-only issue. Fixed arguments reduce accidental misuse but do not make writable helper code a security boundary.

The current VPS wrapper selects `inspect`, `probe`, `cycle`, `validate`, `validate-all`, `export`, `logs`, and `gateway-pool-repair`, using `systemd-run --user --wait --pipe --collect`, `PrivateUsers=yes`, `ProtectSystem=strict`, `ProtectHome=read-only`, and writable paths derived from the direct Deno grant. It propagates startup failure and never retries unwrapped. These properties are **filesystem write hardening**, not a complete boundary: reads, network, same-UID process access and sockets to a user service manager remain relevant escape channels. Read-only mounts do not prevent communicating over Unix sockets. PrivateUsers does not itself supply a read or egress allowlist. Lack of a separate `/home` mount does not establish that filesystem namespacing is impossible; user-service namespace support must be checked on the host.

The Mac and mutating verbs other than VPS `gateway-pool-repair` retain their unwrapped behavior. The VPS repair wrapper is preserved, but upstream report-mode success and a .data canary write do not prove mutating repair acceptance or complete confinement. This patch does not disable working repair as a substitute for implementing its boundary.

Runner composition now separates `codexBinary`, `interpreter`, and `ssh` capabilities. `scriptRoot` grants reads only. `gateway-pool` has no runner; `gateway-reload` has only the Mac service tools where applicable; `gateway-pool-repair` keeps Deno and SSH, without incidental Codex execution. `runner_map_test.ts` pins exact sets on both hosts rather than a count of exposed verbs.

### Remaining implementation, not merely deployment

1. Build a target-side trusted dispatcher with a closed verb/host schema, fixed executable argv, bounded stdin and no evaluation of `SSH_ORIGINAL_COMMAND`. Protect dispatcher, policy, helper/module graph and release selector from worker writes. The current user-writable checkout is not a trusted policy root.
2. Separate worker computation from privileged service actions. A narrow broker must validate specific restart/reload/credential operations, preserve idle gates and cooldowns, and never expose a general shell, launcher or writable policy. Direct launchctl/systemd control can launch a new process outside a worker sandbox.
3. Implement descendant-enforced read/write/network and process/IPC rules on Linux. Hide unrelated user-manager, SSH-agent and container sockets; retain only explicitly required Codex/gateway IPC. Preserve KV CAS and profile repair writes while keeping executable code and `.data/current` immutable to workers. A writable KV directory must not also control trusted executable selection.
4. Implement and validate a Mac-specific backend or explicitly report unsupported confinement. Linux systemd is unavailable there; a guessed Seatbelt profile is not an accepted replacement.
5. Cover both the controller and `repair-agent/lib/index.js`, including Pi execution and remote pool-repair paths. SSH starts a separate remote process and may invoke a remote login shell; a local sandbox does not travel across SSH.

### Deployment/acceptance gates after that code exists

- Obtain approval for dedicated restricted SSH credentials/forced commands and security-sensitive host configuration; retain separate manual administration access.
- Verify target prerequisites and deployed immutable hashes, then test real attempted descendant reads/writes/egress/manager-spawns with both positive and negative controls. A worker that fails to start is a failed test, never a successful denial.
- Force each repair path using controlled fixtures, including the pool script's SSH branch and manager actions, before enabling it on live state. Preserve backups, idle gates and existing pool repair. Do not create paid inference probes.
- `ossandbox_test.ts` is an explicit opt-in write-hardening integration test (`deno task test:os-sandbox`, which explicitly enables `WATCHDOG_TEST_SYSTEMD=1` and grants only systemd-run plus the actual Deno executable). Offline tests report it as ignored; it cannot certify full confinement. The test requires a successfully executing grandchild, an allowed-write canary, an outside-write denial, and a matching unconfined control.
- `scripts/verify-grants.ts` tests actual direct allowed read and denied read/write against temporary fixtures, requiring exit zero and exact structured evidence. It does not test subprocess confinement.

## 4. The write surface

Four verbs write credential state: `adopt`, `import`, `config-ensure`, and `gateway-pool-repair`. The safer shape is narrower paths and a recorded precondition, not a broader grant.

- Every writer names a **profile directory**, never the whole home.
- A credential write should be preceded by a backup, and the repair verb should be the only holder of `scriptWrite`. A test pins that.
- The publish path is a separate concern and is now also constrained: the notifier refuses the public fallback topic rather than broadcasting host names and fault reasons.

## 5. Backups and reversibility

A pool repair mutates live auth state, so the guarantee should be that the prior state is recoverable before anything upstream is touched.

**The guarantee holds except when the backup itself fails, and that case is silent.** `promoteBytes` copies the destination to `<state>/backups/<profile>-<timestamp>.json` at 0600 before the write, so in the ordinary path the prior generation is recoverable. But its own catch says `backup = null; // backup failure must not block a validated repair`, so a promotion whose backup could not be written proceeds anyway. Both production callers branch only on `code === "promoted"` and never read `result.backup`, so the failure is carried in the result and acted on by nobody: `controller.ts` adopts on `promoted`, and the helper reports `ok: result.code === "promoted"`. Measured, by placing a file where the backups directory must go: the promotion returns `promoted` with `backup: null`, the destination is replaced, and the prior bytes exist nowhere afterwards. `watchdog/backup_test.ts` pins both the ordinary path and this one, and a negative control that makes a failed backup block the repair fails those tests rather than passing them.

Whether that is the right trade is a judgement rather than a defect, and the code comment states the intent: a repair that cannot back up is still a repair, and refusing it would leave a dead pool dead. What is worth recording is that the ordinary path and the unbacked path are indistinguishable from outside unless the caller reads `backup`, and today neither caller does. The current shape keeps backups under the state directory and the repair is driven by a stale-generation signal rather than a dead account, so the repair is a credential promotion that a later cycle can repeat. What is *not* guaranteed and should be stated plainly: an upstream refresh can rotate a shared refresh token, and no local backup undoes that. A local backup is not a rollback for upstream effects.

## 6. The git checkout the controller executes from

The unit sets `WorkingDirectory` to the live checkout and runs `controller.ts` from it, so the running code is whatever is checked out, and the helper is an *installed* file. Those two can disagree.

The mitigation now in place is `deno task deploy-host check|deploy`. `check` is read-only and compares each host's installed hashes against the repository; `deploy` copies and re-verifies. The file set is discovered from the helper's own imports, so adding an import cannot leave a host with a helper that cannot start. The earlier draft copied before comparing, which made the check unable to fail; splitting the verbs fixed that, and it was proven by injecting drift and seeing exit 1.

The unaddressed part, now measured rather than asserted. Nothing stops a checkout from changing under a running cycle, and the exposure is small but not zero: a cycle runs about 7.1 s (33 samples, `durationMs` from the journal) on a 5-minute timer, so the controller is executing for **2.38% of wall clock**, against 86 commits in 7 days on this checkout. The consequence is narrower than the sentence above sounds, and the reason is worth stating because it is what makes this a low-priority item rather than a live defect.

A running Deno keeps the module graph it compiled at startup, so a change made *during* a cycle does not affect that cycle at all, and the next cycle picks up the new code whole. Measured on the Pi: a statically imported value was mutated on disk one second into a two-second run, and the process still reported the old value both before and after a sleep. The qualifier is that only static imports behave this way, and a **dynamic** `await import(...)` reads the file at call time: the same mutation through a dynamic import reported the new value. So the property that makes the watchdog drift-safe is that it imports statically, and the controller and the helper both do, with no dynamic import anywhere in their non-test code. The one dynamic import in this repository is in `scripts/probe-socket.ts`, which reaches for `./protocol.ts` or `../watchdog/protocol.ts`, and it belongs to the gateway script the pool repair runs rather than to the watchdog.

What remains genuinely unaddressed is a torn read at startup, which needs the file to change inside the window where Deno reads and compiles it, and a change landing between two cycles, where a cycle is internally consistent but is not the revision the operator believes is running. The `rev=` stamp on every log line is what makes the second case visible rather than silent. Running the controller from a release directory, as the gateway does, would close both; that stays out of scope and should be its own task, but it is now a documented low-priority hardening item rather than an unnamed risk.

## 7. The single most important thing I was getting wrong

**I was verifying the read path and calling it confirmation of the whole system.**

I added a capability warning, ran one clean cycle, saw no warning, and reported success. A clean cycle only exercises reads — it proved nothing about whether the write path still worked under the hardening I had just applied. When I forced the conditional write by emptying the validation cache, the write was revealed to be wrapped in `.catch(() => {})`, so a permission failure would have been **silent**, and the only symptom would have been validations quietly never caching. I would have shipped that and considered it verified.

The corrective habit: for every permission change, force the *narrowest* path it gates and read back the result, rather than observing that the ordinary path still passes.

## Appendix: the runtime facts, recorded so a future prompt need not look them up

Date: 2026-09-30 UTC. Every value below was read from the host it describes, and each names the check that produced it. They are here because the GPT Pro submission that stalled was blocked on a research connector invoked to find exactly these values, and a prompt that states its own runtime facts gives a model no gap to look up and so no reason to call a tool.

| Host | Role | OS | Deno |
| --- | --- | --- | --- |
| Pi (`pi@pi.local`) | watchdog host, owns the timer | Debian 12 bookworm, kernel 6.12.47+rpt-rpi-v8 | 2.9.2 |
| VPS (`codex@ssh.vps.pavlovcik.com`) | monitored | Arch Linux ARM, aarch64 | 2.9.7 |
| Mac (`nv@m1.local`) | monitored, reachable only through the VPS | macOS 26.6.1, Apple Silicon | 2.9.7 |

Read with `deno --version`, `uname -sr`, and `/etc/os-release`, on each host.
**The Deno binary each host runs, which the code resolves from its own configuration.** The table above records versions; these are the paths the watchdog actually invokes, and they are in `protocol.ts`'s `HOSTS` rather than only here, so a moved install shows up as a code change rather than a documentation drift.

- Pi, the watchdog host: `/home/pi/.local/bin/deno`, reached through `safepi` because the service runs unprivileged.
- VPS: `/usr/local/bin/deno`.
- Mac: `/Users/nv/.deno/bin/deno`.

`watchdog/appendix_test.ts` pins these, along with every supervised `sshTarget`, so this table and `HOSTS` cannot disagree. It deliberately does not assert the OS, kernel and version columns, because those describe remote hosts and a test that failed on a routine host upgrade would be reporting a stale document rather than a broken one. Those columns were read from each host on 2026-09-30 and the check is recorded in `DECISIONS.md`.

User namespaces were previously reported available on the Pi; see the dated historical record in `DECISIONS.md`. That observation alone neither establishes deployed isolation nor validates the VPS or Mac. Section 3 is the current boundary assessment.

## Which verbs are safe to invoke by hand, measured after I broke a host by guessing (2026-09-30)

I ran `recover` against the VPS as a liveness probe and it removed a stale control socket without successfully restarting the daemon. That host went from fifty-seven consecutive `status=ok` to `daemon_down`, and the design had nothing to say about which operations are safe to invoke outside a cycle. The gap was mine to close.

Capability declarations are not a complete behavioral classification: `update` installs through a child, while a source read does not imply mutation. Do not infer liveness safety from a nonempty run scope or absence of a write flag alone.

Use `inspect` or the existing cycle for ordinary observation. `gateway-pool` reads pool health; it does not repair it. Credential validation contacts upstream and controller-side caching can change state, so it is not an arbitrary harmless probe. `adopt`, `import`, `config-ensure`, `update`, `recover`, `restart-daemon`, `gateway-reload` and `gateway-pool-repair` are purposeful state-changing operations, never substitute liveness checks. Existing no-paid-inference and idle/cooldown rules remain unchanged.
