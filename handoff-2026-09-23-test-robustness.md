# Handoff: watchdog robustness test suite (goal for the next session)

Written 2026-09-23 on the VPS after the Mac outage. Read the report first: `README.md`, "Research report: credential-rotation divergence and the 2026-09-23 Mac outage". It is self-contained; this file adds the goal, the constraints, and the working agreement.

## Goal (paste-ready)

Extend `0x4007/codex-remote-watchdog` (canonical Pi clone at /home/pi/repos/0x4007/codex-remote-watchdog) with a comprehensive offline test suite — full unit coverage of every credential-sync decision branch (`planProfile`, alias and cache source selection, CAS preconditions, adopt gating, usage classification), a deterministic seeded multi-host credential-chain simulation with refresh-token rotation, offline hosts, and race conditions, and regression fixtures built from the 2026-09-23 Mac outage (three-generation split, access-valid-but-refresh-dead copies, conflict-blocked repair) — and make the minimal watchdog logic changes those tests justify so an invalid or missing destination is always repaired or explicitly surfaced as an actionable operator conflict instead of stalling silently, with all tests offline using no real credentials, no network, no live-host writes, and no paid inference, runnable in one documented command under the Pi's safepi limits, iterating until the credential-sync subsystem is fully robust and reliable and committing progress on main.

## Context the next session needs

- Incident: 2026-09-23; the credential-sync safety rule ("2 valid same-account generations" conflict) blocked repair of an invalid destination while a rotation fork existed; the watchdog behaved exactly as coded and stayed blind to dead refresh tokens. Operator resolution and full evidence: the README report; live state was converged onto generation `cb81b44e…` for `primary` on all three hosts.
- The repository is canonical only at `/home/pi/repos/0x4007/codex-remote-watchdog` on the Pi (`0x4007/codex-remote-watchdog`, private). The Mac clone is a read copy. `/home/pi/ops/codex-remote-watchdog` is a symlink to the canonical clone.
- Existing suite: `watchdog/gateway_test.ts` (49 tests, fixtures only). Preserve its style: pure or dependency-injected decision functions in `watchdog/protocol.ts`, in-memory effects, no real SSH/launchctl/lsof/daemon/network/credential use, no inference anywhere (repo `AGENTS.md`, "No paid inference probes").
- Run command that works today: `cd /home/pi/repos/0x4007/codex-remote-watchdog && /usr/local/bin/safepi /home/pi/.deno/bin/deno test --allow-env=HOME,WS_NO_BUFFER_UTIL,WS_NO_UTF_8_VALIDATE` (the `WS_NO_*` values are needed because the `ws` import reads them; a bare `deno test` dies at import). Add a `deno.json` task or documented command as part of this goal.
- Coverage boundary verified 2026-09-23: zero tests for `planProfile`, `sameAccountAliases`, `promoteBytes`, `validateCredentialBytes`, `inspectProfileAt`; the conflict/defer/needs_login/alias/cache/durability/push branches are untested.

## Working agreement

- Tests and simulations are offline and deterministic: injectable clock, in-memory hosts, fixture credentials (syntactically valid, fake), no live-host writes, no daemon interaction, no inference, no network. Model the server side (usage endpoint, refresh endpoint, rotation behavior) behind an injectable seam so refresh-death scenarios are simulated, never probed live.
- Preserve every safety behavior by default; change logic only where a failing test demands it, and record each semantic change in `DECISIONS.md` (including how the change keeps CAS, atomic `0600`, pinned accounts, no mtime winner, no token merging, intact concurrent logins, and no daemon restarts).
- Run Deno through `safepi` on the Pi under the existing limits (see `systemd/`); no memory-limit workarounds.
- Commit style on `main`: `test:` / `fix:` / `docs:` / `feat:` with the repository identity `0x4007 <gpg@pavlovcik.com>`; push to origin.
- For formal acceptance capture, follow `~/.codex/agents/test-evidence.md` where the host supports it; otherwise record the exact command and its result in the commit body.

## Acceptance checklist

- [ ] One documented command runs the whole suite green from a clean checkout under safepi limits.
- [ ] Unit tests cover every `planProfile` action kind and branch, alias/cache/durability source selection, CAS precondition failure, the adopt change-evidence gate, and the usage classification table (200 / 401 / redirect / 403 / 429 / network / unexpected-200).
- [ ] The multi-host simulation reproduces the 2026-09-23 fork from fixtures and asserts the fixed behavior: an invalid destination is repaired (or escalated visibly) even while two valid generations exist elsewhere; no silent stall; no spin; cycles idempotent.
- [ ] Simulation scenario families: single-host rotation; adoption-triggered rotation; stale predecessors that are still access-valid; offline/asleep hosts; concurrent refreshes; CAS races; three-way splits.
- [ ] Regression tests pin the incident data (the three generation sha256 values and the cycle-log lines) as fixtures.
- [ ] Suite is fast and bounded (a few seconds on the Pi under safepi).

## Explicitly out of scope / do not

- Do not restart, stop, or signal any daemon; do not write to live hosts; do not register or pair clients; do not submit prompts or model turns anywhere, including in tests.
- Do not remove the conflict (concurrent-login) protection. The incident's minimal direction: an invalid or missing destination should be repairable from a validated same-account source even while the profile carries a conflict on valid copies, and any need for operator resolution must be explicit and visible. Record the settled policy in `DECISIONS.md`.
- Do not weaken safepi limits, the no-inference rule, or the credential-handling guarantees.
