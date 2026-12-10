# Codex Remote Watchdog

## No paid inference probes

Owner decision, 2026-09-18: this watchdog must never submit live paid inference
requests for health checks, testing, smoke checks, or acceptance validation.
This applies to every monitored host, including the VPS and Mac, and especially
to recurring timer or clock-driven runs (currently every five minutes).

Use local process/service state, socket or non-generative HTTP reachability,
supported read-only APIs, existing activity records, and offline fixtures.
Do not submit prompts, create turns, replay requests, or invoke model generation
to prove health. Do not add a paid fallback when a passive probe is inconclusive;
report the uncertainty. Observing already-authorized user turns is permitted,
but do not create, resume, or retry them as a test.

Preserve this restriction in implementation, delegated assignments, tests, and
deployment checks. Do not claim passive reachability proves successful inference.

## Repair escalation is the one allowed inference (owner clarifications, 2026-09-23 and 2026-10-02)

Paid inference stays forbidden for health checks, routine probe cycles, tests, smoke checks, and acceptance validation. It is allowed for exactly one thing: the repair escalation, which fires only when a monitored host still needs help after the watchdog's own mechanical repairs. The rule above was about probes and tests, not about repairs, and it keeps its original scope.

The escalation is the shipped typed router, never a tool-calling agent. The owner clarified on 2026-10-02 that using Jev for intelligent decision making is much better than using an LLM for tool calling, so this path hands a model no tools and no procedure: three of the four reasons the controller can record map to one helper verb by rule in `native/src/router.rs`, and only the genuinely open reason (`relay=errored`) is sent to the pinned System One decision model through OpenRouter's decisions endpoint as a typed choice with per-option probabilities. The model returns a selection and a confidence and nothing else; code alone performs the resulting verb. Below 0.6 confidence the cycle defers rather than acting on a guess, and a condition with no automated verb is published to the configured notification topic for a person.

A routed restart is performed only with the proven stale-credential evidence the restart rule below requires: without it, the choice is deferred like an unroutable one, naming the missing fact, and no restart verb is spawned.

The whole escalation is rate-limited by `REPAIR_AGENT_COOLDOWN_MS`, and every attempt consumes that window -- applied, failed and deferred alike -- so a failed or deferred escalation is never retried, and the open case is never re-asked of the model, on the next cycle. A routine healthy cycle must never submit inference. A test must never submit inference.

## Daemon restart is allowed on one proven condition (owner direction, 2026-09-23)

The watchdog restarted nothing by default, and that stays true: there is no
restart for version skew, a missing catalog, an update transition, or an
ordinary probe failure. One condition earns a restart. When the probe proves
that a running daemon started before the primary credential store was last
written, that daemon is holding a pre-repair credential in memory and will
keep retrying a superseded refresh token until it reloads or restarts. This
is the 2026-09-23 Mac outage.

Detection is `credentialIsStale` over the daemon start time and the credential
mtime; unknown timestamps are never stale, so an unprovable case cannot
restart anything. The repair goes through the host's own launcher --
`systemctl --user restart codex-remote-daemon.service` on Linux, and on
the Mac the idle-gated `codex remote-control stop` followed by
`launchctl kickstart gui/501/com.openai.codex-remote-daemon` -- behind the
helper's idle gate (an active session is never stopped) and a cooldown,
and it must verify a real read-only round trip afterwards. That path
never reads, copies, or writes credential material.

## The repair surface is code and a fixed verb table; no agent, no shell (owner direction, 2026-09-23; router, 2026-09-29)

The watchdog launches no repair agent, so there is no shell to give one. The only repair surface is the verb table in `native/src/verb.rs`, and the only caller is the controller: the typed decision router returns a selection from the repair vocabulary, and code performs that verb through the host's helper as an argv array under that verb's own permission set. Every operation takes a validated host enum (`vps` or `mac`), and the table is exhaustive over the verb union, so an operation outside it cannot be composed or spawned. Do not add a shell tool, a free-form command parameter, or a host value outside that enum: the fixed vocabulary is what lets the escalation run unattended without widening a host's grants, and it is why a model can never reach a host.

`config-ensure` is the single exception that touches a host's configuration. It may only ADD the two absent gateway-catalog keys (`model_catalog_url`, `features.api_key_model_discovery`), it must never remove or rewrite an existing key -- an explicit `= false` is the operator's setting and is preserved exactly as written -- it must back the file up beside itself, and a host that is already correct must report `changed: []` without a write, without a backup, and with its bytes and mtime untouched. Keep that contract: it is the difference between closing the documented catalog gap and becoming an unbounded config editor.

## Keep the Pi's own Codex manual; supervise the monitored hosts (owner direction, 2026-09-23)

The Pi's Codex is updated by hand so the change can be watched: never add an
automatic updater for this host, and never let the supervisor act on the Pi's
own version. The VPS and the Mac are the supervised pair. Land only STABLE
releases (a pre-release title must never drive an update), keep the hourly
cooldown, and keep the restart behind the helper's idle gate so a host with an
active session is reported rather than disturbed.

## A permission change is verified by forcing the path it gates (owner direction, 2026-09-30)

A grant is not verified by observing that an ordinary cycle still works. A healthy cycle
exercises reads, so it says nothing about whether a write still lands or whether a newly
added need is actually satisfiable under the unit. Three changes in one session silently
did nothing for exactly this reason, and each was caught only by forcing the narrow path
and reading the result back.

The rule for this repository:

- For every change to a grant, a verb need, or a unit permission, force the narrowest
  path it gates and read back the outcome. Do not accept a clean routine cycle as
  evidence, and do not accept a hand-run of the controller, because a hand-run usually
  passes wider flags than the unit and so cannot reveal a missing grant.
- Check the unit's `ExecStart` against the code, not against your memory of it. A need
  that no grant satisfies fails only when that verb runs, and a `catch` around the call
  turns the denial into a silent absence. `native/tests/platform_grants.rs` covers the
  grants the controller and its helpers depend on; extend it rather than re-checking by
  hand.
- A verification wrapped in `catch` that reports nothing is indistinguishable from a
  feature that works. If a field must always be present, that is worth a test.
- Before calling a guard protective, run a negative control that removes it and confirm
  the test fails. A control that fails to apply - a replace that matched nothing, a
  widened grant in the wrong list position - looks exactly like a test that works, so
  assert the anchor matched before editing.

This applies to runtime permission changes and to the supervision of the monitored
hosts. It does not authorize any inference: the rules above on paid probes and the one
allowed repair escalation are unchanged.