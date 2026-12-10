# Codex Remote Watchdog (Pi-owned)

The Pi runs a native Rust controller that monitors the VPS and Mac through fixed native helpers. Immutable releases contain the controller, helper, verifier, resource launcher, platform policies and pinned gateway bridge. The repository no longer contains the retired TypeScript runtime, Deno tasks, legacy deployment operators or repair-agent bundle.

## Runtime and ownership

The systemd user timer admits one cycle every five minutes. The controller keeps the existing independent host cadence, durable state and overlap guard. It uses bounded SSH and read-only Unix WebSocket JSON-RPC for relay, account, catalog and session metadata; passive reachability never proves successful inference.

Each native Codex host owns its separately authorized refresh chain. The watchdog preserves the fixed host-local policy, validated access-only envelope exception, identity and CAS checks, idle gates, helper grants and cooldowns. Automatic credential-mtime restarts remain disabled. Existing credentials, caches, backups, sessions and external installed tools are outside source cleanup.

One host at a time owns an account's refresh-token chain. If that owner's refresh is refused or does not advance while another host holds a valid same-account credential, the working host becomes the owner and every failed destination is repaired with an access-only leaf under the same CAS and identity checks. Unknown ownership and different accounts are never reassigned.

Health checks, tests and acceptance never submit inference. The fixed typed repair router is the sole authorized inference path after mechanical repair fails: Ubiquity AI gateway `POST https://ai.ubq.fi/v1/decisions`, pinned model `~liquid/d1-ultra-latest` (currently resolving to `liquid/d1.3-ultra-20261130`), `UOS_AI_TOKEN` only, a 25-second deadline, 256 KiB response budget, 0.60 confidence threshold and one-hour attempt cooldown. Safe provider-failure alerts identify the actual durable attempt; duplicate delivery of that attempt is suppressed. See [AGENTS.md](AGENTS.md) and [native operations](native/ops/README.md).

## Files

| Path                                                                               | Purpose                                                                                                                               |
| ---------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `native/`                                                                          | Rust controller, helper, broker, transport, state, notification and release-verification code with native tests and platform policies |
| `native/ops/gateway-repair-bridge.mjs`                                             | Pinned gateway repair adapter; its dynamic TypeScript imports belong to the separately selected `ai.ubq.fi` release                   |
| `scripts/native-build-linux`                                                       | Prepared offline macOS-to-Linux ARM64 build producer; never compile on the Pi                                                         |
| `scripts/native-package`                                                           | Packages an already built stage with source/tree, ABI, toolchain and file-hash provenance                                             |
| `scripts/native-install`                                                           | Fixed Pi/Mac/VPS native publisher, verifier, selector and rollback operator                                                           |
| `scripts/repair-model-eval`                                                        | Offline-by-default labelled benchmark for the open repair decision; `--live` is explicit and never used by tests or health probes      |
| `native/tests/fixtures/repair-decision-cases.json`                                 | 72 labelled repair cases: fixed-rule controls plus open model cases with order, wording and irrelevant-detail variants                    |
| `scripts/native-select`, `scripts/native-rollback`, `scripts/native-verify-grants` | Thin wrappers over an independently verified ops binary                                                                               |
| `scripts/native-cycle`                                                             | No-argument Pi resource-scope launcher inside `safepi`                                                                                |
| `systemd/`                                                                         | Native cycle/timer templates and definition-reload wiring                                                                             |
| `source/sync-dotfiles*.sh`, `launchd/`                                             | Active independent Bash dotfile coordinator, receivers and Mac launch agents                                                          |
| `tests/`                                                                           | Native installer and Bash coordinator fixtures                                                                                        |
| `verification/`                                                                    | Frozen synthetic JSON contract cases and their provenance; Rust tests consume `baseline.json` directly                                |
| `DECISIONS.md`                                                                     | Dated ownership, security, runtime and delivery decisions                                                                             |

## Native release and operator path

Releases live at `<home>/.local/lib/codex-remote-watchdog/releases/<full-sha>/<target>/`. SSH selects the pinned release helper directly. Publication consumes an already built schema-2 bundle; it does not compile, download dependencies, copy flat TypeScript modules, change credentials/state or run services.

```bash
scripts/native-install verify pi <source-sha> <policy-sha256>
scripts/native-install verify mac <source-sha> <policy-sha256>
scripts/native-install verify vps <source-sha> <policy-sha256>
scripts/native-install publish pi <source-sha> <policy-sha256> <expected-current|-> <bundle-parent>/<source-sha>/linux-arm64
scripts/native-install publish mac <source-sha> <policy-sha256> <expected-current|-> <bundle-parent>/<source-sha>/macos-arm64
scripts/native-install publish vps <source-sha> <policy-sha256> <expected-current|-> <bundle-parent>/<source-sha>/linux-arm64
```

The fixed destinations are Pi `$HOME`, Mac `nv@m1.local:/Users/nv`, and VPS `codex@ssh.vps.pavlovcik.com:/home/codex`. Each uses an independently verified `<home>/.local/lib/codex-remote-watchdog/tools/watchdog-native-ops`. Verification binds source/tree/lock/policy hashes, actual ABI, required executables and the bridge. `.delivery.lock`, expected-current CAS and atomic `current`/`previous` updates serialize selection. See [native operations](native/ops/README.md) for build, package, verification and rollback commands.

Later native rollback re-verifies the previous immutable release. A first native selection without `previous` still reports the distinct historical rollback case; source retirement does not delete any preserved installed legacy files. The reviewed predecessor `8674131d07b492506b7dc9a3d3ec6e4af6a7ad30` preserves the retired source and operators in Git.

## Pi service and resource policy

The checked-in service runs `/usr/local/bin/safepi /home/pi/.local/lib/codex-remote-watchdog/current/native-cycle` through the existing `pipefail` and journal-output wrapper. `native-cycle` resolves its own installed release once and runs that release's controller. It creates the existing sibling resource scope with `MemoryHigh=96M`, `MemoryMax=160M`, `MemorySwapMax=64M`, `CPUQuota=25%`, `TasksMax=64`, `RuntimeMaxSec=240s` and `TimeoutStopSec=30s`, then reads back scope properties. The service's environment file, resource policy and host hardening remain in place; native engine confinement and finite broker grants enforce the existing operation boundary.

Unit files are linked from the checkout. `codex-remote-watchdog-reload.path` watches `systemd/` and its oneshot runs `systemctl --user daemon-reload`; re-parsing definitions alone does not restart a cycle. Actual template installation, drop-in reconciliation and selector activation belong to the separately authorized delivery operation. Read effective unit and payload-scope properties on the Pi before claiming enforcement.

## Offline checks

Select checks from changed paths. Installer fixtures use fabricated homes and SSH transport; they do not activate the service or prove production delivery.

```bash
bash -n scripts/native-install
python3 -m unittest discover -s tests -p 'native_install_test.py' -v
python3 -m unittest discover -s tests -p 'repair_model_eval_test.py' -v
./scripts/repair-model-eval
node --test native/ops/gateway-repair-bridge.test.mjs
git diff --check
```

Rust checks use the prepared pinned toolchain, locked offline dependencies and matching platform. `native/tests/helper_baseline.rs` embeds the unchanged frozen JSON corpus; [verification provenance](verification/README.md) describes its limits. Platform canaries and live target/resource/selector checks remain separately selected acceptance work. Do not run inference as a check. `scripts/repair-model-eval --live` is the sole explicit evaluation path; it is never part of a test or health probe.

## Active Bash synchronization

`source/sync-dotfiles.sh` and its coordinator, watch and receiver scripts remain active and independent of native watchdog publication. The Mac launch agents and Pi/VPS wake wrappers continue using that shell graph. Source retirement does not change synchronized paths, credentials, snapshots or installed receivers.

## Historical evidence

`WATCHDOG-PERMISSION-DESIGN.md` and `handoff-2026-09-23-test-robustness.md` also remain historical legacy records; current native policy is documented in `AGENTS.md` and `native/ARCHITECTURE.md`. The following dated research records describe the legacy implementation and its incidents. Their commands and source paths are historical evidence, not current operator instructions. The complete pre-retirement README, TypeScript runtime, fixtures and manual tools remain recoverable from Git at `8674131d07b492506b7dc9a3d3ec6e4af6a7ad30`; earlier dated decisions remain in `DECISIONS.md`.

### Research report: 0.156.0 stopped loading the gateway catalog (2026-09-22)

**Symptom.** After the Codex CLI updated to 0.156.0 the model picker no longer
listed the gateway's models — `deepseek-flash` disappeared — and that model fell
back to a 272_000-token window instead of the gateway's 1_048_576.

**Cause: the client, not the gateway.** The gateway served the catalog
correctly throughout. `GET /v1/models?client_version=0.156.0` returned 17 models
including `deepseek-flash` (`display_name` "DeepSeek Flash", `visibility`
"list", `priority` 1, `context_window` 1048576). 0.156.0 changed when a custom
provider's catalog is fetched at all:

- `supports_api_key_models()` became
  `model_catalog_url.is_some() || (is_openai() && base_url.is_none())`; in
  0.155.1 it was simply `is_openai()`.
- `has_provider_api_key()` was added: true when the provider declares `env_key`
  or `experimental_bearer_token`.
- `refresh_available_models()` now returns early — before any HTTP request and
  before reading the cache — when the provider uses API-key auth, has no command
  auth, and either does not support API-key models or has
  `features.api_key_model_discovery` disabled.

The `uos` provider declares `env_key = "UOS_AI_TOKEN"` and, before this fix, no
`model_catalog_url`, so it took that early return on every start: no request to
the gateway and a bundled-only catalog. The window error follows from the same
cause — an unknown slug gets the `model_info_from_slug()` fallback (272_000 at
95%, a 258_400 budget), and a configured `model_context_window` is clamped to
that fallback's maximum.

**Evidence.**

- A/B on identical state: the 0.155.1 binary rendered 17 models including
  `deepseek-flash`; the 0.156.0 binary rendered the bundled 9 and no DeepSeek.
- Behind a logging proxy with an isolated `CODEX_HOME`, 0.155.1 issued
  `GET /v1/models?client_version=0.155.1`; 0.156.0 issued **zero** requests.
- `codex debug models --bundled` is byte-identical between the two versions, so
  the bundled set never changed: the refresh path did.
- The two opt-in facts are independent requirements. `model_catalog_url` alone
  still rendered 9 models; adding `features.api_key_model_discovery` rendered
  17 with `deepseek-flash` at `context_window` 1048576.
- Live on this watchdog's own VPS leg, the running daemon (started before the
  config fix) advertises 5 models with no `deepseek-flash` while `config.toml`
  already carries both keys — which is exactly the `catalog_missing_model`
  report, and it clears once that daemon restarts on the new configuration.

**Fix — two keys in each host's `~/.codex/config.toml`:**

```toml
[model_providers.uos]
model_catalog_url = "http://127.0.0.1:7999/v1/models"

[features]
api_key_model_discovery = true
```

The client appends `client_version` itself, so the gateway stays the single
owner of catalog contents; no local catalog snapshot is needed or wanted.

**Watchdog consequences.**

- The catalog check above was added, because none of the existing checks could
  see this failure: the gateway listener, the daemon handshake, the credentials,
  and the version report were all healthy.
- `socketPresent()` now follows a symlinked control socket. Codex 0.156.0 keeps
  the socket in a private per-run directory under `/tmp` and symlinks it into
  `CODEX_HOME`; the previous `lstat`-only check (the link itself is not a socket)
  reported the VPS daemon as `daemon_down` on every cycle from the 20:56 daemon
  start until this fix, even though the daemon was healthy and answering.
- The daemon must be restarted (by its own managed update path, never by this
  watchdog) before a host picks up a changed provider or feature key: the
  app-server builds its models manager and feature enablement at startup.

**A client-side window override also hides the gateway's real number.** Both
hosts pinned the window globally in `~/.codex/config.toml`:

```toml
model_context_window = 1000000
model_auto_compact_token_limit = 900000
```

A root-level `model_context_window` beats the catalog entry, so even with the
catalog loading correctly `deepseek-flash` ran at 1_000_000 (95% = 950_000)
instead of the gateway's 1_048_576 (95% = 996_147), and the recorded rollout
window stayed at the client's number. The two lines were removed on both hosts
on 2026-09-22 with dated `/tmp` snapshots, because the gateway now advertises
every window the client needs; the catalog is the single source of truth. The
lines were originally a deliberate gpt-5.6 budget (a verified 918_450-token
request against a 916k acceptance edge), and that protection is gone for those
slugs: they now follow the catalog at 1_050_000 with the model-managed 95%
compaction point.

**The catalog RPC must run before `thread/list`.** On the VPS, `thread/list`
measured 10_086 ms against a 12_000 ms RPC deadline, and in one run it exceeded
the deadline; the `model/list` queued behind it then also timed out and the
probe reported `catalog=unknown` — a false "cannot tell" for a daemon that was
healthy and only five models stale. A fresh session answered `model/list` in
8-12 ms. The helper now reads the catalog immediately after `initialized`.

**Live verification of the fix (2026-09-22, both legs probed through the Pi).**

- Mac leg: `status=ok`, `gateway=ok`, `catalog=ok`, `configuredModelPresent=true`,
  `modelCount=7`, `catalogUrl=true`, `catalogDiscoveryFlag=true` — the Mac runs
  the fixed configuration and its daemon now advertises the gateway catalog.
- VPS leg: `status=ok`, `gateway=ok`,
  `catalog=catalog_missing_model`, `modelCount=5`, `configuredModelPresent=false`
  — the expected regression shape while the 20:56 daemon still runs the
  pre-fix configuration. It clears when that daemon restarts through its own
  managed update path; nothing in this repository restarts it.
- Scheduled cycle on the Pi (18:35 local): the new fields appear
  (`catalog=catalog_missing_model catalogModels=5 catalogModelPresent=false
catalogUrl=true catalogDiscoveryFlag=true`) with the `action=catalog-report`
  line, and the VPS leg no longer reports `daemon_down` after the symlink fix.
- Expected after the VPS daemon restarts on the corrected configuration: the
  same cycle flips to `catalog=ok` with `catalogModelPresent=true`, and the
  client-visible catalog becomes 17 models (`codex debug models`) with
  `deepseek-flash` at `context_window` 1_048_576. The Mac leg already reads
  `catalog=ok` with `modelCount=7` from its daemon. A session that starts after
  the restart records the gateway window at 95% (996_147), not 258_400.

### Research report: credential-rotation divergence and the 2026-09-23 Mac outage

**Symptom.** The Mac's Codex Remote answered protocol handshakes but reported `remoteControl.status = errored` from its 2026-09-22 20:11 EDT daemon start until 2026-09-23 07:06Z — nearly seven hours offline — while the watchdog itself ran cleanly: cycles every five minutes, exit 0, VPS relay `connected`, Mac handshake `ok`. The owner saw the Mac "still not online" and read the situation as the watchdog failing to do its job. The watchdog was not dead; it was deadlocked by its own safety policy against a data condition none of its guards could classify.

**What the cycles actually said.** Every cycle logged `watchdog profile=primary action=conflict reason=2 valid same-account generations; intact concurrent logins kept`; the line family (first `pavlovcik`, later `primary`) appears 358 times since 2026-09-20. The Mac leg logged `relay=errored` beside `status=ok`. The Mac daemon's stderr shows a refresh loop of 3,205 `Failed to refresh token: Your access token could not be refreshed. Please log out and sign in again.` lines between 2026-09-23T00:11:26Z and 07:06:42Z.

**Root cause: refresh-token rotation forked the credential chain.** Three complete-file generations of the same account (`78fed7bd0e91d696`) existed across the three hosts, and each carried a different refresh token (refresh-token sha256 prefixes `59b44b5a8f131f37` → `19527250f9429d18` → `5e080f4241fb3670`):

| Generation (sha256)                                                | Minted (store `last_refresh`) | Copies when the outage was diagnosed                            |
| ------------------------------------------------------------------ | ----------------------------- | --------------------------------------------------------------- |
| `7e532ff38dbe3f77a2e6c79365b51c7df1f59037f61be52d406dadeff2e61f3b` | 2026-09-12 21:16:41Z          | Mac `primary` only                                              |
| `df535df8943a6fafae3c6b9baf3ec648f01c25dccf9c74d4edb97bcc188a2914` | 2026-09-22 07:06:46Z          | VPS `primary`, VPS `pavlovcik`, Mac `pavlovcik`, Pi `pavlovcik` |
| `cb81b44ef172c7a5be9ea180e3aca07266716554a3044992ae714f3a9384089f` | 2026-09-22 21:20:18Z          | Pi `primary`                                                    |

The `cb81b44e…` generation did not come from a user login: the 2026-09-22 21:20:11Z scheduled cycle imported the `df535df…` copy to the Pi, and the Pi daemon's adoption refresh (~21:20:18Z) minted a successor generation and a new refresh token. The Mac's `7e532ff…` store then held a superseded, unrefreshable chain while its usage probe still had a valid access token, so nothing classified it as broken.

**Why the safeguards stood down.** Three correct rules combined into a stall: (1) `validateCredentialBytes` classifies a store by one bounded usage GET with its access token — a dead refresh token is invisible to it, and once rotation has superseded a chain the divergence persists as long as the old access token is accepted; (2) `planProfile` treats two same-account live generations that both validate `valid` as concurrent logins and returns a `conflict` action — deliberately, with operator resolution required; (3) that early return happens before the per-host repair loop, so the Mac's invalid copy was unrepairable while the fork existed. No path surfaced any of this beyond journald and `state.json`.

**Operator resolution performed 2026-09-23 (repeatable recipe).** Using only the watchdog's own helper operations, with no daemon restart and no inference: at 07:06:51Z the newest live generation (`cb81b44e…`) was exported on the Pi and imported on the Mac as `primary` (CAS `7e532ff…` → `cb81b44e…`, atomic `0600`; backup `/Users/nv/.local/state/codex-remote-watchdog/backups/primary-2026-09-23T07-06-51-951Z.json`), then `adopt` returned ok — the refresh loop stopped at its 3,205th failure (07:06:42Z) and `remoteControl.status` returned `connected`, re-verified by successive probes (07:07Z, 07:09Z, and later). At 07:08:28Z the same generation was imported on the VPS (`df535df…` → `cb81b44e…`; backup `/home/codex/.local/state/codex-remote-watchdog/backups/primary-2026-09-23T07-08-28-762Z.json`), intentionally without `adopt` so the connected daemon was left undisturbed. The 07:10Z cycle logged no conflict; all three live `primary` copies now match.

**Residual state.** All `pavlovcik` copies still hold the `df535df…` predecessor (usage-valid on its cached access token today, but of the same unrefreshable class), and the Mac `ubiquity` store is a plain 401 (`needs_login`, account `d02b2fce97b7cbfb`, untouched). The next refresh on any host can fork a chain again; this deadlock class is data-level, not a transient failure.

**Test coverage today, and its boundary.** From the repository root, `deno test --allow-env=HOME,WS_NO_BUFFER_UTIL,WS_NO_UTF_8_VALIDATE` (the two `WS_NO_*` opt-outs are required because the maintained `ws` import reads them) passes 49 fixture tests in ~250 ms — all inside the gateway probe, catalog check, version report, and stale-definition reload. The credential-sync decision surface (`planProfile`, `sameAccountAliases`, `promoteBytes`, `validateCredentialBytes`) has zero test coverage (grep-verified), and no deno task or README section documents the test command.

**Robustness requirements carried forward.** Never leave an invalid or missing destination unrepaired solely because another host holds a divergent valid generation; detect or explicitly escalate the access-valid/refresh-dead divergence class without a rotating refresh probe and without inference; keep every existing guarantee (CAS, atomic `0600` complete-file copies, pinned account selection, no mtime winner, no token merging, intact concurrent logins, no daemon restarts); make the whole suite offline, deterministic, and runnable in one documented command under the Pi's safepi limits. The concrete scenario matrix and the paste-ready goal live in `handoff-2026-09-23-test-robustness.md`.

**Follow-up (same day).** The coverage boundary described below was closed: `watchdog/authsync_test.ts` covers the credential-sync decision matrix, `watchdog/credchain_sim_test.ts` runs the seeded multi-host chain simulation, and both run through `deno task test` (see Tests). The fork-repair behavior this outage required is implemented and recorded in `DECISIONS.md`.
