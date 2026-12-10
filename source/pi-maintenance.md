# Raspberry Pi Maintenance

Load before any Pi/pi@pi.local work, including SSH hops, shell, sync, Git, systemd, packages, browsers, and resource maintenance. Remote instructions are not auto-discovered by SSH: this synced reference is preflight for a Mac/VPS caller. A direct pi session receives /home/pi/.codex/AGENTS.md, which points here. When reachable, also read /home/pi/ops/README.md for live ownership, validation, and recovery. agents/host-operations.md owns onward Mac access.

## Keep the Pi online

Check free -h before heavy work. Avoid browsers, dev servers, build watchers, full suites, package installs, broad parallel scans, and memory spikes unless necessary. Bound reads/searches and stop task-created long-running maintenance processes under AGENTS.md's process-identity/settlement rules. Do not weaken memory limits or bypass wrappers to make a command pass; diagnose first.

## Dotfile sync

/Users/nv/repos/0x4007/codex-remote-watchdog/source/sync-dotfiles.sh is the sole coordinator. Preserve its Mac/Pi/VPS snapshots before writes, durable last-successful baseline comparison, and one guarded generation published to all three hosts.

Managed paths: .profile, .bashrc, .bash/.functions, .bash/.keys, .codex/AGENTS.md, and .codex/agents/. Since 2026-09-16, exclude Codex auth.json and named subscription profiles from coordinator/receiver snapshots, merges, and publication; the watchdog below is their sole file-sync writer.

/usr/local/sbin/sync-dotfiles receivers accept only coordinator-resolved payloads with generation, manifest, and destination precondition hashes. Never choose a winner by mtime. Timer calls without payload are harmless no-ops, not new generations. Select one-host changes or identical changes once; merge independent text edits against baseline; log overlapping conflicts without publishing them. The optional provider resolver stays disabled without the deliberate Mac state marker, and never handles keys/credentials.

Stage candidates, validate startup files before promotion, back up under /home/pi/ops/backups/sync-dotfiles/aggregate/, and roll back failed promotion. On Pi, keep .bash_profile, .bash_login, .bashrc.local, and .bash.d retired; startup is .profile -> .bashrc. On Mac, Codex may recreate /Users/nv/.bash_profile: preserve its installer block and keep it a thin loader of /Users/nv/.profile.

## Codex Remote watchdog and credential sync

The Pi-owned codex-remote-watchdog checks VPS Remote every five minutes and Mac Remote hourly, gracefully skipping offline/sleeping hosts. It synchronizes working subscription credentials on divergence and is the sole file-sync writer for .codex/auth.json and .codex-pavlovcik.

Prove connection to the actual Codex server using handshakes/read-only protocol responses. Never run inference or start model turns in watchdog/acceptance probes. Preserve active sessions and account identity. Copy complete login files atomically with mode 0600 and hash preconditions; never text-merge credentials, send them to a model, or substitute another account. Keep divergent valid generations as conflicts; distinct concurrent login changes need explicit resolution. Keep a private validated repair cache while Mac sleeps.

Keep scheduled file sync separate from application restarts. The watchdog never restarts shared daemons. Apply agents/host-operations.md's restart safeguards; when restart is authorized, use an independent service manager and verify Remote reports connected, not merely a process or active one-shot unit.

## Git and memory protection

Keep safepi outermost for normal Git, Deno, and Bun commands. Interactive Git:

    alias git='safepi git' -> /usr/local/bin/safepi -> ~/.local/bin/git -> memcap for heavy subcommands -> real Git

Preserve normal systemd-scope limits: MemoryHigh=320M, MemoryMax=380M, CPUQuota=90%, IOWeight=100, TasksMax=256, nice=10. The Git helper further caps clone, fetch, pull, submodule, gc, repack, pack-objects, index-pack, and fsck near 150 MB by default. Do not remove /etc/profile.d/safepi.sh aliases or bypass /usr/local/bin/safepi in helpers without explicit approval.

Spell the shared declaration function git {, not git() {: the existing alias rewrites the latter during Bash parsing and prevents full loading. Pi's interactive alias intentionally shadows the shared function to retain protection.

## Shell performance

Keep NVM lazy: source nvm.sh only on first explicit nvm use. Use a concrete default such as v22.19.0, not 22, avoiding login version scans/sorts. Resolve node/npm through that concrete version path before NVM loads. Keep prefix and globalconfig out of .npmrc. Preserve the dpkg-divert of /etc/profile.d/bash_completion.sh; basic Readline filename completion remains. Recorded expectations: about 0.05s median interactive login, about one second for first nvm use; eager completion previously added about 60 ms.

## Verify relevant maintenance

Use the existing relevant checks with agents/test-evidence.md for test capture:

    sudo systemctl start sync-dotfiles.service
    /home/pi/.bash/test-startup-recursion.sh
    /home/pi/.bash/test-sync-dotfiles-validation.sh
    systemctl status sync-dotfiles.service --no-pager -l

Verify a fresh interactive login has no syntax errors, git is an alias, nvm is a function, Node/npm resolve through the intended version, and Git/Deno/Bun still use safepi. A payload-free service run remains a no-op, not proof of publication.
