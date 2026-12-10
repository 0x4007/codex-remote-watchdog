# Repository history and release source

- On 2026-12-10 the former `0x4007/codex-remote-watchdog` repository (full history through commit `70f99db`) was renamed to `0x4007/codex-remote-watchdog-private` and archived. The archived private repository is the read-only historical record.
- This public repository was initialized from the `70f99db` tree as a single commit `355e74a` ("Initial public release of codex-remote-watchdog"); its Git history is unrelated to the archived history.
- Existing checkouts of the old history keep `origin` pointed at the archived private repository. They are not release sources.
- Release builds must come from a fresh clone of this public repository on `main`; the native release recipe in `README.md` applies unchanged.
- GitHub refuses private-to-public issue transfer. Twenty-two open issues remain in the archived private repository; owner-action issues `#58` and `#61` were recreated here as `#2` and `#1` with a link back.
