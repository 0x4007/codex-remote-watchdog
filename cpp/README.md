# C++ port, Phase 0

This build exposes the account registry as a C++20 static library. The
controller, helper, native ops and platform canary programs each print
`phase0 unresolved` to stderr and exit 78. The sole successful invocation is
`--version`, which prints `watchdog-cpp phase0`. The live watchdog uses Rust.

## Build and test

From the repository root on Linux ARM64, run

```sh
cmake -S cpp --preset linux-arm64-debug
cmake --build cpp/build/linux-arm64-debug --parallel 2
ctest --test-dir cpp/build/linux-arm64-debug --output-on-failure
cmake --install cpp/build/linux-arm64-debug --prefix cpp/build/phase0-stage
```

The stage contains the four programs in `bin/`. On Apple silicon, use the
`macos-arm64-debug` preset and its corresponding build directory. Both
platforms also have a `-release` preset. Tests are enabled by default and use
vendored doctest and synthetic data under the build directory.

## Account discovery

Call `watchdog::accounts::AccountRegistry::discover(home, state_root)`. For a
consumer using the registry at startup, adding `~/.codex-<id>/auth.json` plus
a restart is sufficient. Accounts can be added on one host without a code
change or a fleet-wide release.

| Direct child of the supplied home | Profile ID |
| --- | --- |
| `.codex` | `primary` |
| `.codex-pavlovcik` | `pavlovcik` |
| `.codex-ubiquity` | `ubiquity` |
| `.codex-team` | `team` |

IDs match `[a-z0-9][a-z0-9_-]*`. Roots and account and marker directories
must be owned by the effective user, with group and other write bits clear.
The caller supplies trusted root ancestry. Discovery checks directory and file
metadata without following account or marker symlinks or opening auth files.
A missing `auth.json` is ignored. A regular file qualifies. When both
`.codex` and `.codex-primary` qualify, the canonical `.codex` wins and the
duplicate receives a typed diagnostic.

The result contains profiles sorted by ID and diagnostics sorted by path and
kind. Each profile has its config home, auth path and the native socket path
`<config_home>/app-server-control/app-server-control.sock`.

| Regular marker file | Effect on subsequent discovery |
| --- | --- |
| `<state-root>/retired-accounts/<id>` | One marker retires the account from checks and alerts. Its files and historical state stay in place. |
| `<state-root>/silent-accounts/<id>` | The account remains available for checks with `silent=true`. |

Retirement takes precedence. Missing marker directories require no setup.
An unreadable or malformed marker produces a diagnostic. Unknown retirement
withholds the affected profile, and unknown silence sets `silent=true`.
The test fixture marks `pavlovcik` silent using the same per-account marker.
