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

IDs match `[a-z0-9][a-z0-9._-]{0,31}`. Roots and account and marker directories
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

The registry checks retirement before inspecting the account directory. All
returned profiles have `retired=false`. Missing marker directories require no setup.
An unreadable or malformed marker produces a diagnostic. Unknown retirement
withholds the affected profile, and unknown silence sets `silent=true`.
The test fixture marks `pavlovcik` silent using the same per-account marker.

## Fixture parity

The test build includes `watchdog-parity`. Give it two offline fixture
adapters and one synthetic input. Each adapter receives the fixture path as a
single argument and writes one JSON value to stdout. For example, this
compares two copies of the checked-in fixture from the repository root.

```sh
cpp/build/linux-arm64-debug/parity/skeleton/watchdog-parity \
  --fixture cpp/parity/skeleton/fixture.json \
  --rust-command /bin/cat --cpp-command /bin/cat
```

The harness compares object keys in sorted order and preserves array order,
JSON types and numeric precision. It removes only `timestamp`, `elapsed_ms`,
`pid`, `run_id` and `hostname` at any nesting level. Both adapters must exit
successfully. Exit 0 means the normalized outputs match. Exit 1 prints the
first differing JSON path and both fixture values. Exit 2 reports a command
or input error. Each command has a five-second deadline and a 1 MiB limit
on each output stream. The harness accepts up to 128 levels of JSON nesting.

## Phase 1 foundation

Link `watchdog_core` for host, verb, protocol and runtime contracts,
`watchdog_state` for schema-1 persistence, notifications and repair routing,
and `watchdog_io` for bounded processes, Unix WebSocket RPC and SSH argv.
The same build commands run the Phase 0 and foundation fixtures offline.
The public interfaces and Rust test mapping are in the
[foundation reference](include/watchdog/README.md) and [Phase 1 report](PHASE1.md).
