# Offline controller cycle comparison

The live Rust controller and the Phase 5 C++ controller agreed on five successive host-health cycles, including the alert decision, successful-delivery cooldown and recovery. They disagreed on a healthy active gateway. Both reported overall health as `ok`, but only Rust emitted the gateway decision and persisted its unit state.

| Verified source | Commit |
| --- | --- |
| Admitted C++ base on `cpp-port` | `0062fc1c1b8c9f0db6f5f314318452078f8ae06b` |
| Rust library from `main` | `992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1` |
| Tested replay implementation | `33958e9acac931a3fc872776b894d7db9daa1f85` |

## Run on Linux ARM64

Run from the repository root with the Rust reference Git object and the locked Cargo crates available locally. To prepare a fresh checkout and cache, use the following commands. The two revisions have identical native Cargo manifests and lockfiles.

```sh
git fetch --no-tags origin 992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1
export CARGO_HOME="$PWD/cpp/build/parity-full/cargo-home"
cargo fetch --locked --manifest-path native/Cargo.toml --target aarch64-unknown-linux-gnu
```

With the cache populated, the build and all four comparisons run offline.

```sh
cpp/parity/full/build.sh && python3 -B cpp/parity/full/replay.py verify
```

The standalone CMake project links one test executable to `watchdog_controller`. The build script materializes the pinned Rust library, its Cargo manifest and lockfile, and the integration test in an ignored build directory. It builds only that test with `cargo test --test parity_oracle --no-run --locked --offline --jobs 2`. Both builds use at most two parallel jobs. The verification runner used Ubuntu 26.04.1 AArch64, GCC 15.2.0, Rust 1.100.1, CMake 4.5.1, Ninja 1.13.2 and Bubblewrap 0.11.1. [Build script](parity/full/build.sh)

Each individual comparison returns its actual verdict. Exit 0 means match, 1 means mismatch, 2 means incomplete and 3 means invalid input, adapter failure or a failed suite assertion.

```sh
python3 -B cpp/parity/full/replay.py compare host-health
python3 -B cpp/parity/full/replay.py compare missing-observation
python3 -B cpp/parity/full/replay.py compare gateway-active
python3 -B cpp/parity/full/replay.py compare negative-control
```

## Observations and ports

A version-1 sequence contains 1–12 cycles with strictly increasing injected times from `1800000000000` through `1800100000000` ms. Each cycle maps a fixed operation to at most one reply. The order of calls comes from the controller. Each fixture file is limited to 8 KiB, each cycle to 32 recorded calls, each persisted JSON file to 32 KiB and each private trace to 1 MiB. Each adapter invocation has a 15-second deadline.

| Requested operation | Fixture reply |
| --- | --- |
| Stable release check | `release: stable` supplies a synthetic 302 with a stable release tag in its Location header |
| Remote helper cycle | `vps-cycle` and `mac-cycle` accept `healthy`, `gateway-active`, `unreachable` or `timeout` |
| Pi CLI version read | `cli-version: stable` supplies the synthetic version output |
| Pi helper inspect | `pi-inspect: empty` supplies an explicit empty profile list |
| Notification delivery attempt | `notify: accepted` records the controller's entire typed request and returns a synthetic HTTP 200 |

For `healthy`, both production parsers receive the same synthetic cycle envelope with a connected relay and an explicitly inapplicable gateway. `gateway-active` substitutes a reachable listener, HTTP health 200 and unit state `active`. The transport error and deadline variants represent observed failures. An absent reply means the observation is missing. A missing required fact inside a named helper template makes the input incomplete at admission. [Wire fixtures](tests/fixtures/parity/wire.json)

Each adapter calls its production `controller::run_cycle` with a fixture clock, a fresh private file state store and a recording runtime. The store persists across steps within one sequence. The runtime consumes each supplied reply once, denies a missing reply and marks the cycle incomplete. Unused replies also mark it incomplete. The adapter retains that cycle's actual result and stops. An unsupported port or verb fails the adapter even when the controller handles the denial. [Rust adapter](../native/tests/parity_oracle.rs) · [C++ adapter](parity/full/replay.cpp)

The runner starts two fixed test programs in separate Bubblewrap namespaces. Each receives the OS library tree, a private `/dev`, its test executable and a disposable working directory under `cpp/build/parity-full`. The network namespace and environment are isolated. Only the recording runtime receives the controllers' requests. A syscall audit followed each successful `execve("/oracle", …)` and its threads using the PIDs in the tracer's namespace. Across eight adapter launches and four Rust test threads it observed zero network syscalls and zero child process launches.

```sh
audit_dir=$(mktemp -d "$PWD/cpp/build/parity-full/audit.XXXXXX")
strace -ff --decode-pids=pidns -e trace=%file,%network,%process -o "$audit_dir/syscalls" \
  python3 -B cpp/parity/full/replay.py verify
```

## What gets compared

The comparator checks every typed call in order, including helper target, verb and deadline and notification issue key, title, priority, message and ordered tags. It compares every summary field and every ordered event with its host, result, detail and fields. After each cycle it reads the full JSON objects actually written to `state.json`, `notification-cooldowns.json` and `validation.json`. An absent sidecar has a distinct null representation.

JSON object member order and whitespace are immaterial. Array order, field presence, JSON value types and every injected timestamp participate in the comparison. A difference counts one unequal scalar or type, or one missing subtree at an object key or array index. Public output contains fixed labels and counts. The runner discards peer stdout and stderr and removes the private traces after comparison. [Comparator](parity/full/replay.py)

## ARM64 results

Counts in each pair are Rust / C++. The suite verified four comparison contracts and one missing-input control.

| Case | Raw verdict | Cycles executed | Events | Recorded calls | Differing JSON paths |
| --- | --- | ---: | ---: | ---: | ---: |
| Host health | Match | 5 / 5 | 32 / 32 | 22 / 22 | 0 |
| Missing Pi inspect | Incomplete | 1 / 1 | 6 / 6 | 5 / 5 | 0 |
| Active VPS gateway | Mismatch | 1 / 1 | 7 / 6 | 5 / 5 | 2 |
| Decision negative control | Mismatch | 5 / 5 | 32 / 30 | 22 / 21 | 91 |

The VPS moved from healthy through three unreachable probes to healthy again. The persisted consecutive failure counts were 0, 1, 2, 3 and 0. At the first failure each engine emitted `pending`. At the second it requested one delivery and recorded `unobservable:vps` at `1800000600000`. At the third it emitted `cooldown` and retained that timestamp. Both cleared the counters on recovery. [Host-health sequence](tests/fixtures/parity/host-health.json)

With the Pi inspection reply withheld, both controllers still returned `ok`. Both recorders flagged the missing read and stopped before the second scheduled step. The additional input control removes the promised probe report from the wire template and checks for an explicit incomplete input. [Missing-observation sequence](tests/fixtures/parity/missing-observation.json)

The decision negative control checks that the second failed VPS observation and its synthetic delivery receipt are present, then changes that observation to healthy on the C++ side and removes the unused reply. It reruns the real controller from fresh state. The C++ run made zero delivery requests and wrote zero delivery receipts. The comparator detected differences in ordered calls, events, summary counters, host state and ledger. All ten cycle executions completed.

## Open live Rust differences

The active-gateway comparison reproduces the exact gap on the admitted C++ base. Live Rust emits one additional VPS `gateway-ensure` event with result `running`, action `none` and `activeState=active`. It also writes `hosts.vps.gatewayUnitState=active`. Both controllers make the same five read calls. The suite checks the exact two differences after reporting the raw mismatch. [Active-gateway sequence](tests/fixtures/parity/gateway-active.json)

The frozen C++ gateway paths implement outage alerts and stale-definition reload. Live Rust also requires the `gateway-ensure` and `gateway-restart` helper capabilities, counts unhealthy gateway cycles, persists one-hour ensure and six-hour restart reservations, and verifies a pending start on a subsequent health observation. Its VPS helper uses a successful health response when wrapped listener discovery reports absence. The added controller, helper and broker behavior belongs to the separate gateway port. [Rust gateway recovery](https://github.com/0x4007/codex-remote-watchdog/commit/a7ea9d8793c06b0852a5403f4613573ea3696653) · [Rust VPS health observation](https://github.com/0x4007/codex-remote-watchdog/commit/d2baa7f68f4a9e30b6f506750cb24b897115c89b)

Live Rust runs proactive refresh before sharing and can hand over a failed credential owner using validated same-account observations and generation evidence. The frozen C++ controller runs sharing first. The v1 corpus uses empty profile lists. Credential handover, gateway repair effects, helper and broker execution, and fleet shadow acceptance remain unverified by this comparison. [Rust credential handover](https://github.com/0x4007/codex-remote-watchdog/commit/b5dfe41b856bb59f02bc34d2b5cb9b08da644007)
