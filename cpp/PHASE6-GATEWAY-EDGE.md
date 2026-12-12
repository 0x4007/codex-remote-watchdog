# Gateway recovery at the Rust/C++ cutover

| Source | Revision |
| --- | --- |
| Production Rust, fetched from `origin main` | `992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1` |
| C++ starting point | `abc63ded6ba023991237a4b234013664b2df244e` |

## Restart checklist

- [x] Read the project decisions and trace the pinned Rust cycle, helper, broker and admission paths. Record the decision table and identity exceptions.
- [x] Extend the scripted sequence and observe the comparison fail against the base controller.
- [x] Port the decisions and state writes. Rewrite the contrary tests and update the Phase 5 recovery note.
- [x] Check the focused tests, then the full Linux ARM64 Release CTest run, diagnostics and changed paths.

## Rust decision table

Apply the tables in order for each due remote host. No observation or no parsed gateway evaluation leaves that host's gateway state and pending verification alone. A missing or unrecognized status drops the evaluation. A missing or unparseable unsigned 16-bit `health` field gives an unreadable HTTP result. Once status and health are known, all five listener values (`ok`, `absent`, `unreachable`, `loopback_only`, `unknown`) use the same row. The generic alert also includes the actual listener value. [Controller, lines 301–349 and 485–934](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/controller/gateway_alert.rs#L301) · [Wire parser](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/controller/model.rs#L425)

| Evaluation status | HTTP 200 | Unreadable or missing HTTP status | Any numeric status other than 200 |
| --- | --- | --- | --- |
| `ok` | Healthy, verifies pending | Healthy without pending, wait if pending | Down |
| `unavailable`, `job_unknown` | Down | Down | Down |
| `unknown` | Inconclusive | Inconclusive | Down |
| `not_applicable` | Clear | Clear | Down |
| `auth_mismatch` | Authorization degraded | Authorization degraded | Down |
| `loopback_only`, `unsafe_plist`, `stale_definition` | Report outage | Report outage | Down |

The helper constructs these evaluations. On the VPS a reachable listener gives `ok` or `auth_mismatch`, an inconclusive listener gives `unknown`, and absence or unreachability gives `unavailable`. The VPS helper upgrades `unavailable` to `ok` on a 200 before the controller sees it. On the Mac a host, UID or provider mismatch returns `not_applicable` before health is read. Unknown applicability returns `unknown`. Reachable LAN, loopback-only and inconclusive binds have their own statuses. For absent or unreachable listeners, the helper checks the trusted plist and its arguments, then the loaded job, arguments and plist path. Those checks yield `unsafe_plist` or `job_unknown` on missing or mismatched evidence. A failed or non-running job with stale arguments gives `stale_definition`, otherwise the outage gives `unavailable`. A separate Mac definition-reload mechanism uses its own prerequisites. [Listener evaluation](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/gateway/listener.rs#L219) · [Host-specific reads](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/helper/gateway_ops.rs#L174)

| Classification | No pending ensure | Pending ensure result and detail |
| --- | --- | --- |
| Healthy | Reset streak and clear outage. Log `gateway-ensure` with `action=none`. Store the current unit as `active`, `inactive` or `unknown` and log `running`, `inactive` or `state-unknown` respectively. | Missing HTTP status logs `health-unknown` and preserves all evidence. HTTP 200 clears pending/detail and outage, zeroes the streak, stores `active`, and requests the started or recovered-before-verification failure alert. |
| Inconclusive | Reset and save a nonzero streak. Retain unit and outage. | Same, keep pending/detail. |
| Clear | Clear unit, streak, since, alerted, pending and detail. | Same, discard pending without delivery. |
| Authorization degraded | Zero streak, preserve unit and outage, save. | Consume pending, send the started or start-failed alert saying authorization still needs attention, zero streak and save. HTTP need not be 200. |
| Report outage | Establish outage and grace if new, preserve streak. Generic alert once due. | After establishing/saving the outage, process pending as still down or start failed and stop for this host. |
| Down | Establish outage and grace if new, saturating-increment the streak and save. Apply the repair table below. | Same outage tracking and increment. Process pending before selecting another helper, including during grace or a reservation. |

The healthy path writes `updatedMs`. With a prior outage or pending ensure it immediately saves the cleared outage with unit `active` and logs `recovered` if an outage existed. Without pending it then records the current parsed unit for the cycle's final save. Clear immediately saves when since, alerted, pending or a nonzero streak existed. Unit/detail alone do not trigger that intermediate save. Both reservation timestamps survive healthy and clear cycles. The separate gateway-authorization reporter can also produce its own alert. [Outage transitions](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/controller/gateway_alert.rs#L494) · [Cycle ordering and final save](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/controller/engine.rs#L520)

The repair table uses the **stored** unit learned from a healthy cycle or a helper reply. A down cycle's current unit, even if absent or changed, neither replaces it nor breaks the streak. Only literal `active` and `inactive` are recognized in stored/wire state. A raw `failed`, missing field or any other spelling parses as unknown. The real VPS helper converts systemd `failed` to `inactive` before reporting. [Rust unit parser and repair selection](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/controller/gateway_alert.rs#L255)

| Down, without pending | Selected helper |
| --- | --- |
| First outage observation, elapsed since outage under 300,000 ms on either host, or streak below two | None |
| Stored inactive, unknown or absent, streak ≥2, grace elapsed | Ensure if its own last attempt is absent or at least 3,600,000 ms old |
| Stored active, streak exactly two, grace elapsed | None |
| Stored active, streak ≥3, grace elapsed | Restart if its own last attempt is absent or at least 21,600,000 ms old |
| Selected verb's reservation still live | None. The other verb's reservation is independent. |

The controller records the timestamp and must successfully save it before dispatch. A failed reservation save logs `deferred` and ends this host's recovery decision. An earlier observation save failure alone does not veto a subsequent successful reservation save. The call has a fixed remote target, one argument-free helper verb, no stdin and a 120-second deadline. Advertised verbs affect only the `helper-capability=stale_helper` diagnostic for a present, incomplete list. An absent list produces no such diagnostic. [Controller dispatch](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/controller/gateway_alert.rs#L768) · [Capability diagnostic](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/controller/engine.rs#L277)

| Helper's fresh fixed read | Ensure | Restart |
| --- | --- | --- |
| Active | `running/none` | Issue fixed restart |
| Inactive (including VPS `failed`) | Issue fixed start | `not-active/none` |
| Unknown, including unreadable or absent job | `ok=false, result=state-unknown, action=none, activeState=unknown` | Same refusal |
| Pi | `not-eligible/none` | `not-eligible/none` |

The VPS helper uses the first trimmed output line of the successful fixed unit read. It accepts `active`, `activating` and `reloading` as active, `inactive` and `failed` as inactive. On the Mac a successful fixed job read must parse state and arguments. Rust classifies `running` as active and any other known job state as inactive. Missing, failed or timed-out reads give unknown. Following a successful command, the helper reads state up to five times, 200 ms apart, and requires active for `started` or `restarted`. Denials, command failures and an unsuccessful recheck give `start-failed` or `restart-failed`. [Helper state, ensure and restart](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/helper/gateway_ops.rs#L766)

The broker checks the operation grant and builds the argv. Linux reads `/usr/bin/systemctl show --property=ActiveState --value ai-ubq-fi.service` and uses `/usr/bin/sudo -n /usr/bin/systemctl` with `start` or `restart` and that same literal unit. macOS reads `/bin/launchctl print gui/501/com.ubiquity.ai.local`. Its effects are `kickstart` or `kickstart -k` on that exact job. Neither effect accepts a unit, command, path or URL. [Fixed specifications](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/platform/broker/fixed/gateway.rs#L53) · [Grant enforcement](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/platform/broker.rs#L632)

| Outcome | State and delivery |
| --- | --- |
| Ensure `started`, `start-failed`, `state-unknown` | Store the returned unit and pending result/detail, save and log. Defer delivery until a subsequent evaluation, as above. On continued outage send “still down” for `started`, otherwise “start failed”. Clear pending/detail even if delivery fails, set alerted to whether sent, save and log the delivery outcome. |
| Any other ensure result | Save the returned unit, log, and fall through to ordinary outage reporting. Keep the reservation. |
| Any restart reply or failure | Store returned unit. Immediately request a restart success/failure alert based on the helper's successful `ok=true` response. Record whether delivered, save, log the effect and stop. No pending restart verification. |
| Old helper cannot parse the verb | Exit 64, empty output, no service operation. Both controllers parse this as `helper-error/none/unknown`. Ensure has no pending result and falls through to generic reporting. Restart reports failure immediately. Both consume the reservation. |
| Generic outage | After grace, if the outage has no successful delivery flag, request the generic notification and record whether delivered. A successful receipt suppresses the same key for six hours. Absent ledger, failed delivery and cooldown have distinct journal results. |

The generic, ensure and restart issue keys are respectively `fault:<host>:gateway`, `fault:<host>:gateway-ensure` and `fault:<host>:gateway-restart`. A repair delivery can change the alerted flag independently of the generic delivery receipt. A true flag continues to suppress generic delivery after that receipt expires. An inconclusive gateway alone leaves the cycle's overall status `ok`. A down, report-outage or authorization-degraded result makes it `degraded`. [Effect parsing and alerts](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/controller/gateway_alert.rs#L365) · [Pre-recovery helper entry point](https://github.com/0x4007/codex-remote-watchdog/blob/26daf19a5d72d05005782624ce7bcd1ff74e9a1f/native/src/bin/run-helper.rs#L25)

## Attribution exceptions and existing input boundaries

- A cycle reply explicitly labeled for another host can supply Rust with outage or verification evidence. C++ discards that gateway evaluation at admission. An explicit `not_applicable` or `applicable=false` also disclaims the sampled gateway. Rust's down predicate would count a contradictory non-200 in such a reply. Its production helper returns before reading health when host, UID or provider applicability fails. C++ keeps the clear/no-dispatch path for this conflict. In both cases the controller lacks an attributable outage for the proposed service action.
- A Mac fixed-job read can yield a state and arguments from a missing or different plist path. Rust's recovery helper accepts that read, including an unfamiliar non-running state. C++ requires the fixed plist path and a recognized state on a complete read. On the VPS, Rust accepts a recognized first line even in truncated or contradictory multiline output. C++ requires a complete, unambiguous value. Unreadable fixed state results in `state-unknown` and zero service effects. The controller can still ask the helper to learn the state. [Helper evidence checks](src/helper/gateway_ops.cpp)
- C++ also validates the replied-to host, verb and coherent result/action/state tuple before learning from an effect, and bounds stored failure detail. Rust may retain raw result fields even from a malformed reply. For an old VPS helper reporting absent listener, `unavailable` and HTTP 200, C++'s existing controller parser applies the healthy fallback. Rust applies that correction in its VPS helper. These wire-input differences predate this change. [Cycle admission](src/controller/model.cpp) · [Effect admission](src/controller/gateway_alert.cpp)

## Scripted comparison on the base

Built `watchdog_controller` from the unmodified `abc63ded` production sources with the Linux ARM64 Release preset and saved the static library. Linked the extended test peer to that library and checked byte equality with the saved archive before running `compare.py BASE_PEER RUST_PEER sequence.json`. Both isolated processes completed all 26 cycles. The comparator returned **1**, with a JSON diff on 11 cycles. All original 14 cycles matched. The first difference was the zero streak at `unknown-vps-unit-outage-grace`. [Script](tests/gateway_parity/compare.py) · [Sequence](tests/gateway_parity/sequence.json)

| Synthetic cycle | Pinned Rust | C++ base |
| --- | --- | --- |
| `ensure-cannot-read-vps-unit` | Streak 2, reserved ensure, one unit read, zero service effects, pending `state-unknown` | Streak 0, no helper attempt or pending result, generic outage alert |
| `restart-active-mac-after-three-503s` | Streak 3 on loopback-only/503, reserved restart, job read → restart → job read, restart alert | Streak 0, no reservation, calls or alert |
| `older-vps-helper-refuses-unadvertised-ensure` | Stale-helper diagnostic, reserved ensure, exit 64, `helper-error`, zero fixed operations, generic alert | Stale-helper diagnostic, no attempt or new reservation. The earlier generic outage receipt also suppressed delivery here. |

The test-only commit `bbc6448` reproduces the base comparison directly via CTest. To check the simulated legacy reply, built the 17-verb Rust `run-helper` from a Git archive of `26daf19a` using its locked dependencies and a fresh Cargo target directory. Both `gateway-ensure` and `gateway-restart` returned 64 with zero bytes on stdout and stderr. The current C++ executable returned the same for `gateway-unknown`. Each ran with empty stdin in Bubblewrap with a private home, isolated network and read-only executable and libraries. A second run under `strace -ff -e trace=%process,%network` saw only `exit_group(64)` in those syscall classes after each helper's successful exec. The C++ parser returns typed `unsupported_verb` and the broker's `Supervisor::run_helper` maps a rejected parse to `invalid_request` before constructing a process. CTest `helper.gateway_unknown_verb` pins the executable's exit and both streams. [Helper entry point](src/apps/production/run-helper.cpp) · [Broker dispatch](src/broker/broker.cpp) · [Executable test](tests/gateway_parity/unknown_verb.py)

## Implementation and test coverage

The changed production functions are `gateway_down`, `gateway_repair` and `report_gateway_outage`. The helper, broker, typed operations, grants and release admission are unchanged. The controller tests run through `run_cycle` with a recording runtime. The scripted peers additionally call the real Rust/C++ helper logic for the supplied fixed reads and service responses. [Controller](src/controller/gateway_alert.cpp) · [Controller tests](tests/controller/gateway_recovery_test.cpp) · [C++ peer](tests/gateway_parity/cpp_peer.cpp) · [Rust peer](tests/gateway_parity/rust_peer.rs)

| Behavior | C++ function | Named evidence |
| --- | --- | --- |
| Healthy with any learned unit or expired reservation, no service call | `report_gateway_outage` healthy branch | `healthy_gateway_needs_nothing and runs only read operations`, `VPS legacy HTTP 200 with an absent listener stays read only` |
| Any attributable non-200 counts, even with a reachable listener or a degraded status. Unreadable health follows the status column. | `gateway_down`, `report_gateway_outage` | `an HTTP 503 qualifies a degraded gateway and an unreadable job refuses restart`, `Mac report-only gateway statuses without a failed HTTP response never dispatch service verbs`, `restart-active-mac-after-three-503s` |
| Use the cached active unit at three down cycles or inactive/unknown at two. Learn the new state from the attempted helper. | `gateway_repair`, `report_gateway_outage` | Rust's `unknown_unit_uses_ensure_to_learn_the_state` and its C++ namesake, `down cycles select the cached unit and learn a state change from the helper reply`, `ensure-cannot-read-vps-unit` |
| Unknown unit, failed VPS unit, inactive or active Mac job get the helper's fresh decision | `helper::unit_state`, `mac_job_state`, `run_gateway_service` | `gateway service dispatch refuses unknown, truncated, or mismatching state`, `gateway ensure starts a stopped VPS gateway and verifies the resulting unit state`, `gateway helpers keep Mac start and restart mutually exclusive` [Helper tests](tests/helper/gateway_ops_test.cpp) |
| Persist reservation before dispatch, including a helper refusal. Honor deployment grace and independent one-hour/six-hour windows inclusive at expiry. | `gateway_repair`, `report_gateway_outage`, `run_gateway_effect` | `gateway ensure and restart require a persisted reservation before dispatch`, `gateway ensure and restart observe the exact one-hour and six-hour reservation windows`, `deployment-grace`. Both peers reopen the state store inside each repair invocation and check the exact timestamp. |
| Missing or stale advertisements still permit a working helper or an exit-64 refusal. Capability diagnostics, reservation, events and alert keys survive the refusal. | `gateway_repair`, `run_gateway_effect`, `report_gateway_outage` | `unadvertised gateway ensure is attempted once even when the old helper refuses it`, `an old helper refusing restart consumes the six-hour reservation and alerts immediately`, `older-vps-helper-refuses-unadvertised-ensure` |
| Ensure verifies on subsequent evidence, explicit HTTP 200 verifies healthy, inconclusive health waits, and degraded or cleared evidence has its own outcome | `report_gateway_outage` pending, healthy, authorization and applicability branches | `gateway_start_reserves_after_grace_and_verifies_health_on_a_later_cycle`, `a degraded gateway verifies a pending ensure before selecting another service operation`, `verify-unknown-unit-ensure-failure`, `an inapplicable gateway cannot authorize an effect and cancels any pending verification` |
| Preserve attributable evidence, reject a wrong-host cycle and incoherent effect replies | `observe_host`, `report_gateway_outage`, `valid_gateway_reply` and `run_gateway_effect` | `absent and wrong-host gateway evidence cannot authorize or verify a repair`, `gateway recovery accepts only a consistent reply for the requested verb and host`, `gateway start failure details stay bounded through the next cycle` |
| Bounded generic and repair alerts, distinct six-hour delivery receipts, immediate restart outcome | `report_gateway_outage` and its `repair_alert` path | `controller.gateway_rust_parity` compares the full request, delivery ledger, ordered gateway events, pending fields, suppression count and per-host state on each cycle, including `deduplicate-start-failure-and-hold-six-hour-restart` |
| Closed service operations and host-specific target. Controller input cannot select a command, unit, argument or URL. | `HelperInvocation::parse`, `helper_call_from_json`, broker wire decoder and `Executor::fixed_spec` | `the helper call decoder admits only fixed gateway verbs and refuses command, unit and URL fields`, `fixed gateway service messages are exact and parameterless`, `gateway service verbs receive only their host read and one effect`, `confined gateway helpers dispatch only the admitted fixed host command` [Wire tests](tests/broker/wire_test.cpp) · [Grants](tests/platform/platform_grants_test.cpp) · [Worker readback](tests/apps/worker_apps_test.cpp) |

The prior current-evidence/advertisement test is covered by Rust's `unknown_unit_uses_ensure_to_learn_the_state` and the C++ cache-transition and legacy-helper cases. Rust's `healthy_gateway_needs_nothing` supplies the explicit 503 control. Its `controller_starts_an_inactive_unit_on_the_second_cycle_and_verifies` and `controller_restarts_an_active_unhealthy_unit_after_three_cycles_once` both omit the verbs field. The wider status matrix, mismatched advertisement and exit-64 response extend those cases. [Rust controller tests](https://github.com/0x4007/codex-remote-watchdog/blob/992fd0456a2c7e9e1d64d0fd4df258eb52c0f8b1/native/src/controller/gateway_alert.rs#L1164)

## Linux ARM64 verification

The local Linux ARM64 `linux-arm64-release` run on 2026-12-12 passed 36/36 CTests. The configure, build and test logs contained zero warnings. [Local Release evidence](tests/port/REPORT.md#linux-arm64-release)

In the original gateway-edge verification on Ubuntu 26.04.1 AArch64, the three targeted CTests passed at `20d7978`, which includes the controller fix `475f3ca`. The gateway controller test file passed 17 cases and 694 assertions. All nine pinned Rust gateway controller tests and seven selected Rust gateway helper tests passed offline. The final 26-cycle replay agreed on all projected fields, including 35 ordered gateway operations and 11 synthetic deliveries. Three VPS starts and two Mac restarts reached the recording runtime.

The runner used the checked-in Jammy package hashes, Clang 21.1.8, CMake 4.5.1 and Ninja 1.13.2. Build products, the pinned Rust checkout, Cargo cache and engine fixtures lived under a temporary directory outside the checkout. With the archives and Rust fixtures prepared, these were the Release commands. [Package and fixture preparation](LINUX-ARM64-RELEASE.md)

```sh
scripts/cpp-configure-linux-release "$work/debs" "$work/release"
export CARGO_HOME="$work/cargo" CARGO_NET_OFFLINE=true
cmake -S cpp --preset linux-arm64-release -B "$work/release/build" \
  -DWATCHDOG_ARM64_SYSROOT="$work/release/sysroot" -DWATCHDOG_BUILD_TESTS=ON \
  -DWATCHDOG_ENGINE_FIXTURES="$work/engine-fixtures"
cmake --build "$work/release/build" --parallel 2
ctest --test-dir "$work/release/build" --output-on-failure \
  -R '^(controller\.(contracts|gateway_rust_parity)|helper\.gateway_unknown_verb)$'
ctest --test-dir "$work/release/build" --parallel 2 --output-on-failure
```

Five disposable copies of the controller tested the safety assertions. Each edit required its source anchor to match exactly once. Continuing after a failed reservation save failed the in-dispatch reservation readback. Shortening both windows by 1 ms failed the boundary assertions. Accepting missing health for verification failed the `health-unknown` assertion. Allowing an explicitly inapplicable 503 to proceed produced a forbidden restart attempt. Treating healthy HTTP 200 as down failed the healthy-host test. Each targeted negative run exited 1. The Release suite used the committed controller.

In the original verification the changed translation units and the result rebuild emitted zero compiler warnings. A cold build of the stock preset emitted **four pre-existing compiler warnings**. Three came from libstdc++ 12's deprecated `get_temporary_buffer` inside `stable_sort` (`state_json.cpp` once, `release.cpp` in two targets). Clang also warned about the C++-only `-static-libstdc++` flag on the C stack-guard test link. [Release flags](cmake/toolchains/linux-arm64-release.cmake)

## Unproven outside the fixture

The decision table describes the pinned source. The replay covers the named combinations and reads the durable gateway fields after each cycle and at each attempted repair. Exact counts of incidental intermediate saves, every malformed envelope, saturated counters, wall-clock rollback and crashes between individual writes were not exhaustively compared. C++'s existing malformed-input boundaries are described above. The synthetic events come from the controller summary, and the delivery receipts come from temporary files.

Native macOS execution, real launchd/systemd state changes, network delivery, fleet recovery and production cutover remain unverified here. The Mac cases on Linux used synthetic fixed-job responses. Hosted CI for this result commit was not observed. The final diff against `abc63ded` contains ten owned paths, with the Phase 5 edit confined to line 109.
