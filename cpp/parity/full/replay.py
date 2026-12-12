#!/usr/bin/env python3
"""One-shot comparison of the two offline cycle test peers on Linux."""

import copy
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

CPP = Path(__file__).resolve().parents[2]
BUILD = CPP / "build/parity-full"
FIXTURES = CPP / "tests/fixtures/parity"
CASES = ("host-health", "missing-observation", "gateway-active", "negative-control")
EXIT = {"match": 0, "mismatch": 1, "incomplete": 2}
FIXTURE_BYTES = 8192
TRACE_BYTES = 1024 * 1024
SUMMARY_FIELDS = {
    "startedMs", "finishedMs", "hostsChecked", "overallStatus", "notificationsSent",
    "notificationsSuppressed", "repairsAttempted", "repairsDeferred", "sharesApplied",
    "poolFailures", "events",
}


class ReplayError(Exception):
    """One fixed diagnostic label suitable for the public result."""


class MissingFact(Exception):
    """A named helper reply lacks the observations it promises."""


def require(condition, label):
    if not condition:
        raise ReplayError(label)


def read_json(path, byte_limit):
    # No blocking on special files, following links or unbounded reads.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "invalid-file")
        data = stream.read(byte_limit + 1)
    require(len(data) <= byte_limit, "size-limit")

    def object_fields(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate-field")
        return obj

    def reject_nonfinite(_):
        raise ReplayError("invalid-number")

    return json.loads(data, object_pairs_hook=object_fields, parse_constant=reject_nonfinite)


def check_trace(trace, sequence):
    require(type(trace) is dict and trace.keys() == {"version", "cycles"}
            and type(trace["version"]) is int and trace["version"] == 1, "invalid-trace")
    cycles = trace["cycles"]
    expected = len(sequence["cycles"])
    require(type(cycles) is list and 1 <= len(cycles) <= expected <= 12, "invalid-trace")
    for i, cycle in enumerate(cycles):
        require(cycle.keys() == {"complete", "calls", "summary", "state", "ledger", "validation"}
                and type(cycle["complete"]) is bool
                and (cycle["complete"] or i == len(cycles) - 1), "invalid-trace")
        summary = cycle["summary"]
        require(summary.keys() == SUMMARY_FIELDS and type(summary["events"]) is list
                and type(cycle["calls"]) is list and len(cycle["calls"]) <= 32
                and type(cycle["state"]) is dict, "invalid-trace")
        for key in ("ledger", "validation"):
            require(cycle[key] is None or type(cycle[key]) is dict, "invalid-trace")
    require(len(cycles) == expected or not cycles[-1]["complete"], "short-trace")


def check_helper_facts(sequence, wire):
    # Both production parsers can continue with defaults on partial envelopes.
    # Admit a named wire template only when its version-1 observations exist.
    def needs(obj, fields):
        if type(obj) is not dict or any(obj.get(key) is None for key in fields.split()):
            raise MissingFact

    selected = {step["observations"].get(host) for step in sequence["cycles"]
                for host in ("vps-cycle", "mac-cycle")}
    if selected.isdisjoint({"healthy", "gateway-active"}):
        return
    needs(wire, "cycle")
    cycle = wire["cycle"]
    needs(cycle, "op ok protocolVersion report profiles validations verbs "
                 "credentialPolicy accessSharing pool gatewayAuth")
    report = cycle["report"]
    needs(report, "status socketPresent codexVersion appServerVersion managedCodexVersion "
                  "remoteControl threads daemonCredential catalog")
    needs(report["remoteControl"], "status")
    needs(report["threads"], "active")
    needs(report["daemonCredential"], "stale")
    needs(report["catalog"], "status")
    needs(cycle["pool"], "state deadSlots")
    needs(cycle["gatewayAuth"], "state failedSlots driftSlots")
    if "healthy" in selected:
        needs(cycle.get("gateway"), "status applicable listener recoveryEligible")
    if "gateway-active" in selected:
        needs(wire.get("activeGateway"), "status applicable reachable listener health unitState recoveryEligible")


def run_adapter(engine, sequence, wire):
    if engine == "rust":
        binary = BUILD / "rust-oracle"
        args = ["--ignored", "--exact", "replay_cycle_sequence", "--test-threads=1"]
    elif engine == "cpp":
        binary = BUILD / "cmake/cpp-oracle"
        args = []
    else:
        raise ReplayError("invalid-peer")
    require(binary.is_file(), "build-required")
    check_helper_facts(sequence, wire)
    with tempfile.TemporaryDirectory(dir=BUILD) as scratch:
        work = Path(scratch)
        for name, value in (("sequence.json", sequence), ("wire.json", wire)):
            data = json.dumps(value, allow_nan=False, separators=(",", ":")).encode()
            require(len(data) <= FIXTURE_BYTES, "size-limit")
            (work / name).write_bytes(data)
        # The peer sees its ELF, runtime libraries and a fresh writable directory.
        # There is no host home, repository, service socket, shell or inherited env.
        command = [
            "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
            "--ro-bind", "/usr/lib", "/usr/lib", "--symlink", "usr/lib", "/lib",
        ]
        if Path("/usr/lib64").is_dir():
            command += ["--ro-bind", "/usr/lib64", "/lib64"]
        command += [
            "--dev", "/dev", "--bind", scratch, "/work", "--chdir", "/work",
            "--ro-bind", str(binary), "/oracle", "--", "/oracle", *args,
        ]
        result = subprocess.run(command, env={}, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        require(result.returncode == 0, engine + "-adapter-failed")
        trace = read_json(work / "trace.json", TRACE_BYTES)
    check_trace(trace, sequence)
    return trace


def differences(left, right, path=()):
    """Yield differing JSON paths without printing payloads or dropping fields."""
    if type(left) is not type(right):
        yield path
    elif isinstance(left, dict):
        for key in left.keys() | right.keys():
            child = (*path, key)
            if key in left and key in right:
                yield from differences(left[key], right[key], child)
            else:
                yield child
    elif isinstance(left, list):
        for index in range(max(len(left), len(right))):
            child = (*path, index)
            if index < len(left) and index < len(right):
                yield from differences(left[index], right[index], child)
            else:
                yield child
    elif left != right:
        yield path


def compare(rust, cpp):
    changed = set(differences(rust, cpp))
    if any(not cycle["complete"] for trace in (rust, cpp) for cycle in trace["cycles"]):
        return "incomplete", changed
    return ("mismatch" if changed else "match"), changed


def report(case, verdict, changed, rust, cpp):
    counts = {}
    for peer, trace in (("rust", rust), ("cpp", cpp)):
        cycles = trace["cycles"]
        counts[peer + "_cycles"] = len(cycles)
        counts[peer + "_events"] = sum(len(c["summary"]["events"]) for c in cycles)
        counts[peer + "_calls"] = sum(len(c["calls"]) for c in cycles)
    counts["differences"] = len(changed)
    if changed:
        for label, prefix in (("event_cycles", ("summary", "events")), ("call_cycles", ("calls",)),
                              ("state_cycles", ("state",)), ("ledger_cycles", ("ledger",))):
            counts[label] = len({p[1] for p in changed if p[2:2 + len(prefix)] == prefix})
    print(case, verdict, *(f"{label}={value}" for label, value in counts.items()))


def negative_input(sequence):
    # Change the observation presented to C++ where the reference sends its
    # alert. Remove only the synthetic delivery receipt it no longer requests.
    changed = copy.deepcopy(sequence)
    observations = changed["cycles"][2]["observations"]
    require(observations["vps-cycle"] == "unreachable" and observations["notify"] == "accepted",
            "control-anchor-missing")
    observations["vps-cycle"] = "healthy"
    del observations["notify"]
    return changed


def run_case(case):
    require(case in CASES, "invalid-request")
    fixture = "host-health" if case == "negative-control" else case
    sequence = read_json(FIXTURES / (fixture + ".json"), FIXTURE_BYTES)
    wire = read_json(FIXTURES / "wire.json", FIXTURE_BYTES)
    rust = run_adapter("rust", sequence, wire)
    candidate = negative_input(sequence) if case == "negative-control" else sequence
    cpp = run_adapter("cpp", candidate, wire)
    verdict, changed = compare(rust, cpp)
    report(case, verdict, changed, rust, cpp)
    return verdict, changed, rust["cycles"], cpp["cycles"]


def verify(case, verdict, changed, rust, cpp):
    # These assertions check what the real engines did, independently of equality.
    if case == "host-health":
        require(verdict == "match" and len(rust) == 5, "host-contract-failed")
        for i, (cycle, count, alert) in enumerate(zip(
            rust, [0, 1, 2, 3, 0], [[], ["pending"], ["sent"], ["cooldown"], []],
        )):
            summary = cycle["summary"]
            alerts = [e["result"] for e in summary["events"]
                      if e["action"] == "host-unobservable-alert" and e["host"] == "vps"]
            host = cycle["state"]["hosts"]["vps"]
            ops = [call["op"] for call in cycle["calls"]]
            expected_ops = (["release"] if i == 0 else []) + ["vps-cycle"]
            if i == 2:
                expected_ops.append("notify")
            expected_ops.extend(["mac-cycle", "cli-version", "pi-inspect"])
            now = 1_800_000_000_000 + i * 300_000
            receipts = {"unobservable:vps": 1_800_000_600_000} if i >= 2 else {}
            require(ops == expected_ops and alerts == alert
                    and summary["startedMs"] == summary["finishedMs"] == now
                    and cycle["state"]["updatedMs"] == host["lastCheckMs"] == now
                    and summary["hostsChecked"] == ["vps", "mac"]
                    and host["lastStatus"] == ("unreachable" if count else "ok")
                    and host["consecutiveFailures"] == count
                    and host.get("consecutiveUnobservableFailures", 0) == count
                    and cycle["ledger"]["deliveredAt"] == receipts
                    and summary["overallStatus"] == ("degraded" if count else "ok")
                    and summary["notificationsSent"] == int(i == 2)
                    and summary["notificationsSuppressed"] == int(i == 3)
                    and summary["repairsAttempted"] == 0, "host-contract-failed")
    elif case == "missing-observation":
        require(verdict == "incomplete" and not changed and len(rust) == len(cpp) == 1
                and all(not c["complete"] and c["calls"][-1]["op"] == "pi-inspect"
                        and c["summary"]["overallStatus"] == "ok" for c in rust + cpp),
                "missing-contract-failed")
    elif case == "gateway-active":
        # Inspect the unmodified diff. Any additional discrepancy fails this check.
        event = {"action": "gateway-ensure", "host": "vps", "result": "running", "detail": None,
                 "fields": {"action": "none", "activeState": "active"}}
        events = rust[0]["summary"]["events"]
        state_path = ("cycles", 0, "state", "hosts", "vps", "gatewayUnitState")
        event_path = ("cycles", 0, "summary", "events", len(events) - 1)
        require(events[-1] == event and rust[0]["state"]["hosts"]["vps"]["gatewayUnitState"] == "active"
                and (verdict == "match" or (verdict == "mismatch" and changed == {event_path, state_path}
                     and len(cpp[0]["summary"]["events"]) == len(events) - 1
                     and "gatewayUnitState" not in cpp[0]["state"]["hosts"]["vps"])),
                "gateway-contract-failed")
    elif case == "negative-control":
        sent = [c for c in rust[2]["calls"] if c["op"] == "notify"]
        recovered = cpp[2]["state"]["hosts"]["vps"]
        require(verdict == "mismatch" and len(sent) == 1 and sent[0]["issueKey"] == "unobservable:vps"
                and all(c["op"] != "notify" for cycle in cpp for c in cycle["calls"])
                and recovered["lastStatus"] == "ok" and recovered["consecutiveFailures"] == 0
                and all(any(p[:3] == ("cycles", 2, key) for p in changed)
                        for key in ("calls", "summary", "state", "ledger")), "negative-control-failed")


def main(args):
    if args and args[0] in ("shadow", "shadow-accept"):
        if len(args) != 2:
            print("invalid / invalid-request")
            return 3
        sys.dont_write_bytecode = True
        from shadow import run
        return run(BUILD / "cmake/cpp-shadow", args[1], require_window=args[0] == "shadow-accept")
    if args == ["verify"]:
        for case in CASES:
            verify(case, *run_case(case))
        # Without input admission both engines silently accept a missing report
        # as the same degraded observation. Reject it before launching a peer.
        wire = read_json(FIXTURES / "wire.json", FIXTURE_BYTES)
        sequence = read_json(FIXTURES / "host-health.json", FIXTURE_BYTES)
        require("report" in wire["cycle"], "control-anchor-missing")
        del wire["cycle"]["report"]
        try:
            run_adapter("rust", sequence, wire)
        except MissingFact:
            pass
        else:
            raise ReplayError("missing-report-control-failed")
        print("contracts-verified count=4 incomplete-input-controls=1")
        return 0
    if len(args) == 2 and args[0] == "compare" and args[1] in CASES:
        return EXIT[run_case(args[1])[0]]
    raise ReplayError("invalid-request")


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except MissingFact:
        print("incomplete missing-helper-facts=1")
        sys.exit(EXIT["incomplete"])
    except ReplayError as error:
        print(error.args[0], "count=1")
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, IndexError,
            AttributeError, RecursionError):
        print("invalid-replay count=1")
    sys.exit(3)
