#!/usr/bin/env python3
"""Exercise the public shadow runner with bounded synthetic inputs, including refusals."""

import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from replay import FIXTURES, read_json


RUNNER = Path(__file__).with_name("replay.py")
RECORDS = FIXTURES / "shadow"
RECORD_BYTES = 8 * 1024 * 1024
PRIVATE_MARKER = "private-fixture-key"


class ControlFailure(Exception):
    """Only fixed test labels belong in the public failure message."""


def check(condition, label):
    if not condition:
        raise ControlFailure(label)


def run(path, *, code=None, at=None, reason=None, accept=False):
    command = "shadow-accept" if accept else "shadow"
    result = subprocess.run([sys.executable, "-B", RUNNER, command, path], timeout=20,
                            stdin=subprocess.DEVNULL, capture_output=True, check=False)
    # A regression that leaks fixture data must not echo it to CI.
    check(not result.stderr and len(result.stdout) <= 640, "public output boundary")
    check(PRIVATE_MARKER.encode() not in result.stdout, "private data in diagnostic")
    line = result.stdout.decode("ascii").strip()
    parts = line.split()
    check(len(line.splitlines()) == 1 and len(parts) >= 2, "public result framing")
    check(result.returncode == code if code is not None else result.returncode in (1, 2, 3),
          "unexpected exit for " + path.name)
    if at:
        check(parts[1] == at, "unexpected diagnostic path for " + path.name)
    if reason:
        check(parts[-1] == reason, "unexpected reason for " + path.name)


def fixture(name):
    return RECORDS / (name + ".json")


def load(name):
    return read_json(fixture(name), RECORD_BYTES)


def check_records():
    for name, count in (("healthy-24", 24), ("owner-handover", 5), ("gateway-maintenance", 10),
                        ("clock-and-lock", 3)):
        run(fixture(name), code=0, at=f"cycles={count}", accept=count == 24)

    baseline = load("clock-and-lock")
    negative = load("negative-control")
    expected_host = baseline["cycles"][0]["rust"]["sidecars"]["state"]["hosts"]["vps"]
    bad_host = negative["cycles"][0]["rust"]["sidecars"]["state"]["hosts"]["vps"]
    check(bad_host["nextDueMs"] == expected_host["nextDueMs"] + 1, "negative control anchor")
    bad_host["nextDueMs"] = expected_host["nextDueMs"]
    check(negative == baseline, "negative control must change exactly one field")
    run(fixture("negative-control"), code=1, at="/cycles/0/rust/sidecars/state/hosts/vps/nextDueMs")
    run(fixture("clock-and-lock"), code=2, at="/cycles", reason="short-window", accept=True)

    for name, verb in (("gateway-ensure-tripwire", "gateway-ensure"),
                       ("gateway-restart-tripwire", "gateway-restart"),
                       ("handover-export-tripwire", "export"),
                       ("notify-tripwire", "notify"), ("decision-tripwire", "system-one")):
        cycle = load(name)["cycles"][0]
        calls = cycle["calls"]
        effects = cycle["rust"]["attemptedEffects"]
        check(len(effects) == 1 and effects[0]["verb"] == verb, "effect control anchor")
        index = next(i for i, call in enumerate(calls) if call["request"]["verb"] == verb)
        run(fixture(name), code=1, at=f"/cycles/0/calls/{index}/request", reason="effect-denied")


def check_mutations(work):
    base = load("clock-and-lock")
    # Replay a fresh slice starting with an existing validation cache and ledger.
    sliced = load("healthy-24")
    sliced["initial"] = sliced["cycles"][0]["rust"]["sidecars"]
    check(sliced["initial"]["validation"] and sliced["initial"]["ledger"], "initial sidecars anchor")
    sliced["cycles"] = sliced["cycles"][1:2]

    def probe(label, record, **expected):
        path = work / (label + ".json")
        path.write_text(json.dumps(record, separators=(",", ":")), encoding="utf-8")
        run(path, **expected)
        path.unlink()

    probe("resume-existing-sidecars", sliced, code=0, at="cycles=1")
    sliced["initial"]["validation"] = None
    probe("missing-initial-cache", sliced)

    base["cycles"] = base["cycles"][:1]
    calls = base["cycles"][0]["calls"]
    check([frame["request"]["verb"] for frame in calls] ==
          ["latest-stable-release", "cycle", "cycle", "cli-version", "inspect"], "call control anchor")

    def edit_calls(label, edit, **expected):
        record = copy.deepcopy(base)
        edit(record["cycles"][0]["calls"])
        probe(label, record, **expected)

    edit_calls("missing", lambda tape: tape.pop(), at="/cycles/0/calls/4", reason="missing-observation")
    edit_calls("extra", lambda tape: tape.append(tape[-1]), at="/cycles/0/calls/5",
               reason="unconsumed-observation")

    def swap_hosts(tape):
        tape[1], tape[2] = tape[2], tape[1]

    edit_calls("out-of-order", swap_hosts, at="/cycles/0/calls/1/request/target")
    for field, value in (("deadlineMs", calls[1]["request"]["deadlineMs"] + 1),
                         ("stdinSha256", hashlib.sha256(b"").hexdigest())):
        edit_calls(field, lambda tape: tape[1]["request"].update({field: value}),
                   at="/cycles/0/calls/1/request/" + field)
    edit_calls("unsupported", lambda tape: tape[3]["request"].update(verb="unrecognized"),
               at="/cycles/0/calls/3/request/verb", reason="unsupported-call")
    edit_calls("unsafe-header", lambda tape: tape[0]["result"]["http"]["headers"].update(
        {PRIVATE_MARKER: "synthetic"}), at="/cycles/0/calls/0/result/http/headers")
    edit_calls("oversize-stream", lambda tape: tape[1]["result"]["process"].update(
        stderrHex="00" * (256 * 1024 + 1)), at="/cycles/0/calls/1/result/process/stderrHex")
    edit_calls("many-calls", lambda tape: tape.extend([tape[-1]] * (129 - len(tape))),
               at="/cycles/0/calls")

    for name, frames in (("extra-wall", "wallMs"), ("extra-monotonic", "monotonicReads")):
        record = copy.deepcopy(base)
        clock = record["cycles"][0]
        clock[frames].append(clock[frames][-1] if clock[frames] else clock["monotonicMs"])
        probe(name, record)
    record = copy.deepcopy(base)
    record["cycles"] *= 25
    probe("too-many-cycles", record, at="/cycles")
    record = copy.deepcopy(base)
    record["cycles"][0]["rust"]["summary"]["events"].reverse()
    probe("reordered-events", record, code=1)
    record = copy.deepcopy(base)
    record["cycles"][0]["rust"]["sidecars"]["ledger"]["deliveredAt"][PRIVATE_MARKER + "/~"] = 1
    probe("dynamic-path", record, code=1)

    record = load("gateway-ensure-tripwire")
    cycle = record["cycles"][0]
    frame = cycle["calls"][-1]
    check(frame["request"]["verb"] == "gateway-ensure", "effect call anchor")
    only_rust = copy.deepcopy(base)
    only_rust["cycles"][0]["calls"].append(frame)
    only_rust["cycles"][0]["rust"]["attemptedEffects"] = cycle["rust"]["attemptedEffects"]
    probe("rust-only-effect", only_rust, code=1, at="/cycles/0/rust/attemptedEffects/0",
          reason="effect-not-attempted")
    safe_outcome = {"code": 0, "timedOut": False, "effectOutcomeSha256": hashlib.sha256(b"{}").hexdigest()}
    frame["result"] = safe_outcome
    probe("effect-success-still-denied", record, code=1, reason="effect-denied")
    frame["result"] = calls[1]["result"]
    probe("raw-effect-output", record)
    frame["result"] = safe_outcome
    cycle["rust"]["attemptedEffects"][0]["requestSha256"] = "0" * 64
    probe("wrong-effect-identity", record, at="/cycles/0/rust/attemptedEffects/0/requestSha256")
    cycle["calls"].pop()
    cycle["rust"]["attemptedEffects"] = []
    probe("unrecorded-effect", record, code=1, reason="effect-unrecorded")

    path = work / "duplicate.json"
    data = json.dumps(base, separators=(",", ":"))
    anchor = '"status":302'
    check(data.count(anchor) == 1, "duplicate control anchor")
    path.write_text(data.replace(anchor, anchor + ',"status":302'), encoding="utf-8")
    run(path)
    for label, anchor, padding in (("raw-sidecar", '"state":{', 256 * 1024),
                                   ("raw-cycle", '"calls":[', 1024 * 1024)):
        check(anchor in data, "raw frame control anchor")
        path = work / (label + ".json")
        path.write_text(data.replace(anchor, anchor + " " * padding, 1), encoding="utf-8")
        run(path, code=3)
    path = work / "oversize.json"
    with path.open("xb") as out:
        out.truncate(RECORD_BYTES + 1)
    run(path)
    link = work / "linked-record"
    link.symlink_to(fixture("clock-and-lock"))
    run(link, code=3, at="/", reason="record-file")
    pipe = work / "fifo"
    os.mkfifo(pipe)
    run(pipe, code=3, at="/", reason="record-file")


def main():
    check_records()
    with tempfile.TemporaryDirectory(prefix="shadow-controls-") as scratch:
        check_mutations(Path(scratch))
    print("shadow contracts verified")


if __name__ == "__main__":
    try:
        main()
    except ControlFailure as error:
        print(str(error))
        sys.exit(1)
    except (OSError, ValueError, IndexError, KeyError, subprocess.SubprocessError):
        print("shadow verification failed")
        sys.exit(1)
