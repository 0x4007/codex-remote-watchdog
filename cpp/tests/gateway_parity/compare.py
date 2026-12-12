"""Replay the same fabricated gateway observations through both watchdog engines."""

import difflib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

OLDER_HELPER_VERBS = [
    "inspect", "probe", "cycle", "validate", "validate-all", "refresh-profile", "adopt", "export",
    "import", "recover", "restart-daemon", "logs", "update", "config-ensure", "gateway-reload",
    "gateway-pool", "gateway-pool-repair",
]


def prepare(sequence):
    for cycle in sequence["cycles"]:
        cycle["cycleEnvelope"] = {
            "op": "cycle",
            "ok": True,
            "report": {
                "status": "ok", "socketPresent": True, "codexVersion": "0.163.0",
                "appServerVersion": "0.163.0", "managedCodexVersion": None,
                "remoteControl": {"status": "connected"},
                "threads": {"total": 1, "active": 0},
            },
            "profiles": [],
            "verbs": OLDER_HELPER_VERBS + ["gateway-ensure", "gateway-restart"],
            "validations": [],
            "credentialPolicy": "host-local",
            "accessSharing": "access-only-v1",
        }
        if "olderHelper" in cycle:
            cycle["olderHelperVerbs"] = OLDER_HELPER_VERBS
        cycle["gateway"] = {}
        for host in ("vps", "mac"):
            status, listener, health, unit = cycle[host]
            cycle["gateway"][host] = {
                "status": status, "applicable": True, "reachable": status == "ok" or listener == "loopback_only",
                "listener": listener, "health": health, "unitState": unit,
                "plistTrusted": True, "recoveryEligible": False,
            }


def expected_operations(scripted):
    operations = []
    if "vpsObservation" in scripted:
        operations.extend([
            {"host": "vps", "fixed": "listener"},
            {"host": "vps", "gatewayRead": "auth-status"},
            {"host": "vps", "gatewayRead": "health"},
            {"host": "vps", "fixed": "unit"},
        ])
    for host, verb in (("vps", "gateway-ensure"), ("mac", "gateway-restart")):
        fixed = scripted.get(f"{host}Fixed")
        refused = scripted.get("olderHelper") == host and scripted.get("refused") == verb
        if fixed is not None or refused:
            operations.append({"host": host, "helper": verb, "deadlineMs": 120000,
                               "exitCode": 64 if refused else 0})
            operations.extend({"host": host, "fixed": operation} for operation, _ in (fixed or []))
    return operations


def guarded_command(peer, home):
    if sys.platform == "linux":
        return [
            "/usr/bin/bwrap", "--unshare-net", "--new-session", "--die-with-parent",
            "--ro-bind", "/usr/lib", "/usr/lib", "--ro-bind", "/lib", "/lib",
            "--ro-bind-try", "/lib64", "/lib64", "--bind", home, "/tmp",
            "--ro-bind", peer, "/tmp/peer", "--chdir", "/tmp", "/tmp/peer",
        ], "/tmp"
    if sys.platform == "darwin":
        program = json.dumps(str(peer))
        directory = json.dumps(str(home.resolve()))
        policy = f"""
            (version 1)
            (deny default)
            (allow file-read-metadata)
            (allow sysctl-read)
            (allow file-read* (literal {program}) (subpath {directory})
                (subpath "/usr/lib") (subpath "/System/Library")
                (subpath "/Library/Apple/System/Library"))
            (allow file-write* (subpath {directory}))
            (allow process-exec (literal {program}))
            (import "dyld-support.sb")
        """
        return ["/usr/bin/sandbox-exec", "-p", policy, peer], str(home.resolve())
    raise RuntimeError(f"unsupported offline guard on {sys.platform}")


def run_guarded(peer, arguments, input_text):
    with tempfile.TemporaryDirectory(prefix="watchdog-gateway-parity-") as directory:
        command, isolated_home = guarded_command(peer.resolve(strict=True), Path(directory))
        return subprocess.run(
            [*command, *arguments], input=input_text, text=True, cwd=directory,
            env={"HOME": isolated_home, "PATH": "/no-executables", "LC_ALL": "C"},
            capture_output=True, timeout=15,
        )


def run(peer, sequence):
    result = run_guarded(peer, [], json.dumps(sequence))
    if result.returncode:
        sys.stderr.write(result.stderr)
        result.check_returncode()
    return json.loads(result.stdout)


def check_expectations(trace, sequence):
    assert trace["legacyRoundTrip"]
    assert len(trace["cycles"]) == len(sequence["cycles"])
    last_start = None
    last_restart = None
    receipts = {}
    for cycle, scripted in zip(trace["cycles"], sequence["cycles"]):
        now = sequence["startMs"] + 1000 * scripted["seconds"]
        operations = expected_operations(scripted)
        if any(operation.get("helper") == "gateway-ensure" for operation in operations):
            last_start = now
        if any(operation.get("helper") == "gateway-restart" for operation in operations):
            last_restart = now
        assert cycle["name"] == scripted["name"], cycle
        assert cycle["operations"] == operations, cycle
        assert cycle["effects"] == scripted["effects"], cycle
        assert cycle["vps"]["start"] == last_start and cycle["mac"]["restart"] == last_restart, cycle
        assert cycle["vps"]["restart"] is None and cycle["mac"]["start"] is None, cycle
        assert cycle["vps"]["pending"] == scripted.get("pending") and cycle["mac"]["pending"] is None, cycle
        for host, fields in scripted.get("state", {}).items():
            assert {field: cycle[host][field] for field in fields} == fields, cycle
        if "overall" in scripted:
            assert cycle["overall"] == scripted["overall"], cycle
        if "decision" in scripted:
            assert scripted["decision"] in cycle["decisions"], cycle
        if "olderHelper" in scripted:
            assert {
                "action": "helper-capability", "host": scripted["olderHelper"], "result": "stale_helper",
                "detail": "helper lacks gateway-ensure, gateway-restart; run the host deployment check", "fields": {},
            } in cycle["decisions"], cycle
        assert [alert["title"] for alert in cycle["alerts"]] == scripted["alerts"], cycle
        assert all(alert["priority"] == "high" and len(alert["message"]) <= 512
                   for alert in cycle["alerts"]), cycle
        for alert in cycle["alerts"]:
            receipts[alert["issueKey"]] = now
        assert cycle["receipts"] == {"version": 1, "deliveredAt": receipts}, cycle
        print(f"{cycle['name']}: effects={cycle['effects']}, alerts={scripted['alerts']}")


def main():
    cpp, rust, path = map(Path, sys.argv[1:])
    sequence = json.loads(path.read_text())
    prepare(sequence)
    reference = run(rust, sequence)
    port = run(cpp, sequence)
    if reference != port:
        expected = json.dumps(reference, indent=2, sort_keys=True).splitlines()
        actual = json.dumps(port, indent=2, sort_keys=True).splitlines()
        sys.stderr.write("\n".join(difflib.unified_diff(expected, actual, "Rust", "C++")) + "\n")
        raise RuntimeError("C++ gateway recovery differs from the pinned Rust reference")
    check_expectations(port, sequence)


if __name__ == "__main__":
    main()
