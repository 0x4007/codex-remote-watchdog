"""Replay the same fabricated gateway observations through both watchdog engines."""

import difflib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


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
            "verbs": ["inspect", "probe", "cycle", "validate", "validate-all", "refresh-profile",
                      "adopt", "export", "import", "recover", "restart-daemon", "logs", "update",
                      "config-ensure", "gateway-reload", "gateway-pool", "gateway-pool-repair",
                      "gateway-ensure", "gateway-restart"],
            "validations": [],
            "credentialPolicy": "host-local",
            "accessSharing": "access-only-v1",
        }
        cycle["gateway"] = {}
        for host in ("vps", "mac"):
            status, listener, health, unit = cycle[host]
            cycle["gateway"][host] = {
                "status": status, "applicable": True, "reachable": status == "ok",
                "listener": listener, "health": health, "unitState": unit,
                "plistTrusted": True, "recoveryEligible": False,
            }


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


def run(peer, sequence):
    with tempfile.TemporaryDirectory(prefix="watchdog-gateway-parity-") as directory:
        command, isolated_home = guarded_command(peer.resolve(strict=True), Path(directory))
        result = subprocess.run(
            command, input=json.dumps(sequence), text=True, cwd=directory,
            env={"HOME": isolated_home, "PATH": "/no-executables", "LC_ALL": "C"},
            capture_output=True, timeout=15,
        )
        if result.returncode:
            sys.stderr.write(result.stderr)
            result.check_returncode()
        return json.loads(result.stdout)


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
    assert reference["legacyRoundTrip"]
    assert len(port["cycles"]) == len(sequence["cycles"])
    last_start = None
    last_restart = None
    for cycle, scripted in zip(port["cycles"], sequence["cycles"]):
        now = sequence["startMs"] + 1000 * scripted["seconds"]
        if "vpsFixed" in scripted:
            last_start = now
        if "macFixed" in scripted:
            last_restart = now
        assert cycle["name"] == scripted["name"], cycle
        assert cycle["effects"] == scripted["effects"], cycle
        assert cycle["vps"]["start"] == last_start and cycle["mac"]["restart"] == last_restart, cycle
        assert cycle["vps"]["restart"] is None and cycle["mac"]["start"] is None, cycle
        assert cycle["vps"]["pending"] == scripted.get("pending") and cycle["mac"]["pending"] is None, cycle
        assert [alert["title"] for alert in cycle["alerts"]] == scripted["alerts"], cycle
        assert all(alert["priority"] == "high" and len(alert["message"]) <= 512
                   for alert in cycle["alerts"]), cycle
        print(f"{cycle['name']}: effects={cycle['effects']}, alerts={scripted['alerts']}")


if __name__ == "__main__":
    main()
