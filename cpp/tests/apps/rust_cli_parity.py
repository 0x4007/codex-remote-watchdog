"""Compare the two independently built CLIs using local fixtures and no broker."""

import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile

from bundle_test import BINARIES, REPO, command, elf, macho, make_stage, package, record_build_files, write


def run(root, program, args, data=b"", env=None):
    argv = [root / program, *args]
    options = dict(input=data, env=env or {}, capture_output=True, close_fds=True, timeout=8)
    if env and env.get("WATCHDOG_PLATFORM_WORKER") == "1":
        # Both engines own fd 3. Supply a real channel and withhold its nonce,
        # so the CLI grammar is observable before any broker call is possible.
        local, peer = socket.socketpair()
        with local, peer:
            fd = local.fileno()
            child = subprocess.run(argv, pass_fds=tuple({3, fd}),
                                   preexec_fn=lambda: os.dup2(fd, 3), **options)
    else:
        child = subprocess.run(argv, **options)
    return child.returncode, child.stdout, child.stderr


def compare(cpp, rust, work):
    # Run only the four binaries copied into empty directories. Supervisor
    # identity must fail here before it can launch a production broker.
    for root, dest in ((cpp, work / "cpp"), (rust, work / "rust")):
        dest.mkdir()
        for name in BINARIES:
            shutil.copy2(root / name, dest / name)
    cpp, rust = work / "cpp", work / "rust"

    def same(program, args, code, **kwargs):
        actual = run(cpp, program, args, **kwargs)
        reference = run(rust, program, args, **kwargs)
        assert actual == reference and actual[0] == code, (program, args, actual, reference)
        return actual[1]

    same("run-controller", [], 78)
    same("run-controller", ["--version"], 64)
    same("run-helper", [], 64)
    same("run-helper", ["inspect", "extra"], 64)
    same("run-helper", ["logs", "201"], 64)
    same("run-helper", ["cycle"], 78)
    same("run-helper", ["cycle"], 65, data=b"X" * (256 * 1024 + 1))
    worker = {"WATCHDOG_PLATFORM_WORKER": "1"}
    for args in (
        ["probe"], ["inspect"], ["cycle"], ["validate", "primary"], ["validate-all"],
        ["refresh-profile", "pavlovcik"], ["adopt"], ["export", "primary"],
        ["import", "primary", "-", "f" * 16], ["recover"], ["restart-daemon"], ["logs", "40"],
        ["update"], ["config-ensure"], ["gateway-reload"], ["gateway-pool"], ["gateway-pool-repair"],
    ):
        same("run-helper", args, 78, env=worker)
    for verb in ("gateway-ensure", "gateway-restart"):
        assert run(cpp, "run-helper", [verb], env=worker) == (64, b"", b"")
        assert run(rust, "run-helper", [verb], env=worker)[0] == 78
    same("watchdog-platform-canary", [], 64)
    same("watchdog-platform-canary", ["broker-bootstrap"], 64)
    same("watchdog-platform-canary", ["exec", "/usr/bin/true"], 0)
    same("watchdog-native-ops", ["abi"], 64)
    same("watchdog-native-ops", ["abi", "absent", "unknown-target"], 64)

    source = command("git", "-C", REPO, "rev-parse", "HEAD").strip()
    tree = command("git", "-C", REPO, "rev-parse", source + "^{tree}").strip()
    for target, image in (("linux-arm64", elf()), ("macos-arm64", macho())):
        build = make_stage(work / target, source, tree)
        for name in BINARIES:
            write(build / name, image + name.encode(), 0o755)
        record_build_files(build)
        home = work / "synthetic-home"
        output = home / ".local/lib/codex-remote-watchdog/releases" / source / target
        verifier = cpp / "watchdog-native-ops"
        package(verifier, "create", target, build, output)
        staged = json.loads(package(verifier, "verify", target, build, output))
        same("watchdog-native-ops", ["abi", output / "run-helper", target], 0)
        readback = same("watchdog-native-ops", ["verify", home, source, staged["policySha256"], target], 0)
        assert json.loads(readback) == staged
    print("Four native CLIs compared. Both schema-2 fixture bundles verified by Rust and C++.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cpp_bin_dir", type=Path)
    parser.add_argument("rust_bin_dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.cpp_bin_dir) as temp:
        compare(args.cpp_bin_dir, args.rust_bin_dir, Path(temp).resolve())
