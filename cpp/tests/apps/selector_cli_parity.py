"""Compare independently built C++ and pinned Rust operators in private homes."""

import argparse
import filecmp
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from bundle_test import BINARIES, elf, macho, write


BASE = Path(".local/lib/codex-remote-watchdog")
FIRST_SHA = "a" * 40
SECOND_SHA = "b" * 40
CONFLICT = "release selector precondition changed"
HELPER_HASH = "release file hash differs: run-helper"


def invoke(ops, home, *args):
    return subprocess.run([ops, *args], cwd=home, env={"HOME": str(home), "LC_ALL": "C"},
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=10)


def make_release(home, ops, target, image, sha, rustc):
    relative = BASE / "releases" / sha / target
    root = home / relative
    (root / "policies/macos").mkdir(parents=True)
    (root / "ops").mkdir()
    write(root / "policies/macos/read.sb", f"(version 1)\n(deny default)\n; {sha}\n".encode(), 0o444)
    write(root / "ops/gateway-repair-bridge.mjs", b"// synthetic bridge\n", 0o444)
    write(root / "native-cycle", b"#!/bin/sh\nexit 97\n", 0o555)
    for name in BINARIES:
        write(root / name, image + name.encode(), 0o555)
    result = invoke(ops, home, "manifest", root, sha, "c" * 40, rustc,
                    "fixture compiler", "fixture linker", "d" * 64, target)
    assert result.returncode == 0, (ops, target, result)
    (root / ".release.json").chmod(0o444)
    return relative, json.loads(result.stdout)


def in_home(home, value):
    return home / value if isinstance(value, Path) else value


def selector_state(base):
    links = []
    for name in ("current", "previous"):
        path = base / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            links.append(None)
            continue
        links.append((os.readlink(path), info.st_dev, info.st_ino, info.st_mode,
                      info.st_mtime_ns, info.st_ctime_ns))
    return links


def point_selector(home, name, target):
    link = home / BASE / name
    link.unlink(missing_ok=True)
    link.symlink_to(target)


def compare(cpp, rust, work, target, image, no_current):
    work.mkdir(mode=0o700)
    first, first_manifest = make_release(work, rust, target, image, FIRST_SHA, "fixture rustc")
    second, second_manifest = make_release(work, cpp, target, image, SECOND_SHA, "not used (C++)")
    first_policy = first_manifest["policySha256"]
    second_policy = second_manifest["policySha256"]
    assert first_policy != second_policy

    peers = ((cpp, work / "cpp home"), (rust, work / "rust home"))
    for ops, home in peers:
        home.mkdir(mode=0o700)
        shutil.copytree(work / BASE, home / BASE)
        for sha, manifest in ((FIRST_SHA, first_manifest), (SECOND_SHA, second_manifest)):
            verified = invoke(ops, home, "verify", home, sha, manifest["policySha256"], target)
            assert verified.returncode == 0 and json.loads(verified.stdout) == manifest, (ops, verified)
        write(home / BASE / ".delivery.lock", b"", 0o600)

    cases = 0

    def same(case, args, *, selected=None, previous=None, error=None):
        nonlocal cases
        reports = []
        for ops, home in peers:
            base = home / BASE
            before = selector_state(base)
            result = invoke(ops, home, *(in_home(home, arg) for arg in args))
            after = selector_state(base)
            reports.append((result.returncode, result.stdout.removeprefix(os.fsencode(home) + b"/")))
            if error is None:
                expected_stdout = os.fsencode(home / selected) + b"\n"
                assert result.stdout == expected_stdout, (target, case, ops, result)
                assert after[0] is not None and after[0][0] == str(home / selected), (target, case, ops, after)
                expected_previous = in_home(home, previous)
                actual_previous = after[1][0] if after[1] is not None else None
                assert actual_previous == (str(expected_previous) if previous is not None else None), (
                    target, case, ops, after)
            else:
                assert result.stdout == b"", (target, case, ops, result)
                assert before == after, (target, case, ops, before, after)
            expected_stderr = b"" if error is None else error.encode() + b"\n"
            assert result.stderr == expected_stderr, (target, case, ops, result)
            assert not list(base.glob(".*.tmp-*")), (target, case, ops)
        expected_code = 0 if error is None else 64
        assert reports[0] == reports[1] and reports[0][0] == expected_code, (target, case, reports)
        cases += 1

    # A Path operand is translated into each peer's home. Strings stay literal.
    home_arg = Path(".")
    first_select = ("select", home_arg, FIRST_SHA, first_policy, target, no_current)
    second_select = ("select", home_arg, SECOND_SHA, second_policy, target)
    rollback = ("rollback", home_arg)
    same("missing expected policy", first_select, error="missing policy-sha256")
    for case, sha, policy, platform, error in (
        ("uppercase SHA", FIRST_SHA.upper(), first_policy, target,
         "release Git SHA must be a full lowercase 40-character SHA"),
        ("short pin policy", FIRST_SHA, first_policy[:-1], target,
         "policy hash must be a full lowercase 64-character SHA-256"),
        ("closed target vocabulary", FIRST_SHA, first_policy, "unsupported",
         "invalid target"),
        ("pin policy differs from manifest", FIRST_SHA, second_policy, target,
         "release manifest is invalid: identity differs from release pin or ABI policy"),
    ):
        same(case, ("select", home_arg, sha, policy, platform, no_current, first_policy), error=error)

    same("first select", (*first_select, first_policy), selected=first)
    same("no native previous", (*rollback, first, first_policy), error=CONFLICT)
    same("select with wrong current", (*second_select, second, second_policy), error=CONFLICT)
    same("select with absent expected current", (*second_select, no_current, second_policy), error=CONFLICT)
    same("select with wrong expected policy", (*second_select, first, first_policy),
         error="release file hash differs: expected policy")

    second_helper = (work / second / "run-helper").read_bytes()
    for _, home in peers:
        write(home / second / "run-helper", second_helper[:-1] + b"!", 0o555)
    same("select with altered candidate", (*second_select, first, second_policy), error=HELPER_HASH)
    for _, home in peers:
        write(home / second / "run-helper", second_helper, 0o555)

    same("second select", (*second_select, first, second_policy, "trailing"), selected=second, previous=first)
    same("rollback with wrong current", (*rollback, first, first_policy), error=CONFLICT)
    same("rollback with wrong policy", (*rollback, second, second_policy),
         error="release file hash differs: rollback policy")
    same("rollback policy is literal", (*rollback, second, "none"),
         error="release file hash differs: rollback policy")

    first_helper = (work / first / "run-helper").read_bytes()
    for _, home in peers:
        copy = home / BASE / "rollback-copy"
        shutil.copytree(home / first, copy)
        write(copy / "run-helper", first_helper[:-1] + b"!", 0o555)
        point_selector(home, "previous", copy)
    same("rollback with copied manifest at unverified previous", (*rollback, second, first_policy), error=CONFLICT)

    for _, home in peers:
        alias = home / BASE / "rollback-alias"
        alias.symlink_to(home / first)
        point_selector(home, "previous", alias)
    same("rollback through alias of verified previous", (*rollback, second, first_policy), error=CONFLICT)

    for _, home in peers:
        point_selector(home, "previous", home / first)
        write(home / first / "run-helper", first_helper[:-1] + b"!", 0o555)
    same("rollback with altered canonical previous", (*rollback, second, first_policy), error=HELPER_HASH)
    for _, home in peers:
        write(home / first / "run-helper", first_helper, 0o555)

    same("rollback with policy", (*rollback, second, first_policy, "trailing"), selected=first, previous=second)
    same("rollback without policy", (*rollback, first), selected=second, previous=first)

    relative_first = "./" + str(first.relative_to(BASE))
    relative_second = str(second.relative_to(BASE))
    for _, home in peers:
        point_selector(home, "current", relative_second)
        point_selector(home, "previous", relative_first)
    same("absolute path does not match relative current", (*rollback, second), error=CONFLICT)
    same("rollback with relative selectors", (*rollback, relative_second), selected=first, previous=relative_second)

    for _, home in peers:
        (home / BASE / "current").unlink()
    same("empty expected current is literal", (*rollback, ""), error=CONFLICT)
    same("omitted expected current", rollback, selected=second, previous=relative_second)
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cpp_bin", type=Path, help="C++ bin directory or watchdog-native-ops executable")
    parser.add_argument("rust_bin", type=Path, help="pinned Rust bin directory or watchdog-native-ops executable")
    args = parser.parse_args()

    def operator(path):
        if path.is_dir():
            path /= "watchdog-native-ops"
        path = path.resolve()
        if not path.is_file() or not os.access(path, os.X_OK):
            parser.error(f"operator is unavailable or non-executable at {path}")
        return path

    cpp, rust = operator(args.cpp_bin), operator(args.rust_bin)
    if filecmp.cmp(cpp, rust, shallow=False):
        parser.error("supply different C++ and Rust operator binaries")
    with tempfile.TemporaryDirectory(prefix="selector-cli-parity-") as temp:
        work = Path(temp).resolve()
        count = compare(cpp, rust, work / "linux-arm64", "linux-arm64", bytes(elf()), "-")
        count += compare(cpp, rust, work / "macos-arm64", "macos-arm64", macho(), "none")
    print(f"Rust and C++ select and rollback agree in {count} cases across both synthetic ARM64 targets.")


if __name__ == "__main__":
    main()
