"""Exercise offline packaging and independent verification through their public commands."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tempfile


REPO = Path(__file__).resolve().parents[3]
PACKAGER = REPO / "scripts/cpp-package"
BINARIES = ("run-controller", "run-helper", "watchdog-native-ops", "watchdog-platform-canary")
RELEASES = Path(".local/lib/codex-remote-watchdog/releases")
LINUX_SYSTEM_LIBRARIES = {
    "libc.so.6", "libgcc_s.so.1", "libm.so.6", "libdl.so.2", "libpthread.so.0", "librt.so.1",
}
MACOS_SYSTEM_PREFIXES = ("/usr/lib/", "/System/Library/Frameworks/")
ABI_ERROR = "binary ABI does not match the release target: "
TOOLCHAIN_ABI_REFUSALS = {
    "linux-arm64": {
        "ELF: required GLIBC exceeds the policy ceiling",
        "Linux dependencies escape the fixed system set",
        "Linux RPATH/RUNPATH is not permitted",
    },
    "macos-arm64": {
        "macOS dependency escapes the system library locations",
        "macOS RPATH/RUNPATH is not permitted",
    },
}


def command(*argv, code=0, detail=None, raw=False):
    result = subprocess.run(argv, capture_output=True, timeout=45)
    assert result.returncode == code, (argv, result.returncode, result.stdout, result.stderr)
    if detail is not None:
        assert detail in result.stderr.decode(), (argv, detail, result.stderr)
    return result.stdout if raw else result.stdout.decode()


def elf():
    # ELF64 AArch64 PIE, with one GLIBC version need and a system interpreter.
    base = 0x400000
    interpreter = b"/lib/ld-linux-aarch64.so.1\0"
    strings = b"\0libc.so.6\0GLIBC_2.17\0"
    interp_at, dynamic_at, strings_at, versions_at = 240, 288, 416, 512
    dynamic = ((1, 1), (5, base + strings_at), (10, len(strings)),
               (0x6FFFFFFE, base + versions_at), (0x6FFFFFFF, 1), (0, 0))
    data = bytearray(544)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", data, 16, 3, 183, 1)
    struct.pack_into("<Q", data, 32, 64)
    struct.pack_into("<HH", data, 54, 56, 3)
    for index, (segment, offset, address, size) in enumerate((
        (1, 0, base, len(data)),
        (3, interp_at, 0, len(interpreter)),
        (2, dynamic_at, 0, len(dynamic) * 16),
    )):
        struct.pack_into("<IIQQQQ", data, 64 + index * 56, segment, 0, offset, address, 0, size)
    data[interp_at:interp_at + len(interpreter)] = interpreter
    data[strings_at:strings_at + len(strings)] = strings
    for index, (tag, value) in enumerate(dynamic):
        struct.pack_into("<QQ", data, dynamic_at + index * 16, tag, value)
    struct.pack_into("<HHIII", data, versions_at, 1, 1, 1, 16, 0)
    struct.pack_into("<II", data, versions_at + 24, strings.index(b"GLIBC_2.17"), 0)
    return data


def macho():
    # MH_EXECUTE arm64 and a macOS LC_BUILD_VERSION with minimum OS 11.0.
    return struct.pack("<14I", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 24, 0, 0,
                       0x32, 24, 1, 11 << 16, 15 << 16, 0)


def write(path, data, mode):
    if path.exists():
        path.chmod(0o600)
    path.write_bytes(data)
    path.chmod(mode)


def package(ops, action, target, stage, output, *, rust_ops=None, **expect):
    options = ("--rust-ops", rust_ops) if rust_ops is not None else ()
    return command(PACKAGER, action, *options, ops, target, stage, output, **expect)


def make_stage(path, source, tree):
    path.mkdir()
    for name, value in (
        ("source-sha", source), ("tree-sha", tree),
        ("compiler-identity", "fixture C++ compiler"), ("linker-identity", "fixture linker"),
    ):
        (path / name).write_text(value + "\n")
    return path


def record_build_files(stage):
    lines = []
    for name in BINARIES:
        binary = stage / name
        digest = hashlib.sha256()
        with binary.open("rb") as content:
            for block in iter(lambda: content.read(1024 * 1024), b""):
                digest.update(block)
        lines.append(f"{digest.hexdigest()} {binary.stat().st_size} {name}\n")
    (stage / "build-files").write_text("".join(lines), encoding="ascii")


def pinned_file(source, path):
    return subprocess.check_output(["git", "-C", REPO, "cat-file", "blob", f"{source}:{path}"])


def check_manifest(root, source, tree, target, manifest, *, compiler="fixture C++ compiler",
                   linker="fixture linker"):
    assert manifest["schemaVersion"] == 2
    assert (manifest["sourceSha"], manifest["treeSha"], manifest["platform"]) == (source, tree, target)
    assert manifest["rustc"] == "not used (C++)"
    assert manifest["compiler"] == compiler
    assert manifest["linker"] == linker
    assert manifest["cargoLockSha256"] == hashlib.sha256(pinned_file(source, "native/Cargo.lock")).hexdigest()
    assert manifest["abiPolicySha256"] == hashlib.sha256(manifest["abiPolicy"].encode()).hexdigest()
    assert (root / "native-cycle").read_bytes() == pinned_file(source, "scripts/native-cycle")
    bridge = "ops/gateway-repair-bridge.mjs"
    assert (root / bridge).read_bytes() == pinned_file(source, "native/" + bridge)
    assert stat.S_IMODE((root / ".release.json").stat().st_mode) == 0o444

    policies = command("git", "-C", REPO, "ls-tree", "-r", "--name-only", source, "--", "native/policies")
    policy_hash = hashlib.sha256()
    expected_files = {*BINARIES, "native-cycle", bridge}
    for asset in sorted(policies.splitlines()):
        filename = asset[len("native/"):]
        expected_files.add(filename)
        content = pinned_file(source, asset)
        assert (root / filename).read_bytes() == content
        relative = filename[len("policies/"):].encode()
        for field in (relative, content):
            policy_hash.update(len(field).to_bytes(8, byteorder="big"))
            policy_hash.update(field)
    assert manifest["policySha256"] == policy_hash.hexdigest()

    paths = [entry["path"] for entry in manifest["files"]]
    assert paths == sorted(expected_files), paths
    binary_entries = {entry["path"]: entry for entry in manifest["binaries"]}
    assert binary_entries.keys() == set(BINARIES)
    for entry in manifest["files"]:
        file = root / entry["path"]
        content = file.read_bytes()
        assert entry["bytes"] == len(content), entry
        assert entry["sha256"] == hashlib.sha256(content).hexdigest(), entry
        assert entry["executable"] == bool(file.stat().st_mode & 0o111), entry
        if entry["path"] in binary_entries:
            abi_entry = binary_entries[entry["path"]]
            assert (abi_entry["bytes"], abi_entry["sha256"]) == (entry["bytes"], entry["sha256"])


def changed_field(payload, key, before, after):
    anchor = f'"{key}": {json.dumps(before)}'.encode()
    assert anchor in payload
    return payload.replace(anchor, f'"{key}": {json.dumps(after)}'.encode(), 1)


def reject_tampering(root, verify, target, manifest):
    path = root / ".release.json"
    original = path.read_bytes()
    for key in ("sourceSha", "treeSha", "compiler", "linker", "policySha256", "abiPolicySha256"):
        write(path, changed_field(original, key, manifest[key], "different"), 0o444)
        verify(detail="staged files or provenance differ")
    binary = manifest["binaries"][0]
    for key in ("sha256", "bytes"):
        write(path, changed_field(original, key, binary[key], 1 if key == "bytes" else "0" * 64), 0o444)
        verify(detail="staged files or provenance differ")
    abi = binary["abi"]
    write(path, changed_field(original, "architecture", abi["architecture"], "x86_64"), 0o444)
    verify(detail="staged files or provenance differ")
    write(path, original, 0o444)

    helper = root / "run-helper"
    original = helper.read_bytes()
    write(helper, original[:-1] + b"!", 0o555)
    verify(detail="staged files or provenance differ")
    wrong_arch = bytearray(original)
    if target == "linux-arm64":
        struct.pack_into("<H", wrong_arch, 18, 62)
    else:
        struct.pack_into("<I", wrong_arch, 4, 0x01000007)
    write(helper, wrong_arch, 0o555)
    verify(detail="binary ABI does not match the release target")
    write(helper, original, 0o755)
    verify(detail="unexpected entry: run-helper")
    helper.chmod(0o555)

    canary = root / "watchdog-platform-canary"
    original = canary.read_bytes()
    canary.unlink()
    verify(detail="missing watchdog-platform-canary")
    canary.symlink_to(helper)
    verify(detail="unexpected entry: watchdog-platform-canary")
    canary.unlink()
    write(canary, original, 0o555)

    for filename, mode, error in (
        ("native-cycle", 0o755, "release file hash differs: native-cycle"),
        ("ops/gateway-repair-bridge.mjs", 0o444, "release file hash differs: ops/gateway-repair-bridge.mjs"),
        ("policies/macos/read.sb", 0o444, "identity differs from release pin or ABI policy"),
    ):
        path = root / filename
        original = path.read_bytes()
        write(path, bytes([original[0] ^ 1]) + original[1:], mode)
        verify(detail=error)
        if filename.startswith("policies/"):
            write(path, original + b"\n", mode)
            verify(detail="release file hash differs: " + filename)
        write(path, original, mode)
    extra = root / "unexpected-empty-directory"
    extra.mkdir()
    verify(detail="unexpected entry: unexpected-empty-directory")
    extra.rmdir()
    for mode in (0o775, 0o757):
        root.chmod(mode)
        verify(detail="unexpected entry")
    root.chmod(0o755)


def synthetic_bundles(ops, work, source, tree):
    command(PACKAGER, code=64, detail="required")
    for target, fixture, floor_field, floor in (
        ("linux-arm64", bytes(elf()), "maxGlibc", "2.17"),
        ("macos-arm64", macho(), "macosMinimumOs", "11.0"),
    ):
        build = make_stage(work / f"inputs-{target}", source, tree)
        for name in BINARIES:
            write(build / name, fixture + name.encode(), 0o755)
        record_build_files(build)
        output = work / "packages" / source / target
        package(ops, "create", "unsupported", build, output, code=64, detail="invalid choice")
        package(ops, "create", target, build, work / target, code=64, detail="OUTPUT_DIR must end")
        assert package(ops, "create", target, build, output).strip() == str(output)
        verified = package(ops, "verify", target, build, output)
        manifest = json.loads(verified)
        assert manifest == json.loads((output / ".release.json").read_bytes())
        check_manifest(output, source, tree, target, manifest)
        for binary in manifest["binaries"]:
            assert binary["abi"][floor_field] == floor, binary

        home = work / "fixture-home"
        second = home / RELEASES / source / target
        package(ops, "create", target, build, second)
        assert (output / ".release.json").read_bytes() == (second / ".release.json").read_bytes()
        legacy_verify = command(ops, "verify", home, source, manifest["policySha256"], target)
        assert json.loads(legacy_verify) == manifest
        package(ops, "create", target, build, output, code=65, detail="bundle already exists")

        def reject(**expect):
            return package(ops, "verify", target, build, output, code=66, **expect)

        reject_tampering(output, reject, target, manifest)
        assert package(ops, "verify", target, build, output) == verified

        # Even a valid new manifest must refer to the explicitly supplied binary inputs.
        forged = work / "changed-build" / source / target
        helper = build / "run-helper"
        original = helper.read_bytes()
        write(helper, original + b"!", 0o755)
        package(ops, "create", target, build, forged, code=66, detail="build inputs differ")
        assert not forged.exists()
        record_build_files(build)
        package(ops, "create", target, build, forged)
        write(helper, original, 0o755)
        record_build_files(build)
        package(ops, "verify", target, build, forged, code=66, detail="bundle binary differs")

        wrong = work / "failed-bundles" / source / target
        write(helper, macho() if target == "linux-arm64" else elf(), 0o755)
        package(ops, "create", target, build, wrong, code=66, detail="binary ABI does not match")
        assert not wrong.exists() and not list(wrong.parent.glob(".cpp-package-*"))
        write(helper, original, 0o755)
        (build / "tree-sha").write_text("0" * 40 + "\n")
        package(ops, "create", target, build, wrong, code=66, detail="tree-sha differs")
        (build / "tree-sha").write_text(tree + "\n")

        disagreeing = work / "disagreeing-verifier"
        write(disagreeing, b"#!/bin/sh\nprintf '%s\\n' '{}'\n", 0o755)
        package(ops, "create", target, build, wrong, rust_ops=disagreeing,
                code=66, detail="Rust and C++ disagree on the manifest bytes")
        assert not wrong.exists() and not list(wrong.parent.glob(".cpp-package-*"))
        package(ops, "create", target, build, wrong, rust_ops=ops,
                code=66, detail="the Rust and C++ verifiers must be distinct")

        untrusted = build / "watchdog-native-ops"
        write(untrusted, b"#!/bin/sh\necho candidate-invoked >&2\nexit 97\n", 0o755)
        package(untrusted, "create", target, build, wrong, code=66, detail="OPS_BIN must be outside")
        package(ops, "create", target, build, wrong, rust_ops=untrusted,
                code=66, detail="OPS_BIN must be outside")
        alias = work / "outside-verifier"
        os.link(untrusted, alias)
        package(alias, "create", target, build, wrong, code=66, detail="OPS_BIN aliases")
        package(ops, "create", target, build, wrong, rust_ops=alias, code=66, detail="OPS_BIN aliases")
        alias.unlink()


def check_native_header(path, target):
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_mode & 0o111, f"{path}: expected a regular executable"
    with path.open("rb") as binary:
        header = binary.read(64)
    if target == "linux-arm64":
        assert len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01", f"{path}: expected ELF64 LE"
        assert struct.unpack_from("<HHI", header, 16) == (3, 183, 1), f"{path}: expected AArch64 ET_DYN"
        entry, phoff = struct.unpack_from("<QQ", header, 24)
        ehsize, phsize, phnum = struct.unpack_from("<HHH", header, 52)
        assert entry and ehsize == 64 and phsize == 56 and phnum, f"{path}: invalid ELF executable header"
        assert 64 <= phoff <= info.st_size - phsize * phnum, f"{path}: invalid ELF program header table"
    else:
        assert target == "macos-arm64", target
        assert len(header) >= 32, f"{path}: truncated Mach-O header"
        magic, cpu, _, file_type, count, size, _, _ = struct.unpack_from("<8I", header)
        assert (magic, cpu, file_type) == (0xFEEDFACF, 0x0100000C, 2), f"{path}: expected arm64 MH_EXECUTE"
        assert count and count * 8 <= size <= info.st_size - 32, f"{path}: invalid Mach-O load commands"


def check_linux_release_link(artifact):
    report = command("/usr/bin/env", "LC_ALL=C", "/usr/bin/aarch64-linux-gnu-readelf", "-Wds", artifact)
    # Both shared objects and PIE have ELF type ET_DYN. The fleet linker also
    # marks each of these four executables with DF_1_PIE in its dynamic table.
    assert re.search(r"\(FLAGS_1\)\s+Flags:[^\n]*\bPIE\b", report), artifact
    dynamic, symtab, static = report.partition("Symbol table '.symtab'")
    assert symtab and "__stack_chk_guard" not in dynamic, artifact
    assert re.search(r"\bUND\s+__stack_chk_fail@GLIBC_", dynamic), artifact
    guard = re.search(r"\b([0-9a-f]+)\s+65536\s+OBJECT\s+(?:LOCAL\s+DEFAULT|GLOBAL\s+HIDDEN)"
                      r"\s+\d+\s+__stack_chk_guard$", static, re.M)
    assert guard and int(guard[1], 16) % 65536 == 0, artifact


def version(value):
    assert re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?", value), value
    major, minor, *patch = (int(part) for part in value.split("."))
    return major, minor, patch[0] if patch else 0


def check_abi_policy(artifact, target, abi, macos_version):
    check_native_header(artifact, target)
    assert abi["rpath"] == abi["runpath"] == [], (artifact, abi)
    if target == "linux-arm64":
        assert (abi["format"], abi["architecture"], abi["fileType"]) == ("elf", "aarch64", "pie-executable"), abi
        assert abi["dynamic"] is True and abi["interpreter"] == "/lib/ld-linux-aarch64.so.1", abi
        assert abi["needed"] and set(abi["needed"]) <= LINUX_SYSTEM_LIBRARIES, abi
        glibc_needs = [version(item) for item in abi["glibcVersions"]]
        assert glibc_needs and max(glibc_needs) == version(abi["maxGlibc"]), abi
        assert max(glibc_needs)[:2] <= (2, 36), abi
        check_linux_release_link(artifact)
    else:
        assert (abi["format"], abi["architecture"], abi["fileType"]) == ("macho", "arm64", "executable"), abi
        assert abi["macosPlatform"] == "macos" and version(abi["macosMinimumOs"]) <= macos_version, abi
        assert all(path.startswith(MACOS_SYSTEM_PREFIXES) for path in abi["macosDylibs"]), abi


def accept_fleet_bundle(ops, work, build, source, tree, rust_ops, *, target="linux-arm64", output=None):
    release = RELEASES / source / target
    if output is None:
        output = work / "home" / release
        created = package(ops, "create", target, build, output, rust_ops=rust_ops)
        assert created.strip() == str(output)

    sealed = (output / ".release.json").read_bytes()
    if rust_ops is not None:
        assert not ops.samefile(rust_ops), "the Rust and C++ verifiers must be distinct"
        rust_ops = rust_ops.resolve(strict=True)
        for directory in (build, output):
            assert directory.resolve() not in rust_ops.parents, "Rust verifier must be outside the candidate"
            assert not any(rust_ops.samefile(directory / name) for name in BINARIES), "Rust verifier aliases a candidate"
        absolute = output.absolute()
        assert absolute.parts[-len(release.parts):] == release.parts, absolute
        home = absolute.parents[len(release.parts) - 1]
        policy = json.loads(sealed)["policySha256"]
        rust_verified = command(rust_ops, "verify", home, source, policy, target, raw=True)
        rust_abi = {name: command(rust_ops, "abi", output / name, target, raw=True) for name in BINARIES}
    verified = package(ops, "verify", target, build, output, raw=True)
    if rust_ops is not None:
        assert verified == rust_verified, "Rust and C++ disagree on the manifest bytes"
    manifest = json.loads(verified)
    assert manifest == json.loads(sealed)
    check_manifest(output, source, tree, target, manifest,
                   compiler=(build / "compiler-identity").read_text().strip(),
                   linker=(build / "linker-identity").read_text().strip())
    paths = {entry["path"] for entry in manifest["files"]}
    assert len(paths) == 12, paths
    actual = {path.relative_to(output).as_posix() for path in output.rglob("*") if path.is_file()}
    assert actual == paths | {".release.json"}, actual
    macos_version = version(command("/usr/bin/sw_vers", "-productVersion").strip()) if target == "macos-arm64" else None
    for binary in manifest["binaries"]:
        name = binary["path"]
        artifact = output / name
        if rust_ops is not None:
            cpp_abi = command(ops, "abi", artifact, target, raw=True)
            assert cpp_abi == rust_abi[name], f"Rust and C++ disagree on the ABI bytes for {name}"
            assert json.loads(cpp_abi) == binary["abi"], name
        check_abi_policy(artifact, target, binary["abi"], macos_version)

    tampered_home = work / "tampered-home"
    tampered = tampered_home / release
    shutil.copytree(output, tampered)
    path = tampered / "run-helper"
    original = path.read_bytes()
    write(path, original[:-1] + bytes([original[-1] ^ 1]), 0o555)
    if rust_ops is not None:
        command(rust_ops, "verify", tampered_home, source, manifest["policySha256"], target,
                code=64, detail="release file hash differs: run-helper")
    package(ops, "verify", target, build, tampered, code=66, detail="staged files or provenance differ")
    assert package(ops, "verify", target, build, output, raw=True) == verified
    assert (output / ".release.json").read_bytes() == sealed
    print(f"Verified 12 {target} payload files and refused a same-size binary change for {source}")


def actual_artifacts(ops, work, source, tree, args, require_package):
    target, *artifacts = args
    build = make_stage(work / "artifact-stage", source, tree)
    refused = []
    for name, artifact in zip(BINARIES, artifacts):
        check_native_header(Path(artifact), target)
        shutil.copyfile(artifact, build / name)
        (build / name).chmod(0o755)
        report = subprocess.run([ops, "abi", artifact, target], capture_output=True, text=True, timeout=45)
        if report.returncode == 64:
            reason = report.stderr.strip()
            expected = {ABI_ERROR + detail for detail in TOOLCHAIN_ABI_REFUSALS[target]}
            assert reason in expected, (name, reason)
            refused.append((name, reason))
        else:
            assert report.returncode == 0, report.stderr
            evidence = json.loads(report.stdout)
            floor = evidence["maxGlibc"] if target == "linux-arm64" else evidence["macosMinimumOs"]
            assert floor, (name, evidence)
            print(name, floor)
    record_build_files(build)
    output = work / "artifact-package" / source / target
    if refused:
        for name, reason in refused:
            print(f"{name}: {reason}")
        package(ops, "create", target, build, output, code=66, detail=refused[0][1])
        assert not output.exists() and not list(output.parent.glob(".cpp-package-*"))
        assert not require_package, "the Linux fleet Release must package all four real applications"
    elif require_package:
        accept_fleet_bundle(ops, work, build, source, tree, rust_ops=None)
    else:
        package(ops, "create", target, build, output)
        manifest = json.loads(package(ops, "verify", target, build, output))
        check_manifest(output, source, tree, target, manifest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ops", type=Path)
    parser.add_argument("build_dir", type=Path)
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--artifacts", nargs=5)
    inputs.add_argument("--release-stage", type=Path)
    parser.add_argument("--rust-ops", type=Path)
    parser.add_argument("--release-target", choices=("linux-arm64", "macos-arm64"))
    parser.add_argument("--release-output", type=Path, help="verify the existing bundle under a fixture home's releases")
    parser.add_argument("--require-fleet-package", action="store_true")
    args = parser.parse_args()
    if (args.rust_ops is None) != (args.release_stage is None):
        parser.error("--release-stage and --rust-ops are required together")
    if (args.release_target or args.release_output) and not args.release_stage:
        parser.error("--release-target and --release-output require --release-stage")
    if args.require_fleet_package and (not args.artifacts or args.artifacts[0] != "linux-arm64"):
        parser.error("--require-fleet-package requires Linux --artifacts")
    with tempfile.TemporaryDirectory(prefix="bundle-test-", dir=args.build_dir) as temporary:
        work = Path(temporary).resolve()
        if args.release_stage:
            source = (args.release_stage / "source-sha").read_text().strip()
            tree = (args.release_stage / "tree-sha").read_text().strip()
            accept_fleet_bundle(args.ops, work, args.release_stage, source, tree, args.rust_ops,
                                target=args.release_target or "linux-arm64", output=args.release_output)
            return
        source = command("git", "-C", REPO, "rev-parse", "HEAD").strip()
        tree = command("git", "-C", REPO, "rev-parse", f"{source}^{{tree}}").strip()
        if args.artifacts:
            actual_artifacts(args.ops, work, source, tree, args.artifacts, args.require_fleet_package)
        else:
            synthetic_bundles(args.ops, work, source, tree)


if __name__ == "__main__":
    main()
