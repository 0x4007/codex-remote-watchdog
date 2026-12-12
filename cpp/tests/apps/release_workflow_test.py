"""Check the fleet release workflow without dispatching it. Requires PyYAML."""

from pathlib import Path
import re
import subprocess

import yaml


ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = ROOT / ".github/workflows/cpp-release.yml"
CHECKOUT = "actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd"
UPSTREAM = "0x4007/codex-remote-watchdog"
CPP_REFERENCE = "9f6da9fd81455e139ae7938964821a09e52dc434"
SAMPLER_TEST = "python3 -B cpp/tests/apps/release_measure_cycle_test.py"
DRY_RUN = """scripts/cpp-measure-cycle --dry-run "$release_root" 2 <<'JSON'"""

RUST_BUILD = ('CARGO_TARGET_DIR="$work/rust-verifier" cargo build --offline --locked --jobs 2 '
              '--manifest-path native/Cargo.toml --bin watchdog-native-ops')
CPP_CONFIGURE = ('cmake -S cpp --preset "${RELEASE_TARGET}-debug" -B "$work/cpp-verifier" '
                 '-DWATCHDOG_BUILD_TESTS=OFF -DOPENSSL_USE_STATIC_LIBS=TRUE')
CPP_BUILD = 'cmake --build "$work/cpp-verifier" --parallel 2 --target watchdog-native-ops'
LINUX_CONFIGURE = 'scripts/cpp-configure-linux-release "$work/debs" "$work/release"'
MAC_CONFIGURE = ('cmake -S cpp --preset macos-arm64-release -B "$work/release/build" '
                 '-DWATCHDOG_BUILD_TESTS=OFF -DOPENSSL_USE_STATIC_LIBS=TRUE '
                 '-DCMAKE_OSX_DEPLOYMENT_TARGET="$MACOSX_DEPLOYMENT_TARGET"')

STAGE = 'stage=$(scripts/cpp-build-stage "$work/release/build" "$work/compiler-output")'
CREATE = 'scripts/cpp-package create --rust-ops "$rust_ops" "$cpp_ops" "$target" "$stage" "$output"'
RUST_VERIFY = '"$rust_ops" verify "$work/home" "$source" "$policy" "$target" > "$work/rust-manifest.json"'
CPP_VERIFY = 'scripts/cpp-package verify "$cpp_ops" "$target" "$stage" "$output" > "$work/cpp-manifest.json"'
COMPARE = 'cmp "$work/rust-manifest.json" "$work/cpp-manifest.json"'
ACCEPT = ('python3 -B cpp/tests/apps/bundle_test.py "$cpp_ops" "$work" '
          '--release-stage "$stage" --rust-ops "$rust_ops" '
          '--release-target "$target" --release-output "$unpacked/$source/$target"')
ARCHIVE = 'COPYFILE_DISABLE=1 tar -czf "$artifact/$archive" -C "$releases" "$source/$target"'


def shell_lines(script):
    joined = re.sub(r"\\\n[ \t]*", "", script)
    return [line.strip() for line in joined.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def in_order(lines, *commands):
    previous = -1
    for command in commands:
        assert lines.count(command) == 1, f"expected one command: {command}"
        position = lines.index(command)
        assert position > previous, f"out-of-order command: {command}"
        previous = position


def check_job(target, job):
    steps = job["steps"]
    assert job["env"]["RELEASE_TARGET"] == target
    for item in [job, *steps]:
        assert "if" not in item and "continue-on-error" not in item, item.get("name")
        if "uses" in item:
            assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", item["uses"]), item["uses"]
    checkouts = [s["with"] for s in steps if s.get("uses") == CHECKOUT]
    assert checkouts == [
        {"path": "candidate", "persist-credentials": False},
        {"path": "rust-main", "persist-credentials": False, "repository": UPSTREAM, "ref": "refs/heads/main"},
        {"path": "cpp-verifier", "persist-credentials": False, "repository": UPSTREAM, "ref": CPP_REFERENCE},
    ]
    assert all(step.get("uses") == CHECKOUT for step in steps[:3])

    scripts = [s["run"] for s in steps if "run" in s]
    for script in scripts:
        subprocess.run(["bash", "-n"], input=script, text=True, check=True)
    lines = [line for script in scripts for line in shell_lines(script)]
    assert [line for line in lines if "scripts/cpp-measure-cycle" in line] == [DRY_RUN]
    assert not any("/native-cycle" in line for line in lines)

    build, = [s for s in steps if RUST_BUILD in shell_lines(s.get("run", ""))]
    assert build["working-directory"] == "cpp-verifier"
    in_order(shell_lines(build["run"]), 'cd "$GITHUB_WORKSPACE/rust-main" || exit', RUST_BUILD,
             ")", CPP_CONFIGURE, CPP_BUILD)

    if target == "linux-arm64":
        assert job["runs-on"] == "ubuntu-26.04-arm"
        in_order(lines, 'test "$ID" = ubuntu', 'test "$VERSION_ID" = 26.04',
                 'test "$(uname -m)" = aarch64', LINUX_CONFIGURE)
        assert "/usr/bin/python3 -B cpp/tests/apps/release_workflow_test.py" in lines
        configure = LINUX_CONFIGURE
    else:
        assert job["runs-on"] == "macos-15"
        assert job["env"]["MACOSX_DEPLOYMENT_TARGET"] == "14.0"
        assert (job["env"]["CC"], job["env"]["CXX"]) == ("/usr/bin/clang", "/usr/bin/clang++")
        in_order(lines, 'test "$(uname -m)" = arm64', '"$CC" --version | grep \'^Apple clang version \'',
                 MAC_CONFIGURE)
        configure = MAC_CONFIGURE

    # Bind both executables to the independent builds. A second assignment or
    # an extra package invocation can otherwise undo a correct-looking command.
    for name, binding in (("rust_ops", "$work/rust-verifier/debug/watchdog-native-ops"),
                          ("cpp_ops", "$work/cpp-verifier/watchdog-native-ops"),
                          ("target", "$RELEASE_TARGET"), ("output", "$releases/$source/$target")):
        assert [line for line in lines if line.startswith(name + "=")] == [f'{name}="{binding}"']
    assert [line for line in lines if "watchdog-native-ops" in line] == [
        RUST_BUILD, CPP_BUILD, 'rust_ops="$work/rust-verifier/debug/watchdog-native-ops"',
        'cpp_ops="$work/cpp-verifier/watchdog-native-ops"',
    ], "an executable is being built, copied or invoked outside the independent verifier paths"
    assert [line for line in lines if "scripts/cpp-package " in line] == [CREATE, CPP_VERIFY]
    package_step, = [s for s in steps if STAGE in shell_lines(s.get("run", ""))]
    assert "working-directory" not in package_step
    in_order(lines, CPP_BUILD, configure, DRY_RUN, SAMPLER_TEST, STAGE, 'source=$(cat "$stage/source-sha")',
             'test "$source" = "$GITHUB_SHA"', 'releases="$work/home/.local/lib/codex-remote-watchdog/releases"',
             'output="$releases/$source/$target"', CREATE, RUST_VERIFY, CPP_VERIFY, COMPARE,
             'artifact="$work/artifact"', 'archive="watchdog-cpp-$source-$target.tar.gz"', ARCHIVE,
             'unpacked="$work/unpacked/.local/lib/codex-remote-watchdog/releases"',
             'tar -xzpf "$artifact/$archive" -C "$unpacked"',
             'cmp "$output/.release.json" "$unpacked/$source/$target/.release.json"', ACCEPT,
             'shasum -a 256 "$archive" > "$archive.sha256"', 'shasum -a 256 -c "$archive.sha256"')
    upload, = [s for s in steps if s.get("uses", "").startswith("actions/upload-artifact@")]
    assert steps.index(upload) > steps.index(package_step)
    settings = upload["with"]
    assert settings["path"] == "${{ runner.temp }}/watchdog-release/artifact/"
    assert (settings["if-no-files-found"], settings["retention-days"]) == ("error", 14)


def check_workflow(workflow):
    assert workflow["on"] == {
        "pull_request": {"branches": ["cpp-port", "main"]},
        "push": {"branches": ["cpp-port", "main"]},
        "workflow_dispatch": None,
    }
    assert workflow["permissions"] == {"contents": "read"}
    assert workflow["defaults"]["run"] == {"working-directory": "candidate", "shell": "bash"}
    jobs = workflow["jobs"]
    assert set(jobs) == {"linux-arm64", "macos-arm64"}
    for target, job in jobs.items():
        check_job(target, job)


if __name__ == "__main__":
    check_workflow(yaml.safe_load(WORKFLOW.read_text()))
    print("Linux and macOS release workflow contracts passed")
