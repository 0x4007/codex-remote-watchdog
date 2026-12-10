#!/usr/bin/env python3
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "native-install"
SHA = "a" * 40
OTHER_SHA = "b" * 40
POLICY = "c" * 64
TARGETS = {"pi": "linux-arm64", "mac": "macos-arm64", "vps": "linux-arm64"}
ACTUAL_VERIFIER = Path("/tmp/watchdog-audit-20261019/target-release-abi/debug/watchdog-native-ops")
ACTUAL_VERIFIER_SHA = "c0c6cb786ebdda96fcee40472651b679cf2667f6ce03f7dfb2761af98ee7be75"
ACTUAL_HOME = Path("/tmp/watchdog-audit-20261019/release-abi-verification/fixture/home")
ACTUAL_SHA = "1" * 40
ACTUAL_TARGET = "macos-arm64"
ACTUAL_POLICY = "fc6236938ee4b956dde3d1634061daa2e542f051100d8eccbf6d23e238f5e0bd"
ACTUAL_MANIFEST_SHA = "85480fa2e9593a1d1d3ca23ac0c9f99e8c01493de7d650c5860ffc441638519e"
VERBS = [
    "inspect", "probe", "cycle", "validate", "validate-all", "refresh-profile",
    "adopt", "export", "import", "recover", "restart-daemon", "logs", "update",
    "config-ensure", "gateway-reload", "gateway-pool", "gateway-pool-repair",
]


def write_bundle(root: Path, sha=SHA, target="linux-arm64", policy=POLICY, manifest_extra=None):
    bundle = root / sha / target
    (bundle / "policies").mkdir(parents=True)
    (bundle / "ops").mkdir()
    for name in ["run-controller", "run-helper", "watchdog-native-ops", "native-cycle"]:
        (bundle / name).write_bytes(("fixture-" + name).encode())
        (bundle / name).chmod(0o755)
    (bundle / "run-helper").write_text("\n".join(VERBS) + "\n")
    (bundle / "policies" / "read.sb").write_text("(version 1)\n")
    (bundle / "ops" / "gateway-repair-bridge.mjs").write_text("// fixture\n")
    manifest = {
        "schemaVersion": 2,
        "sourceSha": sha,
        "treeSha": "d" * 40,
        "platform": target,
        "policySha256": policy,
    }
    if manifest_extra:
        manifest.update(manifest_extra)
    (bundle / ".release.json").write_text(json.dumps(manifest) + "\n")
    return bundle


def write_fake_ops(home: Path):
    ops = home / ".local/lib/codex-remote-watchdog/tools/watchdog-native-ops"
    ops.parent.mkdir(parents=True)
    ops.write_text(r'''#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$OPS_LOG"
command=$1
shift
case "$command" in
  verify)
    exit "${OPS_VERIFY_EXIT:-0}"
    ;;
  select)
    home=$1; sha=$2; policy=$3; target=$4; expected=$5; expected_policy=$6
    [ "$policy" = "$expected_policy" ] || exit 64
    if [ "${OPS_CAS_FAIL:-0}" = 1 ]; then exit 64; fi
    if [ "${OPS_CREATE_CURRENT:-0}" = 1 ]; then
      base="$home/.local/lib/codex-remote-watchdog"
      release="$base/releases/$sha/$target"
      tmp="$base/.current.test.$$"
      ln -s "$release" "$tmp"
      mv -f "$tmp" "$base/current"
    fi
    ;;
  rollback)
    exit "${OPS_ROLLBACK_EXIT:-0}"
    ;;
  *) exit 64 ;;
esac
''')
    ops.chmod(0o755)
    return ops


def write_actual_ssh(bin_dir: Path, home: Path, transport: Path):
    bin_dir.mkdir()
    ssh = bin_dir / "ssh"
    ssh.write_text(r'''#!/usr/bin/python3
import json,os,subprocess,sys
from pathlib import Path
args=sys.argv[1:]
assert args[-2]=="nv@m1.local",args
original=args[-1]
assert "/Users/nv/.local/lib/codex-remote-watchdog" in original
home=os.environ["FIXTURE_HOME"]
mapped=original.replace("/Users/nv",home)
Path(os.environ["FIXTURE_SCRIPT"]).write_text(json.dumps({"argv":args,"original":original,"mapped":mapped},indent=2)+"\n")
raise SystemExit(subprocess.run(["/bin/sh","-ec",mapped],stdin=sys.stdin.buffer).returncode)
''')
    ssh.chmod(0o755)
    return ssh


def write_fake_ssh(bin_dir: Path):
    bin_dir.mkdir()
    ssh = bin_dir / "ssh"
    ssh.write_text(r'''#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$SSH_LOG"
cat >/dev/null 2>&1 || true
exit "${SSH_EXIT:-0}"
''')
    ssh.chmod(0o755)
    return ssh


def write_collision_ssh(bin_dir: Path):
    bin_dir.mkdir(exist_ok=True)
    ssh = bin_dir / "ssh"
    ssh.write_text(r'''#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$SSH_LOG"
script=
for arg do script=$arg; done
home=${FIXTURE_HOME:?}
mapped=$(printf '%s\n' "$script" | sed "s#/Users/nv#$home#g")
base="$home/.local/lib/codex-remote-watchdog"
collision="$base/.verify.$$"
printf '%s\n' "$collision" > "$COLLISION_LOG"
case "${COLLIDE_KIND:?}" in
  directory)
    mkdir "$collision"
    printf '%s\n' 'directory-sentinel' > "$collision/sentinel"
    ;;
  file)
    printf '%s\n' 'file-sentinel' > "$collision"
    ;;
  symlink|broken-symlink)
    ln -s "${COLLIDE_TARGET:?}" "$collision"
    ;;
  *) echo "unsupported fixture collision" >&2; exit 90 ;;
esac
eval "$mapped"
''')
    ssh.chmod(0o755)
    return ssh


def write_payload_ssh(bin_dir: Path):
    bin_dir.mkdir(exist_ok=True)
    ssh = bin_dir / "ssh"
    ssh.write_text(r'''#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$SSH_LOG"
script=
for arg do script=$arg; done
home=${FIXTURE_HOME:?}
mapped=$(printf '%s\n' "$script" | sed "s#/Users/nv#$home#g")
cat > "$TRANSPORT_ARCHIVE"
/bin/sh -ec "$mapped" < "$TRANSPORT_ARCHIVE"
''')
    ssh.chmod(0o755)
    return ssh


def write_remote_platform_ssh(bin_dir: Path):
    bin_dir.mkdir(exist_ok=True)
    ssh = bin_dir / "ssh"
    ssh.write_text(r'''#!/bin/bash
set -eu
printf '%s\n' "$*" >> "$SSH_LOG"
script=
for arg do script=$arg; done
home=${FIXTURE_HOME:?}
mapped=$(printf '%s\n' "$script" | sed "s#/Users/nv#$home#g")
cat > "$TRANSPORT_ARCHIVE"
uname() { printf '%s\n' "${FIXTURE_REMOTE_OS:?}"; }
function /usr/bin/tar {
  printf 'darwin-consumer %s\n' "$*" >> "$CONSUMER_TAR_LOG"
  command /usr/bin/tar "$@"
}
function /bin/tar {
  printf 'linux-consumer %s\n' "$*" >> "$CONSUMER_TAR_LOG"
  local dest=
  local prev=
  local arg
  for arg in "$@"; do
    if [ "$prev" = "-C" ]; then dest=$arg; fi
    prev=$arg
  done
  [ -n "$dest" ]
  command /usr/bin/tar --no-same-owner -p -xf - -C "$dest"
}
eval "$mapped" < "$TRANSPORT_ARCHIVE"
''')
    ssh.chmod(0o755)
    return ssh


def write_linux_sender(path: Path):
    path.write_text(f'''#!/bin/bash
set -eu
function /bin/tar {{
  printf 'linux-producer %s\n' "$*" >> "$PRODUCER_TAR_LOG"
  command /usr/bin/tar "$@"
}}
source "{SCRIPT}" "$@"
''')
    path.chmod(0o755)
    return path


class NativeInstallTest(unittest.TestCase):
    def setUp(self):
        self.temp = Path(tempfile.mkdtemp(prefix="watchdog-native-install-", dir="/tmp"))
        self.home = self.temp / "home"
        self.home.mkdir()
        self.ops = write_fake_ops(self.home)
        self.ops_log = self.temp / "ops.log"
        self.bin = self.temp / "bin"
        self.ssh = write_fake_ssh(self.bin)
        self.ssh_log = self.temp / "ssh.log"

    def tearDown(self):
        shutil.rmtree(self.temp, ignore_errors=True)

    def env(self, **extra):
        env = os.environ.copy()
        env.update({
            "HOME": str(self.home),
            "OPS_LOG": str(self.ops_log),
            "SSH_LOG": str(self.ssh_log),
            "PATH": str(self.bin) + os.pathsep + env.get("PATH", ""),
        })
        env.update({key: str(value) for key, value in extra.items()})
        return env

    def run_install(self, *args, **extra):
        return subprocess.run(
            [str(SCRIPT), *map(str, args)],
            cwd=ROOT,
            env=self.env(**extra),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def test_publish_pi_stages_verifies_and_selects_only_native_paths(self):
        bundle = write_bundle(self.temp / "bundle")
        result = self.run_install("publish", "pi", SHA, POLICY, "-", bundle, OPS_CREATE_CURRENT=1)
        self.assertEqual(result.returncode, 0, result.stderr)
        release = self.home / ".local/lib/codex-remote-watchdog/releases" / SHA / "linux-arm64"
        self.assertEqual((release / "run-helper").read_text().strip().splitlines(), VERBS)
        self.assertEqual(os.readlink(self.home / ".local/lib/codex-remote-watchdog/current"), str(release))
        calls = self.ops_log.read_text().splitlines()
        self.assertEqual(len(calls), 3)
        self.assertTrue(calls[0].startswith("verify "))
        self.assertIn(f" {SHA} {POLICY} linux-arm64", calls[0])
        self.assertEqual(calls[1], f"verify {self.home} {SHA} {POLICY} linux-arm64")
        self.assertEqual(calls[2], f"select {self.home} {SHA} {POLICY} linux-arm64 - {POLICY}")
        self.assertNotIn("host-helper", "".join(calls))
        self.assertIn('"action":"stage"', result.stdout)
        self.assertIn('"action":"verify"', result.stdout)
        self.assertIn('"action":"select"', result.stdout)
        self.assertIn('"action":"publish"', result.stdout)
        self.assertFalse(any((release.parent).glob(".stage.*")))

    def test_immutable_overwrite_and_failed_verify_leave_current_unchanged(self):
        first = write_bundle(self.temp / "bundle")
        first_run = self.run_install("publish", "pi", SHA, POLICY, "-", first, OPS_CREATE_CURRENT=1)
        self.assertEqual(first_run.returncode, 0, first_run.stderr)
        current = self.home / ".local/lib/codex-remote-watchdog/current"
        before = os.readlink(current)
        second = self.run_install("publish", "pi", SHA, POLICY, before, first, OPS_VERIFY_EXIT=64)
        self.assertEqual(second.returncode, 65)
        self.assertEqual(os.readlink(current), before)

        second_bundle = write_bundle(self.temp / "bundle2", sha=OTHER_SHA)
        failed = self.run_install("publish", "pi", OTHER_SHA, POLICY, before, second_bundle, OPS_VERIFY_EXIT=64)
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(os.readlink(current), before)
        self.assertFalse((self.home / ".local/lib/codex-remote-watchdog/releases" / OTHER_SHA / "linux-arm64").exists())

    def test_preflight_rejects_wrong_source_target_policy_symlink_and_nonregular(self):
        cases = []
        wrong_parent = write_bundle(self.temp / "bundle3", sha=OTHER_SHA)
        cases.append((wrong_parent, SHA, POLICY, 66))
        wrong_target = write_bundle(self.temp / "bundle4", target="macos-arm64")
        cases.append((wrong_target, SHA, POLICY, 66))
        wrong_policy = write_bundle(self.temp / "bundle5", policy="e" * 64)
        cases.append((wrong_policy, SHA, POLICY, 66))

        symlink = write_bundle(self.temp / "bundle6")
        (symlink / "link").symlink_to(symlink / "run-helper")
        cases.append((symlink, SHA, POLICY, 66))

        fifo = write_bundle(self.temp / "bundle7")
        os.mkfifo(fifo / "pipe")
        cases.append((fifo, SHA, POLICY, 66))

        oversized = write_bundle(self.temp / "bundle8")
        for index in range(520):
            (oversized / f"extra-{index:03d}").write_text("x")
        cases.append((oversized, SHA, POLICY, 66))

        for bundle, sha, policy, expected in cases:
            result = self.run_install("stage", "pi", sha, policy, bundle)
            self.assertEqual(result.returncode, expected, (bundle, result.stdout, result.stderr))
        self.assertFalse(self.ops_log.exists())

    def test_expected_current_cas_and_stage_failure_leave_current_unchanged(self):
        first = write_bundle(self.temp / "bundle")
        ok = self.run_install("publish", "pi", SHA, POLICY, "-", first, OPS_CREATE_CURRENT=1)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        current = self.home / ".local/lib/codex-remote-watchdog/current"
        before = os.readlink(current)
        second = write_bundle(self.temp / "bundle2", sha=OTHER_SHA)
        refused = self.run_install(
            "publish", "pi", OTHER_SHA, POLICY, "-", second, OPS_CAS_FAIL=1
        )
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(os.readlink(current), before)

    def test_bounded_stage_failure_leaves_current_and_operations_unchanged(self):
        first = write_bundle(self.temp / "bundle")
        ok = self.run_install("publish", "pi", SHA, POLICY, "-", first, OPS_CREATE_CURRENT=1)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        current = self.home / ".local/lib/codex-remote-watchdog/current"
        before = os.readlink(current)
        self.ops_log.unlink()
        fake_uname = self.bin / "uname"
        fake_uname.write_text("#!/bin/sh\nprintf '%s\\n' UnsupportedOS\nexit 0\n")
        fake_uname.chmod(0o755)
        second = write_bundle(self.temp / "bundle2", sha=OTHER_SHA)
        failed = self.run_install("stage", "pi", OTHER_SHA, POLICY, second)
        self.assertEqual(failed.returncode, 66, failed.stderr)
        self.assertIn("unsupported archive producer OS", failed.stderr)
        self.assertEqual(os.readlink(current), before)
        self.assertFalse((self.home / ".local/lib/codex-remote-watchdog/releases" / OTHER_SHA).exists())
        self.assertFalse(self.ops_log.exists())

    def test_preexisting_verify_home_collisions_are_preserved(self):
        self.ssh = write_collision_ssh(self.bin)
        bundle = write_bundle(self.temp / "collision-bundle", target="macos-arm64")
        base = self.home / ".local/lib/codex-remote-watchdog"
        target = self.temp / "collision-target"
        target.write_text("target-sentinel\n")
        target.chmod(0o400)
        broken_target = self.temp / "broken-target"
        self.assertFalse(broken_target.exists())
        cases = [
            ("directory", None),
            ("file", None),
            ("symlink", target),
            ("broken-symlink", broken_target),
        ]
        for kind, collision_target in cases:
            if self.ops_log.exists():
                self.ops_log.unlink()
            collision_log = self.temp / f"collision-{kind}.path"
            extra = {
                "FIXTURE_HOME": str(self.home),
                "COLLIDE_KIND": kind,
                "COLLISION_LOG": str(collision_log),
            }
            if collision_target is not None:
                extra["COLLIDE_TARGET"] = str(collision_target)
            result = self.run_install("stage", "mac", SHA, POLICY, bundle, **extra)
            self.assertEqual(result.returncode, 66, (kind, result.stderr))
            collision = Path(collision_log.read_text().strip())
            self.assertEqual(collision.parent, base)
            self.assertTrue(collision.name.startswith(".verify."))
            self.assertTrue(os.path.lexists(collision), kind)
            if kind == "directory":
                self.assertTrue(collision.is_dir())
                self.assertEqual((collision / "sentinel").read_text(), "directory-sentinel\n")
            elif kind == "file":
                self.assertTrue(collision.is_file())
                self.assertEqual(collision.read_text(), "file-sentinel\n")
            elif kind == "symlink":
                self.assertTrue(collision.is_symlink())
                self.assertEqual(os.readlink(collision), str(target))
                self.assertEqual(target.read_text(), "target-sentinel\n")
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o400)
            else:
                self.assertTrue(collision.is_symlink())
                self.assertEqual(os.readlink(collision), str(broken_target))
                self.assertFalse(broken_target.exists())
            self.assertFalse(self.ops_log.exists())
            self.assertFalse((base / "releases" / SHA / "macos-arm64").exists())

    def test_transport_preserves_nested_readonly_payload_without_mac_metadata(self):
        self.ssh = write_payload_ssh(self.bin)
        bundle = write_bundle(self.temp / "transport-bundle", target="macos-arm64")
        nested = bundle / "policies" / "nested"
        nested.mkdir()
        payload = nested / "read.sb"
        payload.write_text("(version 1)\n")
        xattr_cmd = shutil.which("xattr") if sys.platform == "darwin" else None
        if xattr_cmd:
            subprocess.run([xattr_cmd, "-w", "com.example.watchdog.transport", "fixture", str(payload)], check=True)
        payload.chmod(0o444)
        nested.chmod(0o555)
        archive = self.temp / "transport.tar"
        result = self.run_install(
            "stage", "mac", SHA, POLICY, bundle,
            FIXTURE_HOME=str(self.home),
            TRANSPORT_ARCHIVE=str(archive),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        release = self.home / ".local/lib/codex-remote-watchdog/releases" / SHA / "macos-arm64"
        copied = release / "policies" / "nested" / "read.sb"
        try:
            self.assertTrue(copied.is_file())
            self.assertEqual(copied.read_text(), "(version 1)\n")
            self.assertEqual(stat.S_IMODE(copied.stat().st_mode), 0o444)
            self.assertEqual(stat.S_IMODE((release / "policies" / "nested").stat().st_mode), 0o555)
            tar_cmd = ["/usr/bin/tar"] if sys.platform == "darwin" else ["/bin/tar"]
            members = subprocess.run(
                [*tar_cmd, "-tf", str(archive)], check=True, capture_output=True, text=True
            ).stdout.splitlines()
            self.assertTrue(any(member.rstrip("/").endswith("policies/nested/read.sb") for member in members))
            self.assertFalse(any(Path(member.rstrip("/")).name.startswith("._") for member in members))
            self.assertFalse(any("AppleDouble" in member for member in members))
            if xattr_cmd:
                listed = subprocess.run(
                    [xattr_cmd, "-l", str(copied)], capture_output=True, text=True, check=False
                )
                self.assertNotIn("com.example.watchdog.transport", listed.stdout)
        finally:
            for path, mode in (
                (nested, 0o755), (payload, 0o644),
                (release / "policies" / "nested", 0o755), (copied, 0o644),
            ):
                if path.exists():
                    path.chmod(mode)

    def add_nested_readonly_payload(self, bundle: Path):
        nested = bundle / "policies" / "nested"
        nested.mkdir()
        payload = nested / "read.sb"
        payload.write_text("(version 1)\n")
        payload.chmod(0o444)
        nested.chmod(0o555)
        return nested, payload

    def test_remote_platform_selection_is_destination_side(self):
        self.ssh = write_remote_platform_ssh(self.bin)
        base = self.home / ".local/lib/codex-remote-watchdog"

        # Mac sender -> Linux destination; the remote uname must win.
        bundle = write_bundle(self.temp / "mac-linux-bundle", target="macos-arm64")
        nested, payload = self.add_nested_readonly_payload(bundle)
        consumer_log = self.temp / "mac-linux-consumer.log"
        archive = self.temp / "mac-linux.tar"
        result = self.run_install(
            "stage", "mac", SHA, POLICY, bundle,
            FIXTURE_HOME=str(self.home),
            FIXTURE_REMOTE_OS="Linux",
            TRANSPORT_ARCHIVE=str(archive),
            CONSUMER_TAR_LOG=str(consumer_log),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = consumer_log.read_text()
        self.assertIn("linux-consumer --delay-directory-restore --no-same-owner --same-permissions -xf - -C ", lines)
        self.assertNotIn("darwin-consumer", lines)
        release = base / "releases" / SHA / "macos-arm64"
        copied = release / "policies" / "nested" / "read.sb"
        self.assertEqual(copied.read_text(), "(version 1)\n")
        self.assertEqual(stat.S_IMODE(copied.stat().st_mode), 0o444)
        self.assertEqual(stat.S_IMODE((release / "policies" / "nested").stat().st_mode), 0o555)
        for path, mode in ((nested, 0o755), (payload, 0o644), (release / "policies" / "nested", 0o755), (copied, 0o644)):
            if path.exists():
                path.chmod(mode)

        # Linux sender -> Mac destination; sender expansion must not win.
        (self.bin / "uname").write_text("#!/bin/sh\nprintf '%s\\n' Linux\n")
        (self.bin / "uname").chmod(0o755)
        sender = write_linux_sender(self.temp / "linux-sender")
        bundle2 = write_bundle(self.temp / "linux-mac-bundle", sha=OTHER_SHA, target="macos-arm64")
        nested2, payload2 = self.add_nested_readonly_payload(bundle2)
        consumer_log2 = self.temp / "linux-mac-consumer.log"
        archive2 = self.temp / "linux-mac.tar"
        producer_log = self.temp / "linux-mac-producer.log"
        result2 = subprocess.run(
            [str(sender), "stage", "mac", OTHER_SHA, POLICY, str(bundle2)],
            cwd=ROOT,
            env=self.env(
                FIXTURE_HOME=str(self.home),
                FIXTURE_REMOTE_OS="Darwin",
                TRANSPORT_ARCHIVE=str(archive2),
                CONSUMER_TAR_LOG=str(consumer_log2),
                PRODUCER_TAR_LOG=str(producer_log),
            ),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(result2.returncode, 0, result2.stderr)
        self.assertIn("linux-producer --format=ustar -C ", producer_log.read_text())
        self.assertIn("darwin-consumer --no-same-owner -p -xf - -C ", consumer_log2.read_text())
        self.assertNotIn("linux-consumer", consumer_log2.read_text())
        release2 = base / "releases" / OTHER_SHA / "macos-arm64"
        copied2 = release2 / "policies" / "nested" / "read.sb"
        self.assertEqual(copied2.read_text(), "(version 1)\n")
        self.assertEqual(stat.S_IMODE(copied2.stat().st_mode), 0o444)
        self.assertEqual(stat.S_IMODE((release2 / "policies" / "nested").stat().st_mode), 0o555)
        for path, mode in ((nested2, 0o755), (payload2, 0o644), (release2 / "policies" / "nested", 0o755), (copied2, 0o644)):
            if path.exists():
                path.chmod(mode)

    def test_remote_hosts_use_only_fixed_targets_and_never_local_mutation(self):
        for host, target, ssh_target, home in [
            ("mac", "macos-arm64", "nv@m1.local", "/Users/nv"),
            ("vps", "linux-arm64", "codex@ssh.vps.pavlovcik.com", "/home/codex"),
        ]:
            if self.ssh_log.exists():
                self.ssh_log.unlink()
            result = self.run_install("verify", host, SHA, POLICY)
            self.assertEqual(result.returncode, 0, result.stderr)
            record = self.ssh_log.read_text()
            self.assertIn(ssh_target, record)
            self.assertIn(f"{home}/.local/lib/codex-remote-watchdog/tools/watchdog-native-ops", record)
            self.assertIn(target, record)
            self.assertIn(" verify ", record)
        self.assertFalse((self.home / ".local/lib/codex-remote-watchdog/releases").exists())

        bundle = write_bundle(self.temp / "mac-bundle", target="macos-arm64")
        mac = self.run_install("publish", "mac", SHA, POLICY, "-", bundle)
        self.assertEqual(mac.returncode, 0, mac.stderr)
        records = self.ssh_log.read_text()
        self.assertIn("nv@m1.local", records)
        self.assertIn("/Users/nv/.local/lib/codex-remote-watchdog/releases/" + SHA + "/macos-arm64", records)
        self.assertIn(f"select '/Users/nv' '{SHA}' '{POLICY}' 'macos-arm64' '-'", records)

    def test_first_legacy_rollback_is_distinct_from_later_native_rollback(self):
        missing = self.run_install("rollback", "pi", "-")
        self.assertEqual(missing.returncode, 69)
        self.assertIn("legacy TypeScript/helper rollback recipe", missing.stderr)

        base = self.home / ".local/lib/codex-remote-watchdog"
        (base / "releases" / SHA / "linux-arm64").mkdir(parents=True)
        (base / "previous").symlink_to(base / "releases" / SHA / "linux-arm64")
        native = self.run_install("rollback", "pi", "-", POLICY)
        self.assertEqual(native.returncode, 0, native.stderr)
        self.assertIn(f"rollback {self.home} - {POLICY}", self.ops_log.read_text())

    def test_no_deno_legacy_installer_or_sync_mutation_is_present(self):
        script = SCRIPT.read_text()
        for forbidden in [
            "deno", "host-helper.ts", "deploy-host", "install.sh",
            "sync-dotfiles", "systemctl", "launchctl", "npm:ws",
        ]:
            self.assertNotIn(forbidden, script)
        coordinator = (ROOT / "source/sync-dotfiles-coordinator.sh").read_text()
        self.assertNotIn("host-helper.ts", coordinator)
        self.assertNotIn("native-install", coordinator)
        self.assertIn("/tools/watchdog-native-ops", script)
        self.assertNotIn("current/watchdog-native-ops", script)

    def test_actual_schema2_verifier_stage_and_readonly_failure_cleanup(self):
        old_bundle = ACTUAL_HOME / ".local/lib/codex-remote-watchdog/releases" / ACTUAL_SHA / ACTUAL_TARGET
        if not (ACTUAL_VERIFIER.exists() and old_bundle.exists()):
            self.skipTest("independently accepted actual C verifier/bundle fixture unavailable")
        self.assertEqual(hashlib.sha256(ACTUAL_VERIFIER.read_bytes()).hexdigest(), ACTUAL_VERIFIER_SHA)
        self.assertEqual(
            hashlib.sha256((old_bundle / ".release.json").read_bytes()).hexdigest(),
            ACTUAL_MANIFEST_SHA,
        )
        control = subprocess.run(
            [str(ACTUAL_VERIFIER), "verify", str(ACTUAL_HOME), ACTUAL_SHA, ACTUAL_POLICY, ACTUAL_TARGET],
            capture_output=True,
            text=True,
            timeout=40,
        )
        self.assertEqual(control.returncode, 0, control.stderr)

        def prepare(name, tamper=False):
            root = self.temp / name
            home = root / "home"
            base = home / ".local/lib/codex-remote-watchdog"
            tools = base / "tools"
            tools.mkdir(parents=True)
            shutil.copy2(ACTUAL_VERIFIER, tools / "watchdog-native-ops")
            bundle = root / "bundles" / ACTUAL_SHA / ACTUAL_TARGET
            shutil.copytree(old_bundle, bundle, copy_function=shutil.copy2)
            if tamper:
                policy_file = bundle / "policies/macos/read.sb"
                os.chmod(policy_file, 0o644)
                policy_file.write_bytes(policy_file.read_bytes() + b"tampered\n")
            sentinel = base / "releases/legacy-sentinel" / ACTUAL_TARGET
            (base / "releases").mkdir(exist_ok=True)
            current = base / "current"
            current.symlink_to(sentinel)
            bin_dir = root / "bin"
            transport = root / "transport.json"
            write_actual_ssh(bin_dir, home, transport)
            env = {
                "PATH": str(bin_dir) + ":/usr/bin:/bin:/usr/sbin:/sbin",
                "HOME": str(home),
                "TMPDIR": str(root),
                "FIXTURE_HOME": str(home),
                "FIXTURE_SCRIPT": str(transport),
            }
            argv = [str(SCRIPT), "stage", "mac", ACTUAL_SHA, ACTUAL_POLICY, str(bundle)]
            result = subprocess.run(
                argv,
                cwd=ROOT,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=60,
            )
            return root, home, base, result, os.readlink(current), sentinel

        root, home, base, result, before, sentinel = prepare("actual-valid")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(os.readlink(base / "current"), before)
        release = base / "releases" / ACTUAL_SHA / ACTUAL_TARGET
        self.assertTrue(release.is_dir())
        final_verify = subprocess.run(
            [str(SCRIPT), "verify", "mac", ACTUAL_SHA, ACTUAL_POLICY],
            cwd=ROOT,
            env={
                "PATH": str(Path(root) / "bin") + ":/usr/bin:/bin:/usr/sbin:/sbin",
                "HOME": str(home),
                "TMPDIR": str(root),
                "FIXTURE_HOME": str(home),
                "FIXTURE_SCRIPT": str(Path(root) / "transport.json"),
            },
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=40,
        )
        self.assertEqual(final_verify.returncode, 0, final_verify.stderr)
        self.assertFalse(list(base.glob(".verify.*")))
        self.assertNotEqual(os.readlink(base / "current"), str(release))

        tamper_root, tamper_home, tamper_base, tampered, tamper_before, tamper_sentinel = prepare(
            "actual-tamper", tamper=True
        )
        self.assertNotEqual(tampered.returncode, 0)
        self.assertEqual(os.readlink(tamper_base / "current"), tamper_before)
        self.assertFalse((tamper_base / "releases" / ACTUAL_SHA / ACTUAL_TARGET).exists())
        self.assertFalse(list(tamper_base.glob(".verify.*")))
        self.assertTrue(tamper_root.is_dir())
        self.assertTrue(tamper_home.is_dir())
        self.assertTrue(tamper_sentinel.is_absolute())

    def test_cli_rejects_wrong_platform_identity_and_unsupported_host(self):
        bundle = write_bundle(self.temp / "bundle")
        bad_sha = self.run_install("stage", "pi", "A" * 40, POLICY, bundle)
        self.assertEqual(bad_sha.returncode, 64)
        bad_policy = self.run_install("stage", "pi", SHA, "short", bundle)
        self.assertEqual(bad_policy.returncode, 64)
        bad_host = self.run_install("verify", "localhost", SHA, POLICY)
        self.assertEqual(bad_host.returncode, 64)
        bad_expected = self.run_install("select", "pi", SHA, POLICY, "/tmp/elsewhere")
        self.assertEqual(bad_expected.returncode, 64)


if __name__ == "__main__":
    unittest.main()
