#!/usr/bin/env python3
"""Exercise the Pi sampler with synthetic scope output and a fake safepi."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


REPO = Path(__file__).resolve().parents[3]
SAMPLER = REPO / "scripts/cpp-measure-cycle"
SOURCE = "0123456789abcdef0123456789abcdef01234567"
RELEASE = Path(".local/lib/codex-remote-watchdog/releases") / SOURCE / "linux-arm64"
PRIVATE_LOG = "synthetic-private-journal-line"


def scope(current, peak):
    return (f"watchdog action=fixture result={PRIVATE_LOG}\n"
            f"MemoryPeak={peak}\nMemoryMax=167772160\nMemoryCurrent={current}\n")


def make_release(home):
    root = home / RELEASE
    root.mkdir(parents=True)
    launcher = root / "native-cycle"
    launcher.write_bytes(SAMPLER.with_name("native-cycle").read_bytes())
    launcher.chmod(0o755)
    controller = root / "run-controller"
    controller.write_text("synthetic executable fixture\n", encoding="utf-8")
    controller.chmod(0o555)
    return root


def set_fake(program, source):
    program.write_text(f"#!{sys.executable}\n{source}\n", encoding="utf-8")
    program.chmod(0o700)


class SamplerTest(unittest.TestCase):
    def dry_run(self, outputs, count="1", root=Path("/fixture") / RELEASE):
        raw = outputs if isinstance(outputs, bytes) else json.dumps(outputs).encode("utf-8")
        return subprocess.run(
            [sys.executable, "-B", SAMPLER, "--dry-run", root, count],
            input=raw, capture_output=True, timeout=5,
        )

    def assert_refused(self, result, detail, code=66):
        self.assertEqual(result.returncode, code)
        self.assertEqual(result.stdout, b"")
        self.assertIn(detail, result.stderr)
        self.assertNotIn(PRIVATE_LOG.encode(), result.stderr)

    def test_dry_run_medians_use_only_complete_scope_samples(self):
        result = self.dry_run([scope(0, 40), scope(17, 43), scope(2, 48), scope(1, 44)], "4")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(json.loads(result.stdout), {
            "schema": 1, "dryRun": True, "sourceSha": SOURCE, "cycleCount": 4,
            "samples": [
                {"memoryCurrentBytes": 0, "memoryPeakBytes": 40},
                {"memoryCurrentBytes": 17, "memoryPeakBytes": 43},
                {"memoryCurrentBytes": 2, "memoryPeakBytes": 48},
                {"memoryCurrentBytes": 1, "memoryPeakBytes": 44},
            ],
            "medianMemoryCurrentBytes": 1.5,
            "medianMemoryPeakBytes": 43.5,
            "peakMemoryBytes": 48,
        })
        self.assertNotIn(PRIVATE_LOG.encode(), result.stdout)

    def test_refuses_incomplete_or_ambiguous_scope_data(self):
        for output, detail in (
            ("memory.current=20\nmemory.peak=30\n", b"scope output lacks MemoryCurrent or MemoryPeak"),
            ("MemoryCurrent=20\n", b"scope output lacks MemoryCurrent or MemoryPeak"),
            (scope("[not set]", 43), b"MemoryCurrent is unavailable or invalid"),
            (scope(17, "infinity"), b"MemoryPeak is unavailable or invalid"),
            (scope(17, -43), b"MemoryPeak is unavailable or invalid"),
            (scope(17, "9" * 50), b"MemoryPeak is unavailable or invalid"),
            (scope(17, 43) + "MemoryPeak=43\n", b"duplicate MemoryPeak"),
            (scope(17, 43) + " MemoryCurrent = 17\n", b"duplicate MemoryCurrent"),
            (scope(17, 43).rstrip("\n"), b"MemoryCurrent is unavailable or invalid"),
            (scope(17, 3), b"scope memory counters are inconsistent"),
            (scope(0, 0), b"scope memory counters are inconsistent"),
            (scope(0, 43) + "watchdog action=cycle result=lock-held\n", b"controller reported a busy cycle lock"),
        ):
            with self.subTest(output=output):
                result = self.dry_run([scope(0, 43), output], "2")
                self.assert_refused(result, b"cycle 2: " + detail)

    def test_refuses_ambiguous_cli_or_oversized_fixture(self):
        fixture = [scope(17, 43)]
        for count in ("0", "33", "01", "1.0", "9" * 100):
            with self.subTest(count=count):
                self.assert_refused(self.dry_run(fixture, count), b"cycle count", 64)
        for root in (RELEASE, Path("/fixture") / RELEASE.parent / "macos-arm64",
                     Path("/fixture") / RELEASE.parents[2] / "current"):
            with self.subTest(root=root):
                self.assert_refused(self.dry_run(fixture, root=root), b"release root must end")
        for outputs in (b"[", [1], [scope(1, 4), scope(2, 5)], {"0": scope(1, 4)}):
            with self.subTest(outputs=outputs):
                self.assert_refused(self.dry_run(outputs), b"one stdout string per cycle")
        self.assert_refused(self.dry_run(b" " * (1024 * 1024 + 1)), b"input exceeded 1 MiB")
        self.assert_refused(self.dry_run([scope(17, 43) + "x" * (256 * 1024)]), b"stdout exceeded 256 KiB")

    def test_live_preflight_refuses_selected_or_substituted_launcher(self):
        sampler = runpy.run_path(str(SAMPLER))
        launcher_for = sampler["release_launcher"]
        error = sampler["MeasurementError"]
        with tempfile.TemporaryDirectory(prefix="release-sampler-test-") as directory:
            home = Path(directory).resolve() / "home"
            root = make_release(home)
            launcher = root / "native-cycle"
            self.assertEqual(launcher_for(root), launcher)

            base = root.parents[2]
            current = base / "current"
            current.symlink_to(root.relative_to(base), target_is_directory=True)
            with self.assertRaisesRegex(error, "referenced by current"):
                launcher_for(root)
            self.assertEqual(current.readlink(), root.relative_to(base))
            current.unlink()
            (base / "previous").symlink_to(root, target_is_directory=True)
            self.assertEqual(launcher_for(root), launcher)

            alias = home.with_name("home-alias")
            alias.symlink_to(home, target_is_directory=True)
            with self.assertRaisesRegex(error, "without symlink components"):
                launcher_for(alias / RELEASE)
            launcher.write_bytes(launcher.read_bytes() + b"# substituted\n")
            with self.assertRaisesRegex(error, "must match the trusted native-cycle"):
                launcher_for(root)

    def test_live_cli_runs_exactly_the_requested_fake_cycles(self):
        sampler = runpy.run_path(str(SAMPLER))
        main = sampler["main"]
        with tempfile.TemporaryDirectory(prefix="release-sampler-test-") as directory:
            work = Path(directory).resolve()
            root = make_release(work / "fixture home")
            fake = work / "fake-safepi"
            counter = work / "invocations"
            launcher = root / "native-cycle"
            outputs = [scope(1, 11), scope(2, 17), scope(9, 14)]
            set_fake(fake, "\n".join([
                "from pathlib import Path",
                "import sys",
                f"assert sys.argv[1:] == [{str(launcher)!r}]",
                f"with Path({str(counter)!r}).open('a+') as calls:",
                "    calls.seek(0)",
                "    index = len(calls.readlines())",
                "    calls.write('run\\n')",
                f"sys.stdout.write({outputs!r}[index])",
            ]))
            before = (launcher.read_bytes(), launcher.stat().st_mtime_ns)
            stdout, stderr = io.StringIO(), io.StringIO()
            with (patch.dict(main.__globals__, SAFEPI=fake, CYCLE_TIMEOUT=3),
                  patch.object(sys, "platform", "linux"),
                  redirect_stdout(stdout), redirect_stderr(stderr)):
                self.assertEqual(main([str(root), "3"]), 0)
            self.assertEqual(stderr.getvalue(), "")
            self.assertEqual(counter.read_text(encoding="utf-8"), "run\nrun\nrun\n")
            self.assertEqual((launcher.read_bytes(), launcher.stat().st_mtime_ns), before)
            self.assertNotIn(PRIVATE_LOG, stdout.getvalue())
            report = json.loads(stdout.getvalue())
            self.assertEqual(len(report["samples"]), 3)
            self.assertEqual(report["medianMemoryCurrentBytes"], 2)
            self.assertEqual(report["medianMemoryPeakBytes"], 14)
            self.assertEqual(report["peakMemoryBytes"], 17)
            self.assertFalse(report["dryRun"])

    def test_capture_uses_only_safepi_and_bounds_its_output(self):
        sampler = runpy.run_path(str(SAMPLER))
        capture = sampler["capture_cycle"]
        error = sampler["MeasurementError"]
        self.assertEqual(sampler["SAFEPI"], Path("/usr/local/bin/safepi"))
        with tempfile.TemporaryDirectory(prefix="release-sampler-test-") as directory:
            fake = Path(directory) / "fake-safepi"
            launcher = Path(directory) / "release path" / "native-cycle"

            set_fake(fake, "\n".join([
                "import os, sys",
                f"assert sys.argv[1:] == [{str(launcher)!r}]",
                "assert sys.stdin.buffer.read() == b''",
                "assert os.environ['SAFEPI_MEMORY_HIGH'] == '96M'",
                "assert os.environ['SAFEPI_MEMORY_MAX'] == '160M'",
                "assert os.environ['SAFEPI_CPU_QUOTA'] == '25%'",
                "assert os.environ['SAFEPI_TASKS_MAX'] == '64'",
                "assert all(name not in os.environ for name in (",
                "    'UOS_AI_TOKEN', 'OPENROUTER_API_KEY', 'WATCHDOG_NOTIFY_TOPIC', 'WATCHDOG_PLATFORM_WORKER'))",
                f"sys.stdout.write({scope(17, 43)!r})",
                f"sys.stderr.write({PRIVATE_LOG!r} * 32000)",
            ]))
            env = dict(SAFEPI_MEMORY_MAX="1G", UOS_AI_TOKEN="synthetic", OPENROUTER_API_KEY="synthetic",
                       WATCHDOG_NOTIFY_TOPIC="synthetic", WATCHDOG_PLATFORM_WORKER="1")
            with patch.dict(capture.__globals__, SAFEPI=fake, CYCLE_TIMEOUT=3), patch.dict(os.environ, env):
                self.assertEqual(capture(launcher), scope(17, 43).encode())
                set_fake(fake, f"import sys\nsys.stdout.write({scope(17, 43)!r})\nsys.exit(19)")
                with self.assertRaisesRegex(error, "status 19"):
                    capture(launcher)
                set_fake(fake, "import sys\nsys.stdout.write('x' * (256 * 1024 + 1))")
                with self.assertRaisesRegex(error, "stdout exceeded 256 KiB"):
                    capture(launcher)
                set_fake(fake, "import time\ntime.sleep(30)")
                with patch.dict(capture.__globals__, CYCLE_TIMEOUT=0.5):
                    with self.assertRaises(subprocess.TimeoutExpired):
                        capture(launcher)


if __name__ == "__main__":
    unittest.main()
