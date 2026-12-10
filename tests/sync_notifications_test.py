"""Exercise the shipped Bash notification guard with offline senders and a clock."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = [ROOT / "source/sync-dotfiles-coordinator.sh"]
if len(sys.argv) > 1:
    SCRIPTS.append(Path(sys.argv.pop(1)))
NEGATIVE = len(sys.argv) > 1 and sys.argv.pop(1) == "negative-control"


def function(text, name):
    match = re.search(r"^" + name + r"\(\) \{\n.*?^\}", text, re.M | re.S)
    if not match:
        raise AssertionError("missing production function: " + name)
    return match.group(0)


class Fixture:
    def __init__(self, script):
        self.temp = tempfile.TemporaryDirectory(prefix="sync-notification-test-")
        self.root = Path(self.temp.name)
        self.clock = self.root / "clock"
        self.clock.write_text("100000\n")
        self.state = self.root / "state/cooldown.json"
        self.log = self.root / "sent"
        self.failed = self.root / "fail"
        self.completed = self.root / "completed-clock"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.bin / "date").write_text("#!/bin/sh\ncat " + str(self.clock) + "\n")
        (self.bin / "date").chmod(0o700)
        self.sender = self.root / "sender"
        self.sender.write_text("#!/usr/bin/env python3\n" +
            "import os,sys,time\nfrom pathlib import Path\n" +
            "if Path(" + repr(str(self.failed)) + ").exists(): sys.exit(1)\n" +
            "time.sleep(0.03)\n" +
            "fd=os.open(" + repr(str(self.log)) + ",os.O_APPEND|os.O_CREAT|os.O_WRONLY,0o600)\n" +
            "os.write(fd,b'sent\\n');os.close(fd)\n" +
            "p=Path(" + repr(str(self.completed)) + ")\n" +
            "if p.exists(): Path(" + repr(str(self.clock)) + ").write_text(p.read_text())\n")
        self.sender.chmod(0o700)
        text = script.read_text()
        self.guard = function(text, "notify_ntfy_once")
        if NEGATIVE:
            anchor = "if last and now - last < 21600:"
            assert self.guard.count(anchor) == 1
            self.guard = self.guard.replace(anchor, "if False:", 1)
        self.environment = {"PATH": str(self.bin) + ":" + os.environ["PATH"]}

    def send(self, issue="fleet:dotfile-sync", message="generation1", asynchronous=False):
        command = self.guard + '\nnotify_ntfy_once "$1" "$2" "$3" "warning" "$4"\n'
        argv = ["/bin/bash", "-c", command, "fixture", str(self.state), issue,
                str(self.sender), message]
        if asynchronous:
            return subprocess.Popen(argv, env=self.environment, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True)
        return subprocess.run(argv, env=self.environment, capture_output=True, text=True)

    def count(self):
        return len(self.log.read_text().splitlines()) if self.log.exists() else 0

    def records(self):
        return json.loads(self.state.read_text())["lastSuccessfulSend"]


class NotificationCooldown(unittest.TestCase):
    def fixtures(self):
        for script in SCRIPTS:
            with self.subTest(script=script.name):
                f = Fixture(script)
                try:
                    yield f
                finally:
                    f.temp.cleanup()

    def test_exact_six_hour_boundary_and_volatile_text(self):
        for f in self.fixtures():
            self.assertEqual(f.send().returncode, 0)
            f.clock.write_text("121599\n")
            self.assertEqual(f.send(message="generation99 count42").returncode, 0)
            self.assertEqual(f.count(), 1)
            self.assertEqual(f.records()["fleet:dotfile-sync"], 100000)
            f.clock.write_text("121600\n")
            self.assertEqual(f.send().returncode, 0)
            self.assertEqual(f.count(), 2)

    def test_restart_recovery_does_not_clear_state(self):
        for f in self.fixtures():
            f.send()
            f.clock.write_text("100300\n")
            result = f.send(message="recovered then rejected again")
            self.assertIn("suppressed", result.stdout)
            self.assertEqual(f.count(), 1)
            self.assertEqual(f.records()["fleet:dotfile-sync"], 100000)

    def test_failed_delivery_retries_without_starting_window(self):
        for f in self.fixtures():
            f.failed.touch()
            self.assertNotEqual(f.send().returncode, 0)
            self.assertFalse(f.state.exists())
            f.failed.unlink()
            self.assertEqual(f.send().returncode, 0)
            self.assertEqual(f.count(), 1)

    def test_window_starts_at_successful_completion(self):
        for f in self.fixtures():
            f.completed.write_text("100090\n")
            f.send()
            self.assertEqual(f.records()["fleet:dotfile-sync"], 100090)

    def test_concurrent_senders_send_once(self):
        for f in self.fixtures():
            children = [f.send(asynchronous=True) for _ in range(6)]
            for child in children:
                output, error = child.communicate(timeout=10)
                self.assertEqual(child.returncode, 0, output + error)
            self.assertEqual(f.count(), 1)

    def test_distinct_known_hosts_and_fleet_seed(self):
        for f in self.fixtures():
            f.send(issue="pi:dotfile-sync")
            f.send(issue="vps:dotfile-sync")
            self.assertEqual(f.count(), 2)
            f.send(issue="fleet:dotfile-sync")
            self.assertEqual(f.count(), 2)
            records = {"schema": 1, "lastSuccessfulSend": {"fleet:dotfile-sync": 100000}}
            f.state.write_text(json.dumps(records))
            f.send(issue="mac:dotfile-sync")
            self.assertEqual(f.count(), 2)

    def test_git_partial_total_and_count_variation_share_window(self):
        for f in self.fixtures():
            f.send(issue="mac:git-sync", message="partial errors=4")
            f.send(issue="mac:git-sync", message="total errors=90")
            self.assertEqual(f.count(), 1)
            f.send(issue="mac:other-warning")
            self.assertEqual(f.count(), 2)

    def test_dotfile_categories_share_stable_identity(self):
        key = function(SCRIPTS[0].read_text(), "dotfile_issue_key")
        for category in ["ERROR", "DRIFT", "REJECTED"]:
            result = subprocess.run(["/bin/bash", "-c", key + '\ndotfile_issue_key "$1"\n',
                "fixture", "DOTFILE SYNC " + category], capture_output=True, text=True)
            self.assertEqual(result.stdout.strip(), "fleet:dotfile-sync")

    def test_corrupt_state_refuses_delivery(self):
        for f in self.fixtures():
            f.state.parent.mkdir()
            f.state.write_text("invalid-json")
            self.assertNotEqual(f.send().returncode, 0)
            self.assertEqual(f.count(), 0)


if __name__ == "__main__":
    unittest.main()
