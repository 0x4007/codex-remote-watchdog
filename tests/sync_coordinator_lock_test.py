"""Offline contenders execute production main/cleanup and its ERR trap."""
import re
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "source/sync-dotfiles-coordinator.sh"
TEXT = SOURCE.read_text()

def function(name):
    return re.search(r"^" + name + r"\(\) \{\n.*?^\}", TEXT, re.M | re.S).group(0)

def block(prefix):
    lines = function("main").splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip().startswith(prefix))
    depth = 0
    for end in range(start, len(lines)):
        line = lines[end].strip()
        if line.startswith("if "):
            depth += 1
        elif line == "fi":
            depth -= 1
            if not depth:
                return "\n".join(lines[start:end + 1])
    raise AssertionError("missing production branch end")

class CoordinatorLock(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="coordinator-lock-test-")
        self.root = Path(self.temp.name)
        self.children = []
        self.lock = self.root / "lock.d"
        self.release = self.root / "release"
        self.entered = self.root / "entered"
        self.prefix = r'''set -Eeuo pipefail
state_root=$1
conflict_root=$1/conflicts
log_path=$1/log
lock_path=$1/lock
WORK_DIRECTORY=''
LOCK_DIRECTORY=''
EXPECTED_FAILURE=0
GENERATION=fixture
RESULT_WRITTEN=0
CONFLICT_COUNT=1
PROVIDER_FAILURE_COUNT=0
baseline_for_run=''
conflicts_report_path=fixture-report
mac='' pi='' vps='' resolved='' paths='' payload_pi=''
pi_target=fixture pi_port=0
LAST_SEND_CODE=cas-rejected LAST_SEND_REASON=changed-precondition
log() { printf '%s\n' "$*"; }
record_result() { printf 'RECORDED %s\n' "$1"; RESULT_WRITTEN=1; }
notify_event() { printf 'NOTIFIED\n'; }
'''
        self.trap = next(line.strip() for line in TEXT.splitlines()
                         if line.strip().startswith("trap ") and "unexpected coordinator" in line)

    def tearDown(self):
        self.release.touch()
        for child in self.children:
            child.communicate(timeout=10)
        self.temp.cleanup()

    def contender(self, mode="owner"):
        snapshot = r'''snapshot_all() {
  printf '%s\n' "$$" >> "$state_root/entered"
  while [[ ! -e $state_root/release ]]; do sleep 0.02; done
  exit 0
}
''' if mode == "owner" else "snapshot_all() { false; }\n"
        code = self.prefix + function("cleanup") + "\n" + function("main") + "\n" + snapshot
        code += "trap cleanup EXIT\n" + self.trap + "\nmain\n"
        child = subprocess.Popen(["/bin/bash", "-c", code, "fixture", str(self.root)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.children.append(child)
        return child

    def owner(self):
        child = self.contender()
        deadline = time.monotonic() + 5
        while not self.entered.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(self.entered.exists(), "owner did not enter protected publication")
        self.assertTrue(self.lock.exists())
        return child

    def test_losing_contender_preserves_owner_lock(self):
        owner = self.owner()
        loser = self.contender()
        output, error = loser.communicate(timeout=5)
        self.assertEqual(loser.returncode, 0, output + error)
        self.assertIsNone(owner.poll())
        self.assertTrue(self.lock.exists(), "losing contender removed the live owner's lock")

    def test_owner_releases_its_lock_and_work_directory(self):
        owner = self.owner()
        self.release.touch()
        output, error = owner.communicate(timeout=5)
        self.assertEqual(owner.returncode, 0, output + error)
        self.assertFalse(self.lock.exists())
        self.assertEqual(list(self.root.glob("work.*")), [])

    def test_third_contender_cannot_publish_after_loser_exits(self):
        self.owner()
        loser = self.contender()
        loser.communicate(timeout=5)
        third = self.contender()
        deadline = time.monotonic() + 1
        while third.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.entered.read_text().count("\n"), 1,
                         "a second publisher entered while the owner was alive")
        self.assertEqual(third.poll(), 0)

    def test_unowned_stale_lock_is_preserved(self):
        self.lock.mkdir()
        loser = self.contender()
        loser.communicate(timeout=5)
        self.assertTrue(self.lock.exists())

    def classified(self, body):
        code = self.prefix + "prepare_resolved_root() { return 1; }\nsend_payload() { return 1; }\n"
        code += "main() {\n" + body + "\n}\n" + self.trap + "\nmain\n"
        return subprocess.run(["/bin/bash", "-c", code, "fixture", str(self.root)],
                              capture_output=True, text=True)

    def test_deliberate_conflict_retains_classification_without_unexpected_error(self):
        result = self.classified(block("if ! prepare_resolved_root"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("RECORDED conflict", result.stdout)
        self.assertIn("NOTIFIED", result.stdout)
        self.assertNotIn("unexpected coordinator failure", result.stdout + result.stderr)

    def test_cas_rejection_retains_classification_without_unexpected_error(self):
        result = self.classified(block("if ! send_payload"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("RECORDED cas-rejected", result.stdout)
        self.assertIn("NOTIFIED", result.stdout)
        self.assertNotIn("unexpected coordinator failure", result.stdout + result.stderr)

    def test_unhandled_failure_still_reports_unexpected_error(self):
        child = self.contender(mode="unexpected")
        output, error = child.communicate(timeout=5)
        self.assertEqual(child.returncode, 1)
        self.assertIn("unexpected coordinator failure", output + error)
        self.assertFalse(self.lock.exists())

if __name__ == "__main__":
    unittest.main()
