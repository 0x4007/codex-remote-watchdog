#!/usr/bin/env python3
"""Keep the repair-model evaluation offline by default and validate its fixture."""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts" / "repair-model-eval"
FIXTURE = ROOT / "native/tests/fixtures/repair-decision-cases.json"


class RepairModelEval(unittest.TestCase):
    def test_fixture_covers_the_rule_boundary_and_live_job(self):
        fixture = json.loads(FIXTURE.read_text())
        cases = fixture["cases"]
        self.assertGreaterEqual(len(cases), 40)
        self.assertEqual(len(cases), len({case["id"] for case in cases}))
        model_cases = [case for case in cases if case["kind"] == "model"]
        fixed_cases = [case for case in cases if case["kind"] == "fixed_rule"]
        self.assertGreaterEqual(len(model_cases), 40)
        self.assertTrue(all(case["reason"] == "relay=errored" for case in model_cases))
        self.assertTrue(any(case["decision_set"] for case in model_cases))
        self.assertTrue(any(not case["decision_set"] for case in model_cases))
        self.assertTrue(any(case["expected"] == "needs_human" for case in model_cases))
        self.assertEqual(len(fixed_cases), 8)
        candidate_models = {candidate["model"] for candidate in fixture["candidates"]}
        self.assertIn("~liquid/d1-ultra-latest", candidate_models)
        self.assertIn("~typesafe/jev-latest", candidate_models)
        self.assertIn("liquid/d1.3-ultra", candidate_models)

    def test_offline_runner_submits_nothing_and_needs_no_key(self):
        environment = {
            key: value
            for key, value in os.environ.items()
            if key not in {"UOS_AI_TOKEN", "OPENROUTER_API_KEY"}
        }
        result = subprocess.run(
            [str(RUNNER)],
            cwd=ROOT,
            env=environment,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("offline validation ok; no inference submitted", result.stdout)
        self.assertNotIn("UOS_AI_TOKEN", result.stdout)

    def test_live_mode_refuses_before_network_without_a_key(self):
        environment = {
            key: value
            for key, value in os.environ.items()
            if key not in {"UOS_AI_TOKEN", "OPENROUTER_API_KEY"}
        }
        result = subprocess.run(
            [str(RUNNER), "--live"],
            cwd=ROOT,
            env=environment,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("gateway live mode requires UOS_AI_TOKEN", result.stderr)


if __name__ == "__main__":
    unittest.main()
