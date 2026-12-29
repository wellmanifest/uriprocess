"""Regression tests for pinned adapter conformance fixture without execution (UR-01)."""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "pinned-adapter"
EVIDENCE_FILE = ROOT / "docs" / "evidence" / "PR-12.json"
sys.path.insert(0, str(ROOT / "operations"))

from conformance import check_package  # noqa: E402


def classify_conformance_outcome(report: dict[str, object]) -> str:
    """Keep conformance consistency distinct from deployment/runtime PASS."""
    if report.get("status") != "passed":
        return "invalid"
    if report.get("production_verified") is True and report.get("behavior_verified") is True:
        return "verified_deployed"
    return "conformance_only_not_deployed"


class PinnedAdapterFixtureTests(unittest.TestCase):
    def test_pinned_fixture_is_reproducible_read_only_and_not_deployment_pass(self) -> None:
        before = {
            p: (p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns)
            for p in sorted(FIXTURE.rglob("*"))
            if p.is_file()
        }
        first = check_package(FIXTURE)
        second = check_package(FIXTURE)
        after = {
            p: (p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns)
            for p in sorted(FIXTURE.rglob("*"))
            if p.is_file()
        }
        self.assertEqual(first, second)
        self.assertEqual(before, after)
        self.assertEqual(first["profile"], "python-native-v1")
        self.assertEqual(first["source_revision"], "1234567890abcdef1234567890abcdef12345678")
        self.assertEqual(first["public_uris"], ["proc://wellmanifest.test/adapter/pinned/v1"])
        for flag in (
            "upstream_git_verified",
            "behavior_verified",
            "guard_authenticated",
            "execution_authority",
            "publication_authority",
            "production_verified",
        ):
            self.assertIs(first[flag], False)
        self.assertEqual(classify_conformance_outcome(first), "conformance_only_not_deployed")

    def test_pr_12_criterion_evidence_is_strict_pinned_and_hold(self) -> None:
        raw = EVIDENCE_FILE.read_text(encoding="utf-8")
        self.assertNotIn("/home/", raw)
        self.assertNotIn("/Users/", raw)

        def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
            out: dict[str, object] = {}
            for key, value in pairs:
                if key in out:
                    raise ValueError(f"duplicate JSON key: {key}")
                out[key] = value
            return out

        doc = json.loads(raw, object_pairs_hook=unique_object)
        self.assertEqual(doc["schema"], "wellmanifest.urg/criterion-evidence-record/v1alpha1")
        self.assertEqual(doc["task_ref"], "wellmanifest/uriprocess/ur-01")
        self.assertEqual(doc["pr_number"], 12)
        self.assertEqual(doc["merge_commit"], "ff0d40d11c9e3e413cc63034419b3c6f68d3d744")
        self.assertEqual(doc["decision_id"], "D-010-5124")

        for rel_path, expected_sha in doc["fixture_files"].items():
            actual_sha = hashlib.sha256((ROOT / rel_path).read_bytes()).hexdigest()
            self.assertEqual(actual_sha, expected_sha, rel_path)

        records = doc["evidence_records"]
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(
            rec["criterion_id"],
            "wellmanifest/uriprocess/ur-01#primary:bf37a4b65351e835",
        )
        self.assertEqual(rec["criterion_version"], 1)
        self.assertNotEqual(rec["actor"], rec["verifier_actor"])
        self.assertIs(rec["authority"], False)
        self.assertIs(rec["acceptance_granted"], False)
        self.assertEqual(rec["production_gate"], "HOLD")


if __name__ == "__main__":
    unittest.main()
