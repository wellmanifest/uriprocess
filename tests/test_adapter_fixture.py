"""Regression tests for pinned adapter conformance fixture without execution (UR-01)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "pinned-adapter"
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


if __name__ == "__main__":
    unittest.main()
