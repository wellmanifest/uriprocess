# SPDX-License-Identifier: Apache-2.0
"""Tests for operations.urn_binding_markdown.render_registry_gap_report_markdown."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPS_DIR = ROOT / "operations"
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from urn_binding import REGISTRY_GAP_SCHEMA, _canonical_sha256, classify_registry_bindings  # noqa: E402
from urn_binding_markdown import (  # noqa: E402
    REGISTRY_GAP_MARKDOWN_SCHEMA,
    render_registry_gap_report_markdown,
)


def _reseal(report: dict[str, object]) -> dict[str, object]:
    body = {
        "schema": REGISTRY_GAP_SCHEMA,
        "status": report["status"],
        "total": report["total"],
        "resolved_count": report["resolved_count"],
        "unresolved_count": report["unresolved_count"],
        "invalid_count": report["invalid_count"],
        "entries": list(report["entries"]),  # type: ignore[arg-type]
        "findings": list(report["findings"]),  # type: ignore[arg-type]
    }
    return {**report, "report_digest": _canonical_sha256(body)}


class UrnBindingMarkdownTests(unittest.TestCase):
    def test_renders_complete_gap_required_and_invalid(self) -> None:
        complete = classify_registry_bindings(
            [
                {
                    "logical_name": "reconcile_demo",
                    "native_uri": "proc://wellmanifest.test/demo/reconcile/v1",
                    "input_schema_urn": "urn:wellmanifest:demo:in:v1",
                    "logic_urn": "urn:wellmanifest:demo:logic:v1",
                    "output_schema_urn": "urn:wellmanifest:demo:out:v1",
                    "runtime_ref": "urn:wellmanifest:runtime:python:3.12",
                    "execution_authority": False,
                }
            ]
        )
        res = render_registry_gap_report_markdown(complete)
        self.assertEqual(res, render_registry_gap_report_markdown(complete))
        self.assertEqual(res["schema"], REGISTRY_GAP_MARKDOWN_SCHEMA)
        self.assertTrue(res["valid"])
        self.assertEqual(res["status"], "COMPLETE")
        self.assertEqual(res["total"], 1)
        self.assertIn("# 3-URN Registry Gap Report", res["markdown"])
        self.assertIn("`reconcile_demo`", res["markdown"])
        self.assertIn("`production_gate`: `HOLD`", res["markdown"])
        self.assertIs(res["execution_authority"], False)
        self.assertIs(res["publication_authority"], False)
        self.assertIs(res["production_verified"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

        gap = classify_registry_bindings(
            [
                {
                    "logical_name": "resolve_gap",
                    "native_uri": None,
                    "input_schema_urn": None,
                    "logic_urn": None,
                    "output_schema_urn": None,
                    "runtime_ref": None,
                    "execution_authority": False,
                }
            ]
        )
        gap_md = render_registry_gap_report_markdown(gap)
        self.assertEqual(gap_md["status"], "GAP_REQUIRED")
        self.assertIn("GAP_UNRESOLVED", gap_md["markdown"])

        empty = classify_registry_bindings([])
        empty_md = render_registry_gap_report_markdown(empty)
        self.assertEqual(empty_md["status"], "INVALID")
        self.assertIn("_none_", empty_md["markdown"])
        self.assertIn("`empty_bindings`", empty_md["markdown"])

    def test_fail_closed_on_schema_hold_counts_and_digest(self) -> None:
        report = classify_registry_bindings([])
        with self.assertRaisesRegex(ValueError, "invalid_registry_gap_schema"):
            render_registry_gap_report_markdown({"schema": "other"})
        with self.assertRaisesRegex(ValueError, "invalid_registry_gap_status"):
            render_registry_gap_report_markdown({**report, "status": "BOGUS"})
        for ov in (
            {"execution_authority": True},
            {"publication_authority": True},
            {"production_verified": True},
            {"production_gate": "GO"},
        ):
            with self.assertRaisesRegex(ValueError, "hold_invariants_violated"):
                render_registry_gap_report_markdown({**report, **ov})
        with self.assertRaisesRegex(ValueError, "invalid_registry_gap_counts"):
            render_registry_gap_report_markdown({**report, "total": 99})
        with self.assertRaisesRegex(ValueError, "report_digest_mismatch"):
            render_registry_gap_report_markdown(
                {**report, "report_digest": "sha256:" + ("0" * 64)}
            )

    def test_fail_closed_on_hygiene_findings(self) -> None:
        report = classify_registry_bindings([])
        for unsafe, code in (
            ("/h" + "ome/alice/secret", "host_path_leak"),
            ("s" + "k-" + ("A" * 24), "secret_pattern_detected"),
            ("4111" + (" 1111" * 3), "payment_card_pan_forbidden"),
        ):
            tampered = _reseal({**report, "findings": (unsafe,)})
            with self.assertRaisesRegex(ValueError, code):
                render_registry_gap_report_markdown(tampered)


if __name__ == "__main__":
    unittest.main()
