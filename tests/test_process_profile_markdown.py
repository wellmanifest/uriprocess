# SPDX-License-Identifier: Apache-2.0
"""Tests for operations.process_profile_markdown.render_process_contract_markdown."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPS_DIR = ROOT / "operations"
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from process_profile import _canonical_digest, validate_process_contract  # noqa: E402
from process_profile_markdown import (  # noqa: E402
    PROCESS_PROFILE_MARKDOWN_SCHEMA,
    render_process_contract_markdown,
)


def _sample_descriptor() -> dict[str, object]:
    return {
        "uri": "https://example.invalid/process/product-total/v2",
        "inputs_urn": "urn:example:uri2flow:schema:product-lines:v1",
        "logic_urn": "urn:example:uri2flow:logic:product-total:policy-v1",
        "outputs_urn": "urn:example:uri2flow:schema:money:v1",
        "runtimeRef": "urn:example:runtime:policy-static:v1",
        "contract_version": "0.1.0",
        "artifact_digest": "sha256:" + ("a" * 64),
    }


def _reseal(report: dict[str, object]) -> dict[str, object]:
    canonical = {
        "uri": report["uri"],
        "inputs_urn": report["inputs_urn"],
        "logic_urn": report["logic_urn"],
        "outputs_urn": report["outputs_urn"],
        "runtimeRef": report["runtimeRef"],
        "contract_version": report.get("contract_version"),
        "artifact_digest": report.get("artifact_digest"),
    }
    return {**report, "profile_digest": _canonical_digest(canonical)}


class ProcessProfileMarkdownTests(unittest.TestCase):
    def test_renders_deterministic_hold_markdown(self) -> None:
        profile = validate_process_contract(_sample_descriptor())
        rendered = render_process_contract_markdown(profile)
        self.assertEqual(rendered, render_process_contract_markdown(profile))
        self.assertEqual(rendered["schema"], PROCESS_PROFILE_MARKDOWN_SCHEMA)
        self.assertTrue(rendered["valid"])
        self.assertEqual(rendered["uri"], profile["uri"])
        self.assertEqual(rendered["profile_digest"], profile["profile_digest"])
        self.assertTrue(rendered["markdown_digest"].startswith("sha256:"))
        self.assertIn("# Process Contract Profile", rendered["markdown"])
        self.assertIn("## 3-URN Contract", rendered["markdown"])
        self.assertIn("`inputs_urn`", rendered["markdown"])
        self.assertIn("`production_gate`: `HOLD`", rendered["markdown"])
        self.assertIs(rendered["metadata_only"], True)
        self.assertIs(rendered["executed"], False)
        self.assertIs(rendered["execution_allowed"], False)
        self.assertIs(rendered["acceptance_granted"], False)
        self.assertEqual(rendered["production_gate"], "HOLD")

    def test_renders_mapping_runtime_ref(self) -> None:
        desc = _sample_descriptor()
        desc["runtimeRef"] = {"ref": "urn:example:runtime:static:v2", "version": "2.0.0"}
        profile = validate_process_contract(desc)
        rendered = render_process_contract_markdown(profile)
        self.assertIn("`urn:example:runtime:static:v2@2.0.0`", rendered["markdown"])

    def test_fail_closed_on_schema_hold_and_digest(self) -> None:
        profile = validate_process_contract(_sample_descriptor())
        with self.assertRaisesRegex(ValueError, "invalid_process_profile_schema"):
            render_process_contract_markdown({"schema": "other"})
        with self.assertRaisesRegex(ValueError, "invalid_process_profile_valid_flag"):
            render_process_contract_markdown({**profile, "valid": False})
        for ov in (
            {"metadata_only": False},
            {"executed": True},
            {"execution_allowed": True},
            {"acceptance_granted": True},
            {"production_gate": "GO"},
        ):
            with self.assertRaisesRegex(ValueError, "hold_invariants_violated"):
                render_process_contract_markdown({**profile, **ov})
        with self.assertRaisesRegex(ValueError, "profile_digest_mismatch"):
            render_process_contract_markdown(
                {**profile, "profile_digest": "sha256:" + ("0" * 64)}
            )

    def test_fail_closed_on_hygiene_findings(self) -> None:
        profile = validate_process_contract(_sample_descriptor())
        cases = (
            ("/h" + "ome/alice/secret", "host_path_leak"),
            ("s" + "k-" + ("A" * 24), "secret_pattern_detected"),
            ("4111" + (" 1111" * 3), "payment_card_pan_forbidden"),
        )
        for unsafe, code in cases:
            with self.assertRaisesRegex(ValueError, code):
                render_process_contract_markdown(
                    _reseal({**profile, "contract_version": unsafe})
                )


if __name__ == "__main__":
    unittest.main()
