# SPDX-License-Identifier: Apache-2.0
"""Tests for read-only 3-URN, runtimeRef, and registry-binding gap verification."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "operations"))

from urn_binding import (
    REGISTRY_GAP_SCHEMA,
    URN_BINDING_SCHEMA,
    classify_registry_bindings,
    validate_process_binding,
)
from urp_io import ConformanceError


def _valid_binding(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "process_uri": "proc://wellmanifest.test/planfile/reconcile/v1",
        "inputs_urn": "urn:wellmanifest:planfile:reconcile:in:v1",
        "logic_urn": "urn:wellmanifest:planfile:reconcile:logic:v1",
        "outputs_urn": "urn:wellmanifest:planfile:reconcile:out:v1",
        "runtime_ref": "urn:wellmanifest:runtime:python:3.12",
        "contract_version": "1.0.0",
        "execution_authority": False,
        "publication_authority": False,
        "production_verified": False,
    }
    base.update(overrides)
    return base


def _atlas_r647_draft_bindings() -> list[dict[str, object]]:
    names = (
        "resolve_registry",
        "read_project_scope_revision",
        "read_ticket_proposals",
        "compare_three_snapshots",
        "read_evidence_gaps",
        "source_diff",
        "manifest_bundle",
        "validate_return",
    )
    return [
        {
            "logical_name": name,
            "native_uri": None,
            "input_schema_urn": None,
            "output_schema_urn": None,
            "runtime_ref": None,
            "execution_authority": False,
        }
        for name in names
    ]


class UrnBindingTests(unittest.TestCase):
    def _assert_hold(self, report: dict[str, object]) -> None:
        self.assertIs(report["execution_authority"], False)
        self.assertIs(report["publication_authority"], False)
        self.assertIs(report["production_verified"], False)
        self.assertEqual(report["production_gate"], "HOLD")

    def test_valid_binding_with_urn_and_sha256_runtime_ref(self) -> None:
        first = validate_process_binding(_valid_binding())
        second = validate_process_binding(copy.deepcopy(_valid_binding()))
        self.assertEqual(first, second)
        self.assertEqual(first["schema"], URN_BINDING_SCHEMA)
        self.assertTrue(first["valid"])
        self.assertTrue(first["binding_digest"].startswith("sha256:"))
        self._assert_hold(first)

        sha_binding = validate_process_binding(_valid_binding(runtime_ref="sha256:" + "a" * 64))
        self.assertTrue(sha_binding["valid"])
        self._assert_hold(sha_binding)

    def test_rejects_http_endpoints_unless_explicitly_allowed(self) -> None:
        http_binding = _valid_binding(process_uri="https://example.org/rpc/reconcile")
        with self.assertRaises(ConformanceError) as ctx:
            validate_process_binding(http_binding)
        self.assertEqual(ctx.exception.code, "URP-IDENTITY-001")

        allowed = validate_process_binding(http_binding, forbid_http_endpoints=False)
        self.assertTrue(allowed["valid"])
        self.assertEqual(allowed["scheme"], "https")

    def test_rejects_non_distinct_bad_urns_runtime_ref_version_and_authority(self) -> None:
        cases = (
            ({"outputs_urn": "urn:wellmanifest:planfile:reconcile:in:v1"}, "URP-URN-002"),
            ({"logic_urn": "urn:wellmanifest:planfile:reconcile:in:v1"}, "URP-URN-002"),
            ({"inputs_urn": "not-a-urn"}, "URP-URN-001"),
            ({"logic_urn": "urn:bad:val\ud800"}, "URP-DATA-001"),
            ({"runtime_ref": "sha256:short"}, "URP-RUNTIME-001"),
            ({"contract_version": "v1"}, "URP-VERSION-001"),
            ({"execution_authority": True}, "URP-AUTHORITY-001"),
            ({"publication_authority": True}, "URP-AUTHORITY-001"),
            ({"production_verified": True}, "URP-AUTHORITY-001"),
        )
        for overrides, expected_code in cases:
            with self.subTest(expected=expected_code, overrides=overrides):
                with self.assertRaises(ConformanceError) as ctx:
                    validate_process_binding(_valid_binding(**overrides))
                self.assertEqual(ctx.exception.code, expected_code)

    def test_atlas_r647_eight_draft_bindings_report_gap_required(self) -> None:
        res = classify_registry_bindings(_atlas_r647_draft_bindings())
        self.assertEqual(res["schema"], REGISTRY_GAP_SCHEMA)
        self.assertEqual(res["status"], "GAP_REQUIRED")
        self.assertEqual(res["total"], 8)
        self.assertEqual(res["resolved_count"], 0)
        self.assertEqual(res["unresolved_count"], 8)
        self.assertEqual(res["invalid_count"], 0)
        self.assertTrue(all(row["state"] == "GAP_UNRESOLVED" for row in res["entries"]))
        self.assertTrue(all("logic_urn" in row["missing_fields"] for row in res["entries"]))
        self._assert_hold(res)

    def test_complete_and_invalid_registry_classifications(self) -> None:
        resolved_entry = {
            "logical_name": "read_ticket_proposals",
            "native_uri": "proc://wellmanifest.test/planfile/proposals/read",
            "input_schema_urn": "urn:wellmanifest:planfile:proposals:in:v1",
            "logic_urn": "urn:wellmanifest:planfile:proposals:logic:v1",
            "output_schema_urn": "urn:wellmanifest:planfile:proposals:out:v1",
            "runtime_ref": "sha256:" + "b" * 64,
            "contract_version": "1.0.0",
            "execution_authority": False,
        }
        complete = classify_registry_bindings([resolved_entry])
        self.assertEqual(complete["status"], "COMPLETE")
        self.assertEqual(complete["resolved_count"], 1)
        self.assertEqual(complete["unresolved_count"], 0)
        self.assertEqual(complete["invalid_count"], 0)
        self._assert_hold(complete)

        # Invalid non-null field, duplicate logical name, and authority elevation must fail closed.
        dup_and_bad = [
            resolved_entry,
            {**resolved_entry, "output_schema_urn": resolved_entry["input_schema_urn"]},
            {
                "logical_name": "bad_auth",
                "native_uri": "https://evil.example/api",
                "input_schema_urn": None,
                "output_schema_urn": None,
                "runtime_ref": None,
                "execution_authority": True,
            },
        ]
        invalid = classify_registry_bindings(dup_and_bad)
        self.assertEqual(invalid["status"], "INVALID")
        self.assertEqual(invalid["invalid_count"], 2)
        self.assertIn("duplicate_logical_name:read_ticket_proposals", invalid["findings"])
        self.assertIn("non_distinct_urns:URP-URN-002", invalid["findings"])
        self.assertIn("native_uri:URP-IDENTITY-001", invalid["findings"])
        self.assertIn("authority_violation:URP-AUTHORITY-001", invalid["findings"])
        self._assert_hold(invalid)

        empty = classify_registry_bindings([])
        self.assertEqual(empty["status"], "INVALID")
        self.assertIn("empty_bindings", empty["findings"])


if __name__ == "__main__":
    unittest.main()
