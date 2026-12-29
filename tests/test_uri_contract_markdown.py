# SPDX-License-Identifier: Apache-2.0
"""Tests for operations.uri_contract_markdown.render_uri_invocation_markdown."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPS_DIR = ROOT / "operations"
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from uri_contract import validate_uri_invocation  # noqa: E402
from uri_contract_markdown import (  # noqa: E402
    URI_INVOCATION_MARKDOWN_SCHEMA,
    render_uri_invocation_markdown,
)


class UriContractMarkdownTests(unittest.TestCase):
    def test_renders_deterministic_invocation_markdown(self) -> None:
        inv = validate_uri_invocation(
            "proc://wellmanifest-uriprocess/demo/run/v1?env=dev&mode=dry",
            {"item": "alpha"},
        )
        res = render_uri_invocation_markdown(inv)
        self.assertEqual(res, render_uri_invocation_markdown(inv))
        self.assertEqual(res["schema"], URI_INVOCATION_MARKDOWN_SCHEMA)
        self.assertTrue(res["valid"])
        self.assertEqual(res["uri"], inv["uri"])
        self.assertEqual(res["payload_mode"], inv["mode"])
        self.assertEqual(res["record_count"], 1)
        self.assertTrue(res["markdown_digest"].startswith("sha256:"))
        self.assertIn("# URIProcess Invocation Summary", res["markdown"])
        self.assertIn("| `env` | `dev` |", res["markdown"])
        self.assertIn("`production_gate`: `HOLD`", res["markdown"])
        self.assertIs(res["execution_allowed"], False)
        self.assertIs(res["auto_import"], False)
        self.assertIs(res["acceptance_granted"], False)
        self.assertEqual(res["production_gate"], "HOLD")

    def test_fail_closed_on_schema_counts_and_hygiene(self) -> None:
        inv = validate_uri_invocation("proc://wellmanifest-uriprocess/demo/run/v1")
        with self.assertRaisesRegex(ValueError, "invalid_uri_invocation_schema"):
            render_uri_invocation_markdown({"schema": "other"})
        with self.assertRaisesRegex(ValueError, "invalid_uri_invocation_valid_flag"):
            render_uri_invocation_markdown({**inv, "valid": False})
        with self.assertRaisesRegex(ValueError, "invalid_uri_invocation_record_count"):
            render_uri_invocation_markdown({**inv, "record_count": 99})
        for unsafe, code in (
            ("/h" + "ome/alice/secret", "host_path_leak"),
            ("s" + "k-" + ("A" * 24), "secret_pattern_detected"),
            ("4111" + (" 1111" * 3), "payment_card_pan_forbidden"),
        ):
            with self.assertRaisesRegex(ValueError, code):
                render_uri_invocation_markdown({**inv, "query": {"note": unsafe}})


if __name__ == "__main__":
    unittest.main()
