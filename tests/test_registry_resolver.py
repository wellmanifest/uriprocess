# SPDX-License-Identifier: Apache-2.0
"""Tests for the cross-repo DockURI registry resolver and operations/dockuri.json."""

from __future__ import annotations

import copy
import importlib.util
import inspect
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPS_DIR = ROOT / "operations"
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from registry_resolver import (  # noqa: E402
    DOCKURI_MANIFEST_SCHEMA,
    REGISTRY_RESOLUTION_SCHEMA,
    resolve_registry_manifests,
    resolve_registry_paths,
)


def _manifest(app: str, repo: str, ops: list[dict], **overrides) -> dict:
    doc = {
        "schema": DOCKURI_MANIFEST_SCHEMA,
        "app": app,
        "repository": repo,
        "authority": "catalog_only_no_execution_grant",
        "grants_execution_authority": False,
        "operations": ops,
    }
    doc.update(overrides)
    return doc


def _op(app: str, op_id: str, slug: str, runtime_ref: str, **overrides) -> dict:
    doc = {
        "id": op_id,
        "name": op_id,
        "uri": f"proc://{app}/{slug}/v1",
        "desc": f"Synthetic read-only operation {op_id}.",
        "effects": ["pure"],
        "runtimeRef": runtime_ref,
        "tags": ["synthetic"],
        "inputSchema": {"type": "object", "additionalProperties": False},
        "outputSchema": {"type": "object", "additionalProperties": False},
    }
    doc.update(overrides)
    return doc


def _load_module_from_path(rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(f"urp_manifest_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class RegistryResolverTests(unittest.TestCase):
    def _assert_hold(self, doc: dict) -> None:
        self.assertIs(doc["authority"], False)
        self.assertIs(doc["auto_import"], False)
        self.assertIs(doc["execution_allowed"], False)
        self.assertIs(doc["acceptance_granted"], False)
        self.assertEqual(doc["production_gate"], "HOLD")

    def test_cross_repo_resolution_and_deterministic_digest(self) -> None:
        manifests = [
            _manifest(
                "wellmanifest-scope",
                "https://github.com/wellmanifest/scope",
                [_op("wellmanifest-scope", "source_diff", "source-diff", "standard/source_diff.py:build_source_diff")],
            ),
            _manifest(
                "wellmanifest-urg",
                "https://github.com/wellmanifest/urg",
                [_op("wellmanifest-urg", "validate_gap", "validate-gap", "standard/reference.py:validate_gap")],
            ),
            _manifest(
                "wellmanifest-validation-attestation",
                "https://github.com/wellmanifest/validation-attestation",
                [
                    _op(
                        "wellmanifest-validation-attestation",
                        "validate_return_package",
                        "validate-return-package",
                        "src/return_package_validator.py:validate_return_package",
                    )
                ],
            ),
        ]
        res = resolve_registry_manifests(
            manifests,
            required_logical_names=("source_diff", "validate_gap", "validate_return_package"),
        )
        again = resolve_registry_manifests(list(reversed(copy.deepcopy(manifests))))
        self.assertEqual(res["schema"], REGISTRY_RESOLUTION_SCHEMA)
        self.assertEqual(res["status"], "PASS")
        self.assertTrue(res["valid"])
        self.assertEqual(res["manifest_count"], 3)
        self.assertEqual(res["operation_count"], 3)
        self.assertEqual(res["resolution_digest"], again["resolution_digest"])
        self.assertEqual(res["gaps"], [])
        self._assert_hold(res)
        for entry in res["operations"]:
            urns = entry["urns"]
            self.assertTrue(urns["logic_urn"].startswith("urn:wellmanifest:logic:"))
            self.assertTrue(urns["input_schema_urn"].startswith("urn:wellmanifest:schema:"))
            self.assertTrue(urns["output_schema_urn"].startswith("urn:wellmanifest:schema:"))

    def test_missing_required_logical_name_emits_unknown_gap(self) -> None:
        m = _manifest(
            "wellmanifest-scope",
            "https://github.com/wellmanifest/scope",
            [_op("wellmanifest-scope", "source_diff", "source-diff", "standard/source_diff.py:build_source_diff")],
        )
        res = resolve_registry_manifests(
            [m],
            required_logical_names=("source_diff", "read_evidence_gaps"),
        )
        self.assertEqual(res["status"], "UNKNOWN")
        self.assertFalse(res["valid"])
        self.assertEqual(res["unresolved_logical_names"], ["read_evidence_gaps"])
        self.assertEqual(
            res["gaps"],
            [
                {
                    "gap_code": "GAP-REG-UNRESOLVED",
                    "logical_name": "read_evidence_gaps",
                    "status": "UNRESOLVED",
                }
            ],
        )

    def test_fail_closed_guards(self) -> None:
        op_a = _op("app-a", "op_one", "op-one", "standard/a.py:fn")
        dup = _manifest("app-b", "https://example.invalid/b", [copy.deepcopy(op_a)])
        res = resolve_registry_manifests([_manifest("app-a", "https://example.invalid/a", [op_a]), dup])
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("duplicate_uri", res["findings"])

        bad_effect = _manifest(
            "app-a",
            "https://example.invalid/a",
            [_op("app-a", "w", "write-op", "standard/a.py:fn", effects=["write"])],
        )
        self.assertIn("unsafe_effects", resolve_registry_manifests([bad_effect])["findings"])

        bad_auth = _manifest(
            "app-a",
            "https://example.invalid/a",
            [op_a],
            grants_execution_authority=True,
        )
        self.assertIn("authority_violation", resolve_registry_manifests([bad_auth])["findings"])

        http_uri = _manifest(
            "app-a",
            "https://example.invalid/a",
            [_op("app-a", "h", "h", "standard/a.py:fn", uri="https://example.invalid/run")],
        )
        self.assertIn("forbidden_http_endpoint", resolve_registry_manifests([http_uri])["findings"])

        bad_ref = _manifest(
            "app-a",
            "https://example.invalid/a",
            [_op("app-a", "r", "r", "../escape.py:fn")],
        )
        self.assertIn("invalid_runtime_ref", resolve_registry_manifests([bad_ref])["findings"])

        secret_val = "sk" + "-ant-synthetic-0000"
        with_secret = _manifest(
            "app-a",
            "https://example.invalid/a",
            [_op("app-a", "s", "s", "standard/a.py:fn", desc=secret_val)],
        )
        self.assertIn("secret_detected", resolve_registry_manifests([with_secret])["findings"])

    def test_path_loader_rejects_symlinks_duplicates_and_oversize(self) -> None:
        valid = _manifest(
            "app-a",
            "https://example.invalid/a",
            [_op("app-a", "op_a", "op-a", "standard/a.py:fn")],
        )
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            good = base / "dockuri.json"
            good.write_text(json.dumps(valid), encoding="utf-8")
            link = base / "link.json"
            link.symlink_to(good)
            dup = base / "dup.json"
            dup.write_text('{"schema": "x", "schema": "y"}', encoding="utf-8")

            self.assertIn("manifest_unreadable", resolve_registry_paths([link])["findings"])
            self.assertIn("invalid_manifest_json", resolve_registry_paths([dup])["findings"])
            self.assertIn(
                "manifest_size_limit_exceeded",
                resolve_registry_paths([good], max_file_bytes=16)["findings"],
            )

    def test_self_manifest_resolves_and_matches_callable_signatures(self) -> None:
        manifest_path = ROOT / "operations" / "dockuri.json"
        res = resolve_registry_paths(
            [manifest_path],
            required_logical_names=(
                "resolve_registry_manifests",
                "resolve_registry_paths",
                "validate_process_binding",
                "classify_registry_bindings",
                "validate_process_contract",
                "verify_process_contract_graph",
            ),
        )
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["operation_count"], 15)
        self._assert_hold(res)

        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        for op in raw["operations"]:
            self.assertTrue(op["uri"].startswith("proc://wellmanifest-uriprocess/"))
            rel_path, symbol = op["runtimeRef"].split(":", 1)
            self.assertTrue(rel_path.startswith("operations/"))
            mod = _load_module_from_path(rel_path)
            target = getattr(mod, symbol, None)
            self.assertTrue(callable(target), f"{op['runtimeRef']} is not callable")
            params = set(inspect.signature(target).parameters)
            declared = set(op["inputSchema"]["properties"])
            required = set(op["inputSchema"]["required"])
            self.assertTrue(required.issubset(params))
            self.assertTrue(declared.issubset(params))


    def test_colliding_logical_name_fails_closed_supports_qualified_and_alias(self) -> None:
        report_uri = "proc://wellmanifest-report/validate-return-package/v1"
        va_uri = "proc://wellmanifest-validation-attestation/validate-return-package/v1"
        manifests = [
            _manifest(
                "wellmanifest-report",
                "https://github.com/wellmanifest/report",
                [
                    _op(
                        "wellmanifest-report",
                        "validate_return_package",
                        "validate-return-package",
                        "operations/return_package_validator.py:validate_return_package",
                    )
                ],
            ),
            _manifest(
                "wellmanifest-validation-attestation",
                "https://github.com/wellmanifest/validation-attestation",
                [
                    _op(
                        "wellmanifest-validation-attestation",
                        "validate_return_package",
                        "validate-return-package",
                        "src/return_package_validator.py:validate_return_package",
                    )
                ],
            ),
        ]

        # Bare colliding name must NOT resolve silently via first-wins.
        bare = resolve_registry_manifests(
            manifests,
            required_logical_names=("validate_return_package",),
        )
        self.assertEqual(bare["status"], "UNKNOWN")
        self.assertNotIn("validate_return_package", bare["by_logical_name"])
        self.assertEqual(
            bare["logical_name_collisions"],
            {"validate_return_package": [report_uri, va_uri]},
        )
        self.assertEqual(bare["gaps"][0]["gap_code"], "GAP-REG-CONFLICT")
        self.assertEqual(bare["gaps"][0]["colliding_uris"], [report_uri, va_uri])
        self._assert_hold(bare)

        # Qualified app:op_id names resolve both distinct URIs unambiguously.
        qualified = resolve_registry_manifests(
            manifests,
            required_logical_names=(
                "wellmanifest-report:validate_return_package",
                "wellmanifest-validation-attestation:validate_return_package",
            ),
        )
        self.assertEqual(qualified["status"], "PASS")
        self.assertEqual(
            qualified["by_qualified_name"]["wellmanifest-report:validate_return_package"]["uri"],
            report_uri,
        )
        self.assertEqual(
            qualified["by_qualified_name"]["wellmanifest-validation-attestation:validate_return_package"]["uri"],
            va_uri,
        )

        # Explicit valid alias resolves bare name deterministically.
        aliased = resolve_registry_manifests(
            manifests,
            required_logical_names=("validate_return_package",),
            logical_name_aliases={"validate_return_package": report_uri},
        )
        self.assertEqual(aliased["status"], "PASS")
        self.assertEqual(aliased["by_logical_name"]["validate_return_package"]["uri"], report_uri)
        self.assertEqual(aliased["resolved_aliases"], {"validate_return_package": report_uri})

        # Invalid alias target fails closed.
        bad_alias = resolve_registry_manifests(
            manifests,
            logical_name_aliases={"validate_return_package": "proc://unknown/op/v1"},
        )
        self.assertEqual(bad_alias["status"], "FAIL")
        self.assertIn("invalid_logical_name_alias", bad_alias["findings"])


if __name__ == "__main__":
    unittest.main()
