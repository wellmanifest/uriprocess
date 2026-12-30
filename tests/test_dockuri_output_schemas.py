# SPDX-License-Identifier: Apache-2.0
"""Validate closed typed outputSchema contracts for all 16 DockURI v1 operations."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from typing import Any

try:
    from jsonschema import Draft202012Validator
except ImportError:  # pragma: no cover - stdlib-only environment fallback
    Draft202012Validator = None  # type: ignore[assignment]

ROOT = Path(__file__).resolve().parents[1]
OPS_DIR = ROOT / "operations"
MANIFEST_PATH = OPS_DIR / "dockuri.json"
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from process_profile import validate_process_contract, verify_process_contract_graph  # noqa: E402
from registry_resolver import resolve_registry_manifests, resolve_registry_paths  # noqa: E402
from resolver_bridge import (  # noqa: E402
    compare_three_urn_resolvers,
    project_to_registry_bindings,
    qualify_synthetic_invocations,
)
from urn_binding import classify_registry_bindings, validate_process_binding  # noqa: E402

_SHA = "sha256:" + ("a" * 64)
_ALLOWED_RT = frozenset({"urn:example:runtime:policy-static:v1"})


def _load_manifest() -> dict[str, Any]:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def _roundtrip(value: Any) -> Any:
    return json.loads(json.dumps(value))


def _check_schema_and_value(schema: dict[str, Any], value: Any) -> None:
    if Draft202012Validator is not None:
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema).validate(_roundtrip(value))


class DockuriOutputSchemaTests(unittest.TestCase):
    def test_all_sixteen_operations_have_closed_typed_output_schemas(self) -> None:
        manifest = _load_manifest()
        ops = manifest["operations"]
        self.assertEqual(len(ops), 16)
        for op in ops:
            out_schema = op.get("outputSchema")
            self.assertIsInstance(out_schema, dict, op["id"])
            self.assertIs(out_schema.get("additionalProperties"), False, op["id"])
            self.assertTrue(out_schema.get("required"), op["id"])
            self.assertTrue(out_schema.get("properties"), op["id"])
            if Draft202012Validator is not None:
                Draft202012Validator.check_schema(out_schema)

    def test_all_schemas_are_recursively_closed(self) -> None:
        manifest = _load_manifest()
        issues: list[str] = []
        forbidden_ref_keys = ("$ref", "$recursiveRef", "$dynamicRef")

        def _scan(schema: Any, path: str) -> None:
            if not isinstance(schema, dict):
                return
            for ref_key in forbidden_ref_keys:
                if ref_key in schema:
                    issues.append(f"{path}: forbidden {ref_key} for CoTutorial repo-registry compatibility")
            raw_type = schema.get("type")
            if isinstance(raw_type, list):
                types = [t for t in raw_type if isinstance(t, str)]
            elif isinstance(raw_type, str):
                types = [raw_type]
            else:
                types = []
            if "object" in types:
                additional = schema.get("additionalProperties")
                typed_map = isinstance(additional, dict) and bool(additional.get("type"))
                if additional is not False and not typed_map:
                    issues.append(f"{path}: open object additionalProperties={additional!r}")
                for prop_name, prop_schema in (schema.get("properties") or {}).items():
                    _scan(prop_schema, f"{path}.properties.{prop_name}")
                if isinstance(additional, dict) and additional.get("type") == "object":
                    _scan(additional, f"{path}.additionalProperties")
            if "array" in types:
                items = schema.get("items")
                if not isinstance(items, dict):
                    issues.append(f"{path}: array missing items schema")
                else:
                    _scan(items, f"{path}.items")
            for branch_key in ("anyOf", "oneOf", "allOf"):
                for idx, branch in enumerate(schema.get(branch_key) or []):
                    _scan(branch, f"{path}.{branch_key}[{idx}]")

        for op in manifest["operations"]:
            _scan(op["inputSchema"], f"{op['id']}.inputSchema")
            _scan(op["outputSchema"], f"{op['id']}.outputSchema")

        self.assertEqual(issues, [])

    def test_seven_newly_typed_operations_validate_live_outputs(self) -> None:
        manifest = _load_manifest()
        ops = {op["id"]: op for op in manifest["operations"]}

        binding = {
            "process_uri": "proc://wellmanifest-uriprocess/demo/v1",
            "inputs_urn": "urn:example:in:v1",
            "logic_urn": "urn:example:logic:v1",
            "outputs_urn": "urn:example:out:v1",
            "runtime_ref": "urn:example:runtime:policy-static:v1",
            "contract_version": "0.1.0",
        }
        binding_res = validate_process_binding(binding)
        _check_schema_and_value(ops["validate_process_binding"]["outputSchema"], binding_res)

        classify_res = classify_registry_bindings([binding, {"process_uri": "proc://example/gap/v1"}])
        _check_schema_and_value(ops["classify_registry_bindings"]["outputSchema"], classify_res)

        node_a = {
            "id": "total",
            "uri": "proc://example/total/v1",
            "inputs_urn": "urn:example:lines:v1",
            "logic_urn": "urn:example:total:v1",
            "outputs_urn": "urn:example:money:v1",
            "runtimeRef": "urn:example:runtime:policy-static:v1",
            "contract_version": "0.1.0",
            "artifact_digest": _SHA,
        }
        node_b = {
            "id": "label",
            "uri": "proc://example/label/v1",
            "inputs_urn": "urn:example:money:v1",
            "logic_urn": "urn:example:label:v1",
            "outputs_urn": "urn:example:summary:v1",
            "runtimeRef": "urn:example:runtime:policy-static:v1",
            "contract_version": "0.1.0",
            "artifact_digest": _SHA,
            "depends_on": ["total"],
        }
        profile_res = validate_process_contract(node_a, allowed_runtime_refs=_ALLOWED_RT)
        _check_schema_and_value(ops["validate_process_contract"]["outputSchema"], profile_res)

        graph_res = verify_process_contract_graph(
            [node_a, node_b],
            edges=[{"from": "total", "to": "label"}],
            allowed_runtime_refs=_ALLOWED_RT,
        )
        _check_schema_and_value(ops["verify_process_contract_graph"]["outputSchema"], graph_res)

        resolution = resolve_registry_manifests([manifest], required_logical_names=["missing_op_smoke"])
        _check_schema_and_value(ops["resolve_registry_manifests"]["outputSchema"], resolution)

        path_resolution = resolve_registry_paths([MANIFEST_PATH])
        _check_schema_and_value(ops["resolve_registry_paths"]["outputSchema"], path_resolution)

        mapping_profile = validate_process_contract(
            {
                **node_a,
                "runtimeRef": {
                    "ref": "urn:example:runtime:policy-static:v1",
                    "version": "1.0.0",
                    "mode": "metadata-only",
                },
            },
            allowed_runtime_refs=_ALLOWED_RT,
        )
        _check_schema_and_value(ops["validate_process_contract"]["outputSchema"], mapping_profile)

        projected = project_to_registry_bindings(resolution, default_version="0.3.0")
        _check_schema_and_value(ops["project_to_registry_bindings"]["outputSchema"], projected)

        compared = compare_three_urn_resolvers([manifest], default_version="0.3.0")
        _check_schema_and_value(ops["compare_three_urn_resolvers"]["outputSchema"], compared)

        qualified = qualify_synthetic_invocations(
            manifest,
            cases={
                "validate_process_binding": {
                    "kwargs": {"binding": binding},
                    "expect_keys": ["schema", "binding_digest"],
                }
            },
            base_dir=ROOT,
        )
        _check_schema_and_value(ops["qualify_synthetic_invocations"]["outputSchema"], qualified)

        if Draft202012Validator is None:
            return

        # Negative assertions against authority escalation and invalid statuses.
        for op_id, sample, forged_patch in (
            ("validate_process_binding", binding_res, {"execution_authority": True}),
            ("validate_process_binding", binding_res, {"production_gate": "PASS"}),
            ("classify_registry_bindings", classify_res, {"status": "APPROVED"}),
            ("validate_process_contract", profile_res, {"execution_allowed": True}),
            ("validate_process_contract", profile_res, {"acceptance_granted": True}),
            ("verify_process_contract_graph", graph_res, {"executed": True}),
            ("project_to_registry_bindings", projected, {"authority": True}),
            ("compare_three_urn_resolvers", compared, {"status": "ACCEPTED"}),
            ("qualify_synthetic_invocations", qualified, {"auto_import": True}),
            ("qualify_synthetic_invocations", qualified, {"extra_field": "unexpected"}),
        ):
            validator = Draft202012Validator(ops[op_id]["outputSchema"])
            payload = _roundtrip(sample)
            payload.update(forged_patch)
            self.assertFalse(validator.is_valid(payload), f"{op_id} accepted {forged_patch}")

        # Negative assertions against forged extra keys in nested objects.
        for op_id, sample, mutator in (
            (
                "resolve_registry_manifests",
                resolution,
                lambda p: p["operations"][0].update({"extra": True}),
            ),
            (
                "classify_registry_bindings",
                classify_res,
                lambda p: p["entries"][0].update({"extra": True}),
            ),
            (
                "verify_process_contract_graph",
                graph_res,
                lambda p: p["edges"][0].update({"extra": True}),
            ),
            (
                "project_to_registry_bindings",
                projected,
                lambda p: p["bindings"][0].update({"extra": True}),
            ),
            (
                "qualify_synthetic_invocations",
                qualified,
                lambda p: p["results"][0].update({"extra": True}),
            ),
        ):
            validator = Draft202012Validator(ops[op_id]["outputSchema"])
            payload = _roundtrip(sample)
            mutator(payload)
            self.assertFalse(validator.is_valid(payload), f"{op_id} accepted nested extra key")


if __name__ == "__main__":
    unittest.main()
