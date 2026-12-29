# SPDX-License-Identifier: Apache-2.0
"""Tests for operations.resolver_bridge (Atlas r6.52 P3)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPS_DIR = ROOT / "operations"
MANIFEST_PATH = OPS_DIR / "dockuri.json"
if str(OPS_DIR) not in sys.path:
    sys.path.insert(0, str(OPS_DIR))

from process_profile import validate_process_contract, verify_process_contract_graph  # noqa: E402
from process_profile_markdown import (  # noqa: E402
    PROCESS_GRAPH_MARKDOWN_SCHEMA,
    PROCESS_PROFILE_MARKDOWN_SCHEMA,
    render_process_contract_graph_markdown,
)
from registry_resolver import resolve_registry_manifests  # noqa: E402
from resolver_bridge import (  # noqa: E402
    BRIDGE_REPORT_SCHEMA,
    INVOCATION_REPORT_SCHEMA,
    REGISTRY_BINDING_SCHEMA,
    compare_three_urn_resolvers,
    project_to_registry_bindings,
    qualify_synthetic_invocations,
    validate_registry_binding_parity,
)
from resolver_parity_markdown import (  # noqa: E402
    BRIDGE_MARKDOWN_SCHEMA,
    INVOCATION_MARKDOWN_SCHEMA,
    render_synthetic_invocation_qualification_markdown,
    render_three_urn_parity_markdown,
)
from uri_contract import validate_uri_invocation  # noqa: E402
from uri_contract_markdown import URI_INVOCATION_MARKDOWN_SCHEMA  # noqa: E402
from urn_binding import classify_registry_bindings, validate_process_binding  # noqa: E402
from urn_binding_markdown import (  # noqa: E402
    REGISTRY_GAP_MARKDOWN_SCHEMA,
    URN_BINDING_MARKDOWN_SCHEMA,
)


def _load_manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


class ResolverBridgeTests(unittest.TestCase):
    def test_project_and_compare_self_manifest_parity(self) -> None:
        manifest = _load_manifest()
        self.assertEqual(len(manifest["operations"]), 16)

        resolution = resolve_registry_manifests([manifest])
        projected = project_to_registry_bindings(resolution, default_version="0.3.0")
        self.assertEqual(projected["schema"], REGISTRY_BINDING_SCHEMA)
        self.assertEqual(projected["binding_count"], 16)
        self.assertIs(projected["authority"], False)
        self.assertEqual(projected["production_gate"], "HOLD")

        for binding in projected["bindings"]:
            self.assertEqual(binding["repository"], "wellmanifest/uriprocess")
            self.assertEqual(validate_registry_binding_parity(binding), [])

        compare = compare_three_urn_resolvers([manifest], default_version="0.3.0")
        self.assertEqual(compare["schema"], BRIDGE_REPORT_SCHEMA)
        self.assertEqual(compare["status"], "PASS")
        self.assertEqual(compare["registry_valid_count"], 16)
        self.assertEqual(compare["registry_invalid_count"], 0)
        self.assertEqual(compare["divergences"], [])
        self.assertTrue(compare["parity_digest"].startswith("sha256:"))
        self.assertIs(compare["authority"], False)
        self.assertIs(compare["auto_import"], False)
        self.assertEqual(compare["production_gate"], "HOLD")

        # Cross-check against sibling wellmanifest/registry if importable in this workspace.
        sibling_src = ROOT.parents[1] / "registry" / "src"
        if sibling_src.is_dir():
            if str(sibling_src) not in sys.path:
                sys.path.insert(0, str(sibling_src))
            try:
                from wellmanifest_registry.cross_repo import validate_three_urn_binding

                cross = compare_three_urn_resolvers(
                    [manifest],
                    default_version="0.3.0",
                    registry_validator=validate_three_urn_binding,
                )
                self.assertEqual(cross["status"], "PASS")
                self.assertEqual(cross["registry_valid_count"], 16)
                self.assertEqual(cross["parity_digest"], compare["parity_digest"])
            except ImportError:
                pass

    def test_fail_closed_parity_guards(self) -> None:
        bad_http = {
            "schema": "wellmanifest.dockuri/manifest/v1",
            "app": "demo-app",
            "repository": "https://github.com/wellmanifest/demo",
            "authority": "catalog_only_no_execution_grant",
            "grants_execution_authority": False,
            "operations": [
                {
                    "id": "bad_op",
                    "uri": "https://example.invalid/mutable",
                    "effects": ["pure"],
                    "runtimeRef": "operations/a.py:f",
                    "inputSchema": {"type": "object", "additionalProperties": False},
                    "outputSchema": {"type": "object"},
                }
            ],
        }
        res_http = compare_three_urn_resolvers([bad_http])
        self.assertEqual(res_http["status"], "FAIL")

        bad_effect_binding = {
            "logical_name": "write_op",
            "repository": "wellmanifest/demo",
            "process_urn": "proc://wellmanifest-demo/write/v1",
            "logic_urn": "urn:wellmanifest:logic:demo:write:v1",
            "schema_urn": "urn:wellmanifest:schema:demo:write:input:v1",
            "runtime_ref": "operations/a.py:f",
            "version": "0.1.0",
            "effects": ["write"],
        }
        codes = [f["code"] for f in validate_registry_binding_parity(bad_effect_binding)]
        self.assertIn("REG-XREPO-EFFECT", codes)

        non_distinct = dict(bad_effect_binding)
        non_distinct["effects"] = ["pure"]
        non_distinct["logic_urn"] = non_distinct["process_urn"]
        nd_codes = [f["code"] for f in validate_registry_binding_parity(non_distinct)]
        self.assertIn("REG-XREPO-URN", nd_codes)

        manifest = _load_manifest()
        missing = compare_three_urn_resolvers(
            [manifest],
            required_logical_names=["missing_operation_xyz"],
        )
        self.assertEqual(missing["status"], "UNKNOWN")
        self.assertTrue(any(g.get("logical_name") == "missing_operation_xyz" for g in missing["gaps"]))

    def test_qualify_all_nine_self_manifest_operations(self) -> None:
        manifest = _load_manifest()
        resolution = resolve_registry_manifests([manifest])
        binding = {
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
        registry_candidate = {
            "logical_name": "resolve_registry",
            "native_uri": None,
            "input_schema_urn": None,
            "output_schema_urn": None,
            "runtime_ref": None,
            "execution_authority": False,
        }
        descriptor = {
            "id": "total",
            "uri": "https://example.invalid/process/product-total/v2",
            "inputs_urn": "urn:example:uri2flow:schema:product-lines:v1",
            "logic_urn": "urn:example:uri2flow:logic:product-total:policy-v1",
            "outputs_urn": "urn:example:uri2flow:schema:money:v1",
            "runtimeRef": "urn:example:runtime:policy-static:v1",
            "contract_version": "0.1.0",
            "artifact_digest": "sha256:" + ("a" * 64),
        }
        parity_report = compare_three_urn_resolvers([manifest])
        inv_report = qualify_synthetic_invocations(manifest, {}, base_dir=ROOT)
        profile_report = validate_process_contract(descriptor)
        graph_report = verify_process_contract_graph([descriptor], [])
        binding_report = validate_process_binding(binding)
        gap_report = classify_registry_bindings([registry_candidate])
        inv_sample = validate_uri_invocation("proc://wellmanifest-uriprocess/demo/run/v1?env=dev")
        cases = {
            "resolve_registry_manifests": {"kwargs": {"manifests": [manifest]}, "expect_field_equals": {"status": "PASS", "operation_count": 16}},
            "resolve_registry_paths": {"kwargs": {"paths": [str(MANIFEST_PATH)]}, "expect_field_equals": {"status": "PASS", "operation_count": 16}},
            "validate_process_binding": {"kwargs": {"binding": binding}, "expect_keys": ["valid", "binding_digest", "production_gate"]},
            "classify_registry_bindings": {"kwargs": {"bindings": [registry_candidate]}, "expect_keys": ["schema", "status", "findings"]},
            "validate_process_contract": {"kwargs": {"descriptor": descriptor}, "expect_keys": ["valid", "profile_digest", "production_gate"]},
            "verify_process_contract_graph": {"kwargs": {"nodes": [descriptor], "edges": []}, "expect_keys": ["valid", "graph_digest", "production_gate"]},
            "project_to_registry_bindings": {"kwargs": {"resolution": resolution}, "expect_field_equals": {"binding_count": 16, "production_gate": "HOLD"}},
            "compare_three_urn_resolvers": {"kwargs": {"manifests": [manifest]}, "expect_field_equals": {"status": "PASS", "registry_valid_count": 16}},
            "qualify_synthetic_invocations": {"kwargs": {"manifest": manifest, "cases": {}, "base_dir": str(ROOT)}, "expect_field_equals": {"status": "UNKNOWN", "operation_count": 16, "callable_only_count": 16}},
            "render_three_urn_parity_markdown": {"kwargs": {"report": parity_report}, "expect_field_equals": {"schema": BRIDGE_MARKDOWN_SCHEMA, "valid": True, "status": "PASS", "production_gate": "HOLD"}},
            "render_synthetic_invocation_qualification_markdown": {"kwargs": {"report": inv_report}, "expect_field_equals": {"schema": INVOCATION_MARKDOWN_SCHEMA, "valid": True, "status": "UNKNOWN", "production_gate": "HOLD"}},
            "render_process_contract_graph_markdown": {"kwargs": {"report": graph_report}, "expect_field_equals": {"schema": PROCESS_GRAPH_MARKDOWN_SCHEMA, "valid": True, "node_count": 1, "production_gate": "HOLD"}},
            "render_process_contract_markdown": {"kwargs": {"report": profile_report}, "expect_field_equals": {"schema": PROCESS_PROFILE_MARKDOWN_SCHEMA, "valid": True, "production_gate": "HOLD"}},
            "render_registry_gap_report_markdown": {"kwargs": {"report": gap_report}, "expect_field_equals": {"schema": REGISTRY_GAP_MARKDOWN_SCHEMA, "valid": True, "status": "GAP_REQUIRED", "production_gate": "HOLD"}},
            "render_process_binding_markdown": {"kwargs": {"report": binding_report}, "expect_field_equals": {"schema": URN_BINDING_MARKDOWN_SCHEMA, "valid": True, "production_gate": "HOLD"}},
            "render_uri_invocation_markdown": {"kwargs": {"invocation": inv_sample}, "expect_field_equals": {"schema": URI_INVOCATION_MARKDOWN_SCHEMA, "valid": True, "production_gate": "HOLD"}},
        }
        report = qualify_synthetic_invocations(manifest, cases, base_dir=ROOT)
        self.assertEqual(report["schema"], INVOCATION_REPORT_SCHEMA)
        self.assertEqual(report["status"], "PASS", report)
        self.assertEqual((report["operation_count"], report["callable_count"], report["invoked_pass_count"]), (16, 16, 16))
        gmd = render_process_contract_graph_markdown(graph_report)
        self.assertEqual(gmd, render_process_contract_graph_markdown(graph_report))
        self.assertIn("# Process Contract Graph", gmd["markdown"])
        for bad, pat in (({"schema": "x"}, "invalid_process_graph_schema"), ({**graph_report, "production_gate": "GO"}, "hold_invariants_violated"), ({**graph_report, "graph_digest": "sha256:" + "0" * 64}, "graph_digest_mismatch")):
            with self.assertRaisesRegex(ValueError, pat):
                render_process_contract_graph_markdown(bad)
        imd = render_synthetic_invocation_qualification_markdown(report)
        self.assertEqual(imd, render_synthetic_invocation_qualification_markdown(report))
        self.assertIn("# Synthetic Invocation Qualification", imd["markdown"])
        for bad, pat in (({"schema": "x"}, "invalid_invocation_qualification_schema"), ({**report, "production_gate": "GO"}, "hold_invariants_violated"), ({**report, "operation_count": 99}, "report_digest_mismatch")):
            with self.assertRaisesRegex(ValueError, pat):
                render_synthetic_invocation_qualification_markdown(bad)
        self.assertEqual(report["invoked_error_count"], 0)
        self.assertEqual(report["callable_only_count"], 0)
        self.assertEqual(report["blocked_count"], 0)
        self.assertIs(report["authority"], False)
        self.assertEqual(report["production_gate"], "HOLD")

    def test_qualification_negative_and_boundary_cases(self) -> None:
        invoked_flag = []

        def unsafe_fn() -> dict:
            invoked_flag.append(True)
            return {"ok": True}

        def raising_fn() -> dict:
            raise RuntimeError("synthetic boom")

        manifest = {
            "schema": "wellmanifest.dockuri/manifest/v1",
            "app": "demo",
            "repository": "https://github.com/wellmanifest/demo",
            "authority": "catalog_only_no_execution_grant",
            "grants_execution_authority": False,
            "operations": [
                {
                    "id": "only_callable",
                    "uri": "proc://demo/callable/v1",
                    "effects": ["pure"],
                    "runtimeRef": "operations/x.py:only_callable",
                    "inputSchema": {"type": "object", "additionalProperties": False, "required": [], "properties": {}},
                    "outputSchema": {"type": "object"},
                },
                {
                    "id": "unsafe_write",
                    "uri": "proc://demo/write/v1",
                    "effects": ["write"],
                    "runtimeRef": "operations/x.py:unsafe",
                    "inputSchema": {"type": "object", "additionalProperties": False, "required": [], "properties": {}},
                    "outputSchema": {"type": "object"},
                },
                {
                    "id": "boom",
                    "uri": "proc://demo/boom/v1",
                    "effects": ["pure"],
                    "runtimeRef": "operations/x.py:boom",
                    "inputSchema": {"type": "object", "additionalProperties": False, "required": [], "properties": {}},
                    "outputSchema": {"type": "object"},
                },
            ],
        }
        mapping = {
            "operations/x.py:only_callable": lambda: {"ok": True},
            "operations/x.py:unsafe": unsafe_fn,
            "operations/x.py:boom": raising_fn,
        }
        report = qualify_synthetic_invocations(
            manifest,
            {"boom": {"kwargs": {}}, "unsafe_write": {"kwargs": {}}},
            callable_resolver=mapping.get,
        )
        self.assertEqual(invoked_flag, [])
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["callable_only_count"], 1)
        self.assertEqual(report["blocked_count"], 1)
        self.assertEqual(report["invoked_error_count"], 1)
        statuses = {r["id"]: r["status"] for r in report["results"]}
        self.assertEqual(statuses["only_callable"], "callable_only_not_invoked")
        self.assertEqual(statuses["unsafe_write"], "blocked_unsafe_effect")
        self.assertEqual(statuses["boom"], "synthetic_invoked_error")

        bad_auth = dict(manifest)
        bad_auth["grants_execution_authority"] = True
        denied = qualify_synthetic_invocations(bad_auth, {}, callable_resolver=mapping.get)
        self.assertEqual(denied["status"], "FAIL")
        self.assertEqual(denied["error"], "authority_violation")


    def test_compare_bridge_qualified_namespaces_and_alias_passthrough(self) -> None:
        report_uri = "proc://wellmanifest-report/validate-return-package/v1"
        va_uri = "proc://wellmanifest-validation-attestation/validate-return-package/v1"
        manifests = [
            {
                "schema": "wellmanifest.dockuri/manifest/v1",
                "app": "wellmanifest-report",
                "repository": "https://github.com/wellmanifest/report",
                "authority": "catalog_only_no_execution_grant",
                "grants_execution_authority": False,
                "operations": [
                    {
                        "id": "validate_return_package",
                        "uri": report_uri,
                        "effects": ["read"],
                        "runtimeRef": "operations/return_package_validator.py:validate_return_package",
                        "inputSchema": {"type": "object", "additionalProperties": False},
                        "outputSchema": {"type": "object"},
                    }
                ],
            },
            {
                "schema": "wellmanifest.dockuri/manifest/v1",
                "app": "wellmanifest-validation-attestation",
                "repository": "https://github.com/wellmanifest/validation-attestation",
                "authority": "catalog_only_no_execution_grant",
                "grants_execution_authority": False,
                "operations": [
                    {
                        "id": "validate_return_package",
                        "uri": va_uri,
                        "effects": ["pure"],
                        "runtimeRef": "src/return_package_validator.py:validate_return_package",
                        "inputSchema": {"type": "object", "additionalProperties": False},
                        "outputSchema": {"type": "object"},
                    }
                ],
            },
        ]
        qualified = compare_three_urn_resolvers(
            manifests,
            required_logical_names=(
                "wellmanifest-report:validate_return_package",
                "wellmanifest-validation-attestation:validate_return_package",
            ),
            use_qualified_logical_names=True,
        )
        self.assertEqual(qualified["status"], "PASS")
        self.assertEqual(qualified["registry_valid_count"], 2)
        self.assertEqual(
            sorted(b["logical_name"] for b in qualified["bindings"]),
            [
                "wellmanifest-report:validate_return_package",
                "wellmanifest-validation-attestation:validate_return_package",
            ],
        )
        self.assertIs(qualified["authority"], False)
        self.assertEqual(qualified["production_gate"], "HOLD")

        bare_conflict = compare_three_urn_resolvers(
            manifests,
            required_logical_names=("validate_return_package",),
        )
        self.assertEqual(bare_conflict["status"], "UNKNOWN")
        self.assertEqual(bare_conflict["gaps"][0]["gap_code"], "GAP-REG-CONFLICT")

        aliased = compare_three_urn_resolvers(
            manifests,
            required_logical_names=("validate_return_package",),
            logical_name_aliases={"validate_return_package": report_uri},
        )
        self.assertEqual(aliased["status"], "PASS")

    def test_pinned_r655_report_attestation_and_contract_config_consumer_parity(self) -> None:
        def _m(app: str, repo: str, ops: list[tuple[str, str, str, str]]) -> dict:
            return {
                "schema": "wellmanifest.dockuri/manifest/v1",
                "app": app,
                "repository": f"https://github.com/{repo}",
                "authority": "catalog_only_no_execution_grant",
                "grants_execution_authority": False,
                "operations": [
                    {
                        "id": oid,
                        "uri": uri,
                        "effects": [eff],
                        "runtimeRef": ref,
                        "inputSchema": {"type": "object", "additionalProperties": False},
                        "outputSchema": {"type": "object"},
                    }
                    for oid, uri, eff, ref in ops
                ],
            }

        rep_uri = "proc://wellmanifest-report/validate-report-return-package/v1"
        va_uri = "proc://wellmanifest-validation-attestation/validate-return-package/v1"
        rep_va = [
            _m("wellmanifest-report", "wellmanifest/report", [
                ("validate_report_return_package", rep_uri, "read", "operations/return_package_validator.py:validate_return_package"),
            ]),
            _m("wellmanifest-validation-attestation", "wellmanifest/validation-attestation", [
                ("validate_attestation_return_package", va_uri, "pure", "src/return_package_validator.py:validate_return_package"),
            ]),
        ]
        bare = compare_three_urn_resolvers(
            rep_va,
            required_logical_names=("validate_report_return_package", "validate_attestation_return_package"),
        )
        self.assertEqual((bare["status"], bare["registry_valid_count"], bare["divergences"], bare["authority"], bare["production_gate"]), ("PASS", 2, [], False, "HOLD"))
        q_rv = compare_three_urn_resolvers(
            rep_va,
            required_logical_names=("wellmanifest-report:validate_report_return_package", "wellmanifest-validation-attestation:validate_attestation_return_package"),
            use_qualified_logical_names=True,
        )
        self.assertEqual((q_rv["status"], q_rv["registry_valid_count"], q_rv["divergences"], q_rv["authority"], q_rv["production_gate"]), ("PASS", 2, [], False, "HOLD"))
        obsolete = compare_three_urn_resolvers(rep_va, required_logical_names=("validate_return_package",))
        self.assertEqual((obsolete["status"], obsolete["gaps"][0]["gap_code"]), ("UNKNOWN", "GAP-REG-UNRESOLVED"))

        cc = [
            _m("wellmanifest-poa", "wellmanifest/poa", [
                ("run_all", "proc://wellmanifest-poa/conformance/run-all/v1", "read", "standard/conformance.py:run_all"),
                ("resolve_urlni_binding", "proc://wellmanifest-poa/urlni/resolve-binding/v1", "pure", "standard/urlni_binding.py:resolve_urlni_binding"),
            ]),
            _m("wellmanifest-saas-lifecycle", "wellmanifest/saas-lifecycle", [
                ("run_all", "proc://wellmanifest-saas-lifecycle/conformance/run-all/v1", "read", "standard/conformance.py:run_all"),
                ("project_usage_ledger", "proc://wellmanifest-saas-lifecycle/usage/project-ledger/v1", "pure", "standard/saas_usage.py:project_usage_ledger"),
            ]),
            _m("wellmanifest-legal-lifecycle", "wellmanifest/legal-lifecycle", [
                ("run_all", "proc://wellmanifest-legal-lifecycle/conformance/run-all/v1", "read", "standard/conformance.py:run_all"),
            ]),
            _m("wellmanifest-taskand", "wellmanifest/taskand", [
                ("evaluate_delivery", "proc://wellmanifest-taskand/delivery/evaluate/v1", "pure", "operations/delivery.py:evaluate"),
                ("adapt_staging_plan", "proc://wellmanifest-taskand/staging/adapt-plan/v1", "pure", "operations/plan_adapter.py:adapt_staging_plan"),
            ]),
        ]
        req_q = (
            "wellmanifest-poa:run_all",
            "wellmanifest-saas-lifecycle:run_all",
            "wellmanifest-legal-lifecycle:run_all",
            "wellmanifest-taskand:evaluate_delivery",
        )
        cc_q = compare_three_urn_resolvers(cc, required_logical_names=req_q, use_qualified_logical_names=True)
        self.assertEqual((cc_q["status"], cc_q["registry_valid_count"], cc_q["registry_invalid_count"], cc_q["divergences"]), ("PASS", 7, 0, []))
        self.assertEqual((cc_q["authority"], cc_q["production_gate"]), (False, "HOLD"))
        conflict = compare_three_urn_resolvers(cc, required_logical_names=("run_all",))
        self.assertEqual((conflict["status"], conflict["gaps"][0]["gap_code"]), ("UNKNOWN", "GAP-REG-CONFLICT"))

        sibling_src = ROOT.parents[1] / "registry" / "src"
        if sibling_src.is_dir():
            if str(sibling_src) not in sys.path:
                sys.path.insert(0, str(sibling_src))
            try:
                from wellmanifest_registry.cross_repo import validate_three_urn_binding

                cross = compare_three_urn_resolvers(
                    cc, required_logical_names=req_q, use_qualified_logical_names=True, registry_validator=validate_three_urn_binding
                )
                self.assertEqual((cross["status"], cross["registry_valid_count"], cross["parity_digest"]), ("PASS", 7, cc_q["parity_digest"]))
            except ImportError:
                pass

    def test_render_three_urn_parity_markdown_deterministic_and_fail_closed(self) -> None:
        import hashlib as _h
        r = compare_three_urn_resolvers([_load_manifest()])
        md = render_three_urn_parity_markdown(r)
        self.assertEqual(md, render_three_urn_parity_markdown(r))
        self.assertEqual((md["schema"], md["valid"], md["status"], md["parity_digest"]), (BRIDGE_MARKDOWN_SCHEMA, True, "PASS", r["parity_digest"]))
        self.assertTrue(md["markdown_digest"].startswith("sha256:"))
        self.assertIn("# 3-URN Resolver Parity", md["markdown"])
        self.assertIn("`production_gate`: `HOLD`", md["markdown"])
        self.assertEqual((md["authority"], md["auto_import"], md["execution_allowed"], md["production_gate"]), (False, False, False, "HOLD"))
        for bad, pat in (({"schema": "x"}, "invalid_resolver_parity_schema"), ({**r, "production_gate": "GO"}, "hold_invariants_violated"), ({**r, "registry_valid_count": 99}, "parity_digest_mismatch")):
            with self.assertRaisesRegex(ValueError, pat):
                render_three_urn_parity_markdown(bad)
        def _re(ov: dict) -> dict:
            m = {**r, **ov}
            keys = ("schema", "status", "uriprocess_status", "uriprocess_digest", "registry_valid_count", "registry_invalid_count", "binding_findings", "divergences", "gaps")
            m["parity_digest"] = "sha256:" + _h.sha256(json.dumps({k: m[k] for k in keys}, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
            return m
        self.assertIn(r"`D\|1`: line break", render_three_urn_parity_markdown(_re({"divergences": [{"code": "D|1", "detail": "line\nbreak"}]}))["markdown"])
        for unsafe, code in (("/h" + "ome/a/u", "host_path_leak"), ("s" + "k-" + ("A" * 24), "secret_pattern_detected"), ("4111" + (" 1111" * 3), "payment_card_pan_forbidden")):
            with self.assertRaisesRegex(ValueError, code):
                render_three_urn_parity_markdown(_re({"gaps": [{"gap_code": "G", "logical_name": unsafe}]}))


if __name__ == "__main__":
    unittest.main()
