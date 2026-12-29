# SPDX-License-Identifier: Apache-2.0
"""Tests for the additive read-only uriprocess.contract-profile/v1 verifier."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

_OPS_DIR = Path(__file__).resolve().parents[1] / "operations"
if str(_OPS_DIR) not in sys.path:
    sys.path.insert(0, str(_OPS_DIR))

from process_profile import (  # noqa: E402
    PROCESS_GRAPH_PROFILE_SCHEMA,
    PROCESS_PROFILE_SCHEMA,
    validate_process_contract,
    verify_process_contract_graph,
)
from uri_contract import validate_uri_invocation  # noqa: E402
from urp_io import ConformanceError  # noqa: E402

_ALLOWED_RT = frozenset({"urn:example:runtime:policy-static:v1"})
_VALID_SHA = "sha256:" + ("a" * 64)


def _node(node_id: str, uri: str, inp: str, logic: str, out: str, **extra: object) -> dict:
    base = {
        "id": node_id,
        "uri": uri,
        "inputs_urn": inp,
        "logic_urn": logic,
        "outputs_urn": out,
        "runtimeRef": "urn:example:runtime:policy-static:v1",
        "contract_version": "0.1.0",
        "artifact_digest": _VALID_SHA,
    }
    base.update(extra)
    return base


def _products_nodes() -> list[dict]:
    return [
        _node(
            "total",
            "https://example.invalid/process/product-total/v2",
            "urn:example:uri2flow:schema:product-lines:v1",
            "urn:example:uri2flow:logic:product-total:policy-v1",
            "urn:example:uri2flow:schema:money:v1",
        ),
        _node(
            "label",
            "https://example.invalid/process/currency-label/v2",
            "urn:example:uri2flow:schema:money:v1",
            "urn:example:uri2flow:logic:currency-label:policy-v1",
            "urn:example:uri2flow:schema:summary:v1",
            depends_on=["total"],
        ),
    ]


class TestProcessProfile(unittest.TestCase):
    def _assert_error(self, code: str, fn, *args, **kwargs) -> None:
        with self.assertRaises(ConformanceError) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(ctx.exception.code, code)

    def test_valid_single_contract_and_runtime_variants(self) -> None:
        res1 = validate_process_contract(_products_nodes()[0], allowed_runtime_refs=_ALLOWED_RT)
        res2 = validate_process_contract(_products_nodes()[0], allowed_runtime_refs=_ALLOWED_RT)
        self.assertEqual(res1["schema"], PROCESS_PROFILE_SCHEMA)
        self.assertTrue(res1["valid"])
        self.assertEqual(res1["profile_digest"], res2["profile_digest"])
        self.assertTrue(res1["profile_digest"].startswith("sha256:"))
        self.assertTrue(res1["metadata_only"])
        self.assertFalse(res1["executed"])
        self.assertFalse(res1["execution_allowed"])
        self.assertFalse(res1["acceptance_granted"])
        self.assertEqual(res1["production_gate"], "HOLD")

        sha_rt = validate_process_contract(_node(
            "n1",
            "proc://example/op/v1",
            "urn:example:in:v1",
            "urn:example:logic:v1",
            "urn:example:out:v1",
            runtimeRef=_VALID_SHA,
        ))
        self.assertEqual(sha_rt["runtimeRef"], _VALID_SHA)

        map_rt = validate_process_contract(
            {
                "process_uri": "proc://example/op/v1",
                "input_urn": "urn:example:in:v1",
                "action": "urn:example:logic:v1",
                "output_urn": "urn:example:out:v1",
                "runtime_ref": {"ref": "urn:example:runtime:policy-static:v1", "version": "1.0.0", "mode": "metadata-only"},
            },
            allowed_runtime_refs=_ALLOWED_RT,
        )
        self.assertEqual(map_rt["uri"], "proc://example/op/v1")
        self.assertEqual(map_rt["inputs_urn"], "urn:example:in:v1")
        self.assertEqual(map_rt["outputs_urn"], "urn:example:out:v1")

    def test_valid_two_node_graph_and_edge_deduplication(self) -> None:
        nodes = _products_nodes()
        edges = [{"from": "total", "to": "label"}]
        g1 = verify_process_contract_graph(nodes, edges, allowed_runtime_refs=_ALLOWED_RT)
        g2 = verify_process_contract_graph(nodes, [{"source": "total", "target": "label"}], allowed_runtime_refs=_ALLOWED_RT)
        self.assertEqual(g1["schema"], PROCESS_GRAPH_PROFILE_SCHEMA)
        self.assertTrue(g1["valid"])
        self.assertEqual(g1["node_count"], 2)
        self.assertEqual(g1["edge_count"], 1)
        self.assertEqual(g1["topological_order"], ["total", "label"])
        self.assertEqual(g1["graph_digest"], g2["graph_digest"])
        self.assertTrue(g1["metadata_only"])
        self.assertFalse(g1["executed"])
        self.assertFalse(g1["execution_allowed"])
        self.assertFalse(g1["acceptance_granted"])
        self.assertEqual(g1["production_gate"], "HOLD")

    def test_identity_and_alias_rejections(self) -> None:
        for mut in (
            lambda d: d.pop("uri"),
            lambda d: d.update({"uri": "https://user:pass@example.invalid/p/v1"}),
            lambda d: d.update({"uri": "https://example.invalid/p/v1#frag"}),
            lambda d: d.update({"uri": "https://example.invalid/p/../v1"}),
            lambda d: d.update({"uri": "not-a-uri"}),
            lambda d: d.pop("inputs_urn"),
            lambda d: d.update({"inputs_urn": "not-a-urn"}),
            lambda d: d.pop("logic_urn"),
            lambda d: d.pop("outputs_urn"),
            lambda d: d.pop("runtimeRef"),
            lambda d: d.update({"runtimeRef": "plain-ref"}),
            lambda d: d.update({"process_uri": "https://other.invalid/p/v1"}),
            lambda d: d.update({"input_urn": "urn:example:conflict:v1"}),
        ):
            bad = _products_nodes()[0]
            mut(bad)
            self._assert_error("URP-IDENTITY-001", validate_process_contract, bad)

        self._assert_error(
            "URP-IDENTITY-001",
            validate_process_contract,
            _products_nodes()[0],
            allowed_runtime_refs={"urn:example:runtime:other:v9"},
        )

    def test_data_secret_and_nonfinite_rejections(self) -> None:
        for key in ("api_key", "token", "authorization", "client-secret"):
            bad = _products_nodes()[0]
            bad["runtimeRef"] = {"id": "rt", "version": "1.0.0", "nested": {key: "nope"}}
            self._assert_error("URP-DATA-001", validate_process_contract, bad)

        bad_nan = _products_nodes()[0]
        bad_nan["runtimeRef"] = {"id": "rt", "version": "1.0.0", "weight": float("nan")}
        self._assert_error("URP-DATA-001", validate_process_contract, bad_nan)

    def test_schema_authority_and_integrity_rejections(self) -> None:
        for flag in ("execution_allowed", "executed", "executed_on_export", "acceptance_granted", "auto_import"):
            bad = _products_nodes()[0]
            bad[flag] = True
            self._assert_error("URP-SCHEMA-001", validate_process_contract, bad)

        bad_exec = _products_nodes()[0]
        bad_exec["runtimeRef"] = {"id": "rt", "version": "1.0.0", "mode": "exec"}
        self._assert_error("URP-SCHEMA-001", validate_process_contract, bad_exec)

        bad_rt_flag = _products_nodes()[0]
        bad_rt_flag["runtimeRef"] = {"id": "rt", "version": "1.0.0", "execution_allowed": True}
        self._assert_error("URP-SCHEMA-001", validate_process_contract, bad_rt_flag)

        bad_ver = _products_nodes()[0]
        bad_ver["contract_version"] = "not-semver"
        self._assert_error("URP-SCHEMA-001", validate_process_contract, bad_ver)

        bad_digest = _products_nodes()[0]
        bad_digest["artifact_digest"] = "sha256:bad"
        self._assert_error("URP-INTEGRITY-001", validate_process_contract, bad_digest)

    def test_graph_rejections(self) -> None:
        self._assert_error("URP-DATA-001", verify_process_contract_graph, [])

        dup = _products_nodes()
        dup[1]["id"] = "total"
        self._assert_error("URP-IDENTITY-001", verify_process_contract_graph, dup)

        unk = _products_nodes()
        unk[1]["depends_on"] = ["ghost"]
        self._assert_error("URP-IDENTITY-001", verify_process_contract_graph, unk)

        self_loop = _products_nodes()
        self_loop[0]["depends_on"] = ["total"]
        self._assert_error("URP-SCHEMA-001", verify_process_contract_graph, self_loop)

        mismatch = _products_nodes()
        mismatch[1]["inputs_urn"] = "urn:example:uri2flow:schema:wrong:v1"
        self._assert_error("URP-SCHEMA-001", verify_process_contract_graph, mismatch)
        ok_relaxed = verify_process_contract_graph(mismatch, require_edge_urn_continuity=False)
        self.assertTrue(ok_relaxed["valid"])

        cyc = copy.deepcopy(_products_nodes())
        cyc[0]["inputs_urn"] = "urn:example:uri2flow:schema:summary:v1"
        self._assert_error(
            "URP-SCHEMA-001",
            verify_process_contract_graph,
            cyc,
            [{"from": "label", "to": "total"}],
        )

    def test_closed_invocation_schema_unchanged(self) -> None:
        inv = validate_uri_invocation("proc://example/read/v1?lang=pl", {"ok": True})
        self.assertEqual(inv["schema"], "uriprocess.invocation/v1")
        self.assertNotIn("inputs_urn", inv)
        self.assertNotIn("runtimeRef", inv)
