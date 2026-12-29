# SPDX-License-Identifier: Apache-2.0
"""Standalone deterministic read-only Markdown renderer for process contract graphs.

Kept separate from ``operations/process_profile.py`` and
``operations/resolver_parity_markdown.py`` so every module stays strictly below
the 500-line modularity budget.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

try:
    from .process_profile import (
        PROCESS_GRAPH_PROFILE_SCHEMA,
        PROCESS_PROFILE_SCHEMA,
        _canonical_digest,
    )
    from .resolver_parity_markdown import _md_cell, _scan_hygiene
except ImportError:  # pragma: no cover - direct operations sys.path import
    from process_profile import (
        PROCESS_GRAPH_PROFILE_SCHEMA,
        PROCESS_PROFILE_SCHEMA,
        _canonical_digest,
    )
    from resolver_parity_markdown import _md_cell, _scan_hygiene

PROCESS_PROFILE_MARKDOWN_SCHEMA = (
    "wellmanifest.uriprocess/process-contract-markdown/v1"
)
PROCESS_GRAPH_MARKDOWN_SCHEMA = (
    "wellmanifest.uriprocess/process-contract-graph-markdown/v1"
)


def render_process_contract_graph_markdown(report: Mapping[str, Any]) -> dict[str, Any]:
    """Render a verified process contract graph as deterministic read-only Markdown."""
    if not isinstance(report, Mapping) or report.get("schema") != PROCESS_GRAPH_PROFILE_SCHEMA:
        raise ValueError("invalid_process_graph_schema")
    if report.get("valid") is not True:
        raise ValueError("invalid_process_graph_valid_flag")
    if (
        report.get("metadata_only") is not True
        or report.get("executed") is not False
        or report.get("execution_allowed") is not False
        or report.get("acceptance_granted") is not False
        or report.get("production_gate") != "HOLD"
    ):
        raise ValueError("hold_invariants_violated")

    nodes = report.get("nodes")
    edges = report.get("edges")
    topo = report.get("topological_order")
    if isinstance(nodes, (str, bytes)) or not isinstance(nodes, (list, tuple)):
        raise ValueError("invalid_process_graph_nodes")
    if isinstance(edges, (str, bytes)) or not isinstance(edges, (list, tuple)):
        raise ValueError("invalid_process_graph_edges")
    if isinstance(topo, (str, bytes)) or not isinstance(topo, (list, tuple)) or not all(
        isinstance(item, str) for item in topo
    ):
        raise ValueError("invalid_process_graph_topological_order")

    node_count = report.get("node_count")
    edge_count = report.get("edge_count")
    if (
        isinstance(node_count, bool)
        or not isinstance(node_count, int)
        or node_count != len(nodes)
    ):
        raise ValueError("invalid_process_graph_node_count")
    if (
        isinstance(edge_count, bool)
        or not isinstance(edge_count, int)
        or edge_count != len(edges)
    ):
        raise ValueError("invalid_process_graph_edge_count")

    canonical = {"nodes": list(nodes), "edges": list(edges)}
    if _canonical_digest(canonical) != report.get("graph_digest"):
        raise ValueError("graph_digest_mismatch")

    sec_findings: list[str] = []
    _scan_hygiene(report, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    lines = [
        "# Process Contract Graph",
        "",
        f"- `graph_digest`: `{_md_cell(report.get('graph_digest'))}`",
        f"- `node_count`: `{node_count}` | `edge_count`: `{edge_count}`",
        f"- `topological_order`: {_md_cell(topo)}",
        "",
        "## Nodes",
        "",
    ]
    if nodes:
        lines.extend(
            [
                "| ID | URI | Inputs URN | Logic URN | Outputs URN |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for node in nodes:
            if isinstance(node, Mapping):
                lines.append(
                    f"| `{_md_cell(node.get('id'))}`"
                    f" | `{_md_cell(node.get('uri'))}`"
                    f" | `{_md_cell(node.get('inputs_urn'))}`"
                    f" | `{_md_cell(node.get('logic_urn'))}`"
                    f" | `{_md_cell(node.get('outputs_urn'))}` |"
                )
    else:
        lines.append("_none_")

    lines.extend(["", "## Edges", ""])
    if edges:
        lines.extend(["| From | To |", "| --- | --- |"])
        for edge in edges:
            if isinstance(edge, Mapping):
                lines.append(
                    f"| `{_md_cell(edge.get('from'))}` | `{_md_cell(edge.get('to'))}` |"
                )
    else:
        lines.append("_none_")

    lines.extend(
        [
            "",
            "## Authority Boundaries",
            "",
            "- `metadata_only`: `true`",
            "- `executed`: `false`",
            "- `execution_allowed`: `false`",
            "- `acceptance_granted`: `false`",
            "- `production_gate`: `HOLD`",
        ]
    )
    markdown = "\n".join(lines) + "\n"
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": PROCESS_GRAPH_MARKDOWN_SCHEMA,
        "valid": True,
        "node_count": node_count,
        "edge_count": edge_count,
        "graph_digest": report["graph_digest"],
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "metadata_only": True,
        "executed": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def render_process_contract_markdown(report: Mapping[str, Any]) -> dict[str, Any]:
    """Render a verified process contract profile as deterministic read-only Markdown."""
    if not isinstance(report, Mapping) or report.get("schema") != PROCESS_PROFILE_SCHEMA:
        raise ValueError("invalid_process_profile_schema")
    if report.get("valid") is not True:
        raise ValueError("invalid_process_profile_valid_flag")
    if (
        report.get("metadata_only") is not True
        or report.get("executed") is not False
        or report.get("execution_allowed") is not False
        or report.get("acceptance_granted") is not False
        or report.get("production_gate") != "HOLD"
    ):
        raise ValueError("hold_invariants_violated")

    for field in ("uri", "inputs_urn", "logic_urn", "outputs_urn"):
        val = report.get(field)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"invalid_process_profile_{field}")
    if "runtimeRef" not in report or report.get("runtimeRef") is None:
        raise ValueError("invalid_process_profile_runtime_ref")

    canonical = {
        "uri": report["uri"],
        "inputs_urn": report["inputs_urn"],
        "logic_urn": report["logic_urn"],
        "outputs_urn": report["outputs_urn"],
        "runtimeRef": report["runtimeRef"],
        "contract_version": report.get("contract_version"),
        "artifact_digest": report.get("artifact_digest"),
    }
    if _canonical_digest(canonical) != report.get("profile_digest"):
        raise ValueError("profile_digest_mismatch")

    sec_findings: list[str] = []
    _scan_hygiene(report, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    runtime_ref = report["runtimeRef"]
    if isinstance(runtime_ref, Mapping):
        rt_display = f"{_md_cell(runtime_ref.get('ref') or runtime_ref.get('id'))}@{_md_cell(runtime_ref.get('version'))}"
    else:
        rt_display = _md_cell(runtime_ref)

    lines = [
        "# Process Contract Profile",
        "",
        f"- `profile_digest`: `{_md_cell(report['profile_digest'])}`",
        f"- `uri`: `{_md_cell(report['uri'])}`",
        "",
        "## 3-URN Contract",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| `inputs_urn` | `{_md_cell(report['inputs_urn'])}` |",
        f"| `logic_urn` | `{_md_cell(report['logic_urn'])}` |",
        f"| `outputs_urn` | `{_md_cell(report['outputs_urn'])}` |",
        f"| `runtimeRef` | `{rt_display}` |",
        f"| `contract_version` | `{_md_cell(report.get('contract_version'))}` |",
        f"| `artifact_digest` | `{_md_cell(report.get('artifact_digest'))}` |",
        "",
        "## Authority Boundaries",
        "",
        "- `metadata_only`: `true`",
        "- `executed`: `false`",
        "- `execution_allowed`: `false`",
        "- `acceptance_granted`: `false`",
        "- `production_gate`: `HOLD`",
    ]
    markdown = "\n".join(lines) + "\n"
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": PROCESS_PROFILE_MARKDOWN_SCHEMA,
        "valid": True,
        "uri": report["uri"],
        "profile_digest": report["profile_digest"],
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "metadata_only": True,
        "executed": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
