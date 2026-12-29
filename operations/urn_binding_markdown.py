# SPDX-License-Identifier: Apache-2.0
"""Standalone deterministic read-only Markdown renderer for 3-URN registry gap reports.

Kept separate from ``operations/urn_binding.py`` and
``operations/resolver_parity_markdown.py`` so every module stays strictly below
the 500-line modularity budget.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from typing import Any

try:
    from .resolver_parity_markdown import _md_cell, _scan_hygiene
    from .urn_binding import (
        REGISTRY_GAP_SCHEMA,
        URN_BINDING_SCHEMA,
        _canonical_sha256,
    )
except ImportError:  # pragma: no cover - direct operations sys.path import
    from resolver_parity_markdown import _md_cell, _scan_hygiene
    from urn_binding import (
        REGISTRY_GAP_SCHEMA,
        URN_BINDING_SCHEMA,
        _canonical_sha256,
    )

REGISTRY_GAP_MARKDOWN_SCHEMA = (
    "wellmanifest.uriprocess/registry-gap-report-markdown/v1"
)
URN_BINDING_MARKDOWN_SCHEMA = (
    "wellmanifest.uriprocess/urn-binding-markdown/v1"
)
_ALLOWED_STATUSES = frozenset({"COMPLETE", "GAP_REQUIRED", "INVALID"})


def render_registry_gap_report_markdown(report: Mapping[str, Any]) -> dict[str, Any]:
    """Render a 3-URN registry gap report as deterministic read-only Markdown."""
    if not isinstance(report, Mapping) or report.get("schema") != REGISTRY_GAP_SCHEMA:
        raise ValueError("invalid_registry_gap_schema")
    status = report.get("status")
    if status not in _ALLOWED_STATUSES:
        raise ValueError("invalid_registry_gap_status")
    if (
        report.get("execution_authority") is not False
        or report.get("publication_authority") is not False
        or report.get("production_verified") is not False
        or report.get("production_gate") != "HOLD"
    ):
        raise ValueError("hold_invariants_violated")

    entries = report.get("entries")
    findings = report.get("findings")
    if isinstance(entries, (str, bytes)) or not isinstance(entries, Sequence):
        raise ValueError("invalid_registry_gap_entries")
    if isinstance(findings, (str, bytes)) or not isinstance(findings, Sequence):
        raise ValueError("invalid_registry_gap_findings")

    total = report.get("total")
    resolved_count = report.get("resolved_count")
    unresolved_count = report.get("unresolved_count")
    invalid_count = report.get("invalid_count")
    for count in (total, resolved_count, unresolved_count, invalid_count):
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise ValueError("invalid_registry_gap_counts")
    if total != len(entries) or (resolved_count + unresolved_count + invalid_count) != total:
        raise ValueError("invalid_registry_gap_counts")

    digest_body = {
        "schema": REGISTRY_GAP_SCHEMA,
        "status": status,
        "total": total,
        "resolved_count": resolved_count,
        "unresolved_count": unresolved_count,
        "invalid_count": invalid_count,
        "entries": list(entries),
        "findings": list(findings),
    }
    if _canonical_sha256(digest_body) != report.get("report_digest"):
        raise ValueError("report_digest_mismatch")

    sec_findings: list[str] = []
    _scan_hygiene(report, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    lines = [
        "# 3-URN Registry Gap Report",
        "",
        f"- `status`: `{status}` | `report_digest`: `{_md_cell(report['report_digest'])}`",
        f"- `total`: `{total}` | `resolved`: `{resolved_count}` | `unresolved`: `{unresolved_count}` | `invalid`: `{invalid_count}`",
        "",
        "## Entries",
        "",
    ]
    if entries:
        lines.extend(
            [
                "| Logical Name | State | Missing Fields | Errors |",
                "| --- | --- | --- | --- |",
            ]
        )
        for row in entries:
            if isinstance(row, Mapping):
                lines.append(
                    f"| `{_md_cell(row.get('logical_name'))}`"
                    f" | `{_md_cell(row.get('state'))}`"
                    f" | {_md_cell(row.get('missing_fields'))}"
                    f" | {_md_cell(row.get('errors'))} |"
                )
    else:
        lines.append("_none_")

    lines.extend(["", "## Findings", ""])
    if findings:
        for item in findings:
            lines.append(f"- `{_md_cell(item)}`")
    else:
        lines.append("_none_")

    lines.extend(
        [
            "",
            "## Authority Boundaries",
            "",
            "- `execution_authority`: `false`",
            "- `publication_authority`: `false`",
            "- `production_verified`: `false`",
            "- `acceptance_granted`: `false`",
            "- `production_gate`: `HOLD`",
        ]
    )
    markdown = "\n".join(lines) + "\n"
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": REGISTRY_GAP_MARKDOWN_SCHEMA,
        "valid": True,
        "status": status,
        "total": total,
        "report_digest": report["report_digest"],
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "execution_authority": False,
        "publication_authority": False,
        "production_verified": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def render_process_binding_markdown(report: Mapping[str, Any]) -> dict[str, Any]:
    """Render a validated 3-URN process binding as deterministic read-only Markdown."""
    if not isinstance(report, Mapping) or report.get("schema") != URN_BINDING_SCHEMA:
        raise ValueError("invalid_urn_binding_schema")
    if report.get("valid") is not True:
        raise ValueError("invalid_urn_binding_valid_flag")
    if (
        report.get("execution_authority") is not False
        or report.get("publication_authority") is not False
        or report.get("production_verified") is not False
        or report.get("production_gate") != "HOLD"
    ):
        raise ValueError("hold_invariants_violated")

    req_fields = (
        "process_uri",
        "scheme",
        "inputs_urn",
        "logic_urn",
        "outputs_urn",
        "runtime_ref",
        "contract_version",
    )
    for field in req_fields:
        val = report.get(field)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"invalid_urn_binding_{field}")

    body = {
        "schema": URN_BINDING_SCHEMA,
        "valid": True,
        "process_uri": report["process_uri"],
        "scheme": report["scheme"],
        "inputs_urn": report["inputs_urn"],
        "logic_urn": report["logic_urn"],
        "outputs_urn": report["outputs_urn"],
        "runtime_ref": report["runtime_ref"],
        "contract_version": report["contract_version"],
        "execution_authority": False,
        "publication_authority": False,
        "production_verified": False,
        "production_gate": "HOLD",
    }
    if _canonical_sha256(body) != report.get("binding_digest"):
        raise ValueError("binding_digest_mismatch")

    sec_findings: list[str] = []
    _scan_hygiene(report, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    lines = [
        "# 3-URN Process Binding",
        "",
        f"- `process_uri`: `{_md_cell(report['process_uri'])}` | `scheme`: `{_md_cell(report['scheme'])}`",
        f"- `binding_digest`: `{_md_cell(report['binding_digest'])}`",
        "",
        "## Contract Fields",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| `inputs_urn` | `{_md_cell(report['inputs_urn'])}` |",
        f"| `logic_urn` | `{_md_cell(report['logic_urn'])}` |",
        f"| `outputs_urn` | `{_md_cell(report['outputs_urn'])}` |",
        f"| `runtime_ref` | `{_md_cell(report['runtime_ref'])}` |",
        f"| `contract_version` | `{_md_cell(report['contract_version'])}` |",
        "",
        "## Authority Boundaries",
        "",
        "- `execution_authority`: `false`",
        "- `publication_authority`: `false`",
        "- `production_verified`: `false`",
        "- `acceptance_granted`: `false`",
        "- `production_gate`: `HOLD`",
    ]
    markdown = "\n".join(lines) + "\n"
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": URN_BINDING_MARKDOWN_SCHEMA,
        "valid": True,
        "process_uri": report["process_uri"],
        "binding_digest": report["binding_digest"],
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "execution_authority": False,
        "publication_authority": False,
        "production_verified": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
