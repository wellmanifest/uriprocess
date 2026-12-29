# SPDX-License-Identifier: Apache-2.0
"""Standalone deterministic read-only Markdown renderer for URI invocations.

Kept separate from ``operations/uri_contract.py`` so every module stays strictly
below the 500-line modularity budget and ``uriprocess.invocation/v1`` stays closed.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from typing import Any

try:
    from .resolver_parity_markdown import _md_cell, _scan_hygiene
except ImportError:  # pragma: no cover - direct operations sys.path import
    from resolver_parity_markdown import _md_cell, _scan_hygiene

URI_INVOCATION_MARKDOWN_SCHEMA = "wellmanifest.uriprocess/uri-invocation-markdown/v1"


def render_uri_invocation_markdown(invocation: Mapping[str, Any]) -> dict[str, Any]:
    """Render a validated ``uriprocess.invocation/v1`` envelope as Markdown."""
    if not isinstance(invocation, Mapping) or invocation.get("schema") != "uriprocess.invocation/v1":
        raise ValueError("invalid_uri_invocation_schema")
    if invocation.get("valid") is not True:
        raise ValueError("invalid_uri_invocation_valid_flag")

    for field in ("uri", "scheme", "authority", "path", "mode"):
        val = invocation.get(field)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"invalid_uri_invocation_{field}")

    records = invocation.get("records")
    if isinstance(records, (str, bytes)) or not isinstance(records, Sequence):
        raise ValueError("invalid_uri_invocation_records")
    record_count = len(records)
    if (
        "record_count" in invocation
        and (isinstance(invocation["record_count"], bool) or invocation["record_count"] != record_count)
    ):
        raise ValueError("invalid_uri_invocation_record_count")

    sec_findings: list[str] = []
    _scan_hygiene(invocation, sec_findings)
    if sec_findings:
        raise ValueError(",".join(sec_findings))

    query = invocation.get("query") if isinstance(invocation.get("query"), Mapping) else {}
    lines = [
        "# URIProcess Invocation Summary",
        "",
        f"- `uri`: `{_md_cell(invocation['uri'])}`",
        f"- `scheme`: `{_md_cell(invocation['scheme'])}` | `authority`: `{_md_cell(invocation['authority'])}`",
        f"- `path`: `{_md_cell(invocation['path'])}`",
        f"- `payload_mode`: `{_md_cell(invocation['mode'])}` | `record_count`: `{record_count}`",
        "",
        "## Query Parameters",
        "",
    ]
    if query:
        lines.extend(["| Key | Value |", "| --- | --- |"])
        for key in sorted(query):
            lines.append(f"| `{_md_cell(key)}` | `{_md_cell(query[key])}` |")
    else:
        lines.append("_none_")

    lines.extend(
        [
            "",
            "## Authority Boundaries",
            "",
            "- `execution_allowed`: `false`",
            "- `auto_import`: `false`",
            "- `acceptance_granted`: `false`",
            "- `production_gate`: `HOLD`",
        ]
    )
    markdown = "\n".join(lines) + "\n"
    markdown_digest = "sha256:" + hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "schema": URI_INVOCATION_MARKDOWN_SCHEMA,
        "valid": True,
        "uri": invocation["uri"],
        "payload_mode": invocation["mode"],
        "record_count": record_count,
        "markdown_digest": markdown_digest,
        "markdown": markdown,
        "execution_allowed": False,
        "auto_import": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
