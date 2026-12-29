# SPDX-License-Identifier: Apache-2.0
"""Read-only, additive 3-URN and metadata-only runtimeRef process contract profile verifier.

Pure Python 3.10+ stdlib verification built on existing ``operations/urp_io.py`` and
``operations/uri_contract.py`` helpers without changing the closed
``uriprocess.invocation/v1`` schema or pinned manifest artifacts. Never executes
operations or grants execution, acceptance, or production authority.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from collections.abc import Collection, Mapping, Sequence
from typing import Any

try:
    from .uri_contract import validate_uri_invocation
    from .urp_io import ConformanceError, reject_nonfinite_or_surrogates, require
except ImportError:  # pragma: no cover - direct operations sys.path import
    from uri_contract import validate_uri_invocation
    from urp_io import ConformanceError, reject_nonfinite_or_surrogates, require

PROCESS_PROFILE_SCHEMA = "uriprocess.contract-profile/v1"
PROCESS_GRAPH_PROFILE_SCHEMA = "uriprocess.contract-graph-profile/v1"
_URN_RE = re.compile(r"^urn:[a-z0-9][a-z0-9-]{0,31}:\S+$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SEMVER_RE = re.compile(r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[A-Za-z0-9.]+)?$")
FORBIDDEN_SECRET_KEYS = frozenset({
    "password",
    "passwd",
    "secret",
    "client_secret",
    "token",
    "access_token",
    "refresh_token",
    "private_key",
    "api_key",
    "apikey",
    "credentials",
    "authorization",
    "cookie",
    "set_cookie",
    "session_token",
})
_FORBIDDEN_AUTHORITY_FLAGS = (
    "execution_allowed",
    "executed",
    "executed_on_export",
    "acceptance_granted",
    "auto_import",
)


def _canonical_digest(payload: Mapping[str, Any]) -> str:
    try:
        encoded = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ConformanceError("URP-DATA-001") from exc
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _normalize_key(key: str) -> str:
    return re.sub(r"[-\s]+", "_", key.strip().casefold())


def _check_no_secrets(node: Any) -> None:
    if isinstance(node, Mapping):
        for raw_key, value in node.items():
            if isinstance(raw_key, str):
                require(_normalize_key(raw_key) not in FORBIDDEN_SECRET_KEYS, "URP-DATA-001")
            _check_no_secrets(value)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _check_no_secrets(item)


def _reject_authority_claims(mapping: Mapping[str, Any]) -> None:
    for flag in _FORBIDDEN_AUTHORITY_FLAGS:
        require(mapping.get(flag) is not True, "URP-SCHEMA-001")


def _resolve_alias(mapping: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    found: list[Any] = []
    for key in keys:
        if key in mapping and mapping[key] is not None:
            found.append(mapping[key])
    require(bool(found), "URP-IDENTITY-001")
    first = found[0]
    first_norm = first.strip() if isinstance(first, str) else first
    for other in found[1:]:
        other_norm = other.strip() if isinstance(other, str) else other
        require(other_norm == first_norm, "URP-IDENTITY-001")
    return first


def _validate_urn(value: Any) -> str:
    require(isinstance(value, str) and bool(_URN_RE.fullmatch(value.strip())), "URP-IDENTITY-001")
    return value.strip()


def _validate_runtime_ref(value: Any, allowed_runtime_refs: frozenset[str] | None) -> tuple[Any, str]:
    if isinstance(value, str):
        stripped = value.strip()
        require(bool(_URN_RE.fullmatch(stripped) or _SHA256_RE.fullmatch(stripped)), "URP-IDENTITY-001")
        if allowed_runtime_refs is not None:
            require(stripped in allowed_runtime_refs, "URP-IDENTITY-001")
        return stripped, stripped
    if isinstance(value, Mapping):
        _check_no_secrets(value)
        require(value.get("execution_allowed") is not True, "URP-SCHEMA-001")
        require(value.get("mode") != "exec", "URP-SCHEMA-001")
        ref_val = value.get("ref") if "ref" in value else value.get("id")
        ver_val = value.get("version")
        require(isinstance(ref_val, str) and bool(ref_val.strip()), "URP-IDENTITY-001")
        require(isinstance(ver_val, str) and bool(ver_val.strip()), "URP-SCHEMA-001")
        key = ref_val.strip()
        if allowed_runtime_refs is not None:
            require(key in allowed_runtime_refs, "URP-IDENTITY-001")
        copied = dict(value)
        _canonical_digest(copied)
        return copied, key
    raise ConformanceError("URP-IDENTITY-001")


def validate_process_contract(
    descriptor: Mapping[str, Any],
    *,
    allowed_runtime_refs: Collection[str] | None = None,
) -> dict[str, Any]:
    """Validate one additive read-only URI + 3-URN + metadata-only runtimeRef contract."""
    require(isinstance(descriptor, Mapping), "URP-DATA-001")
    reject_nonfinite_or_surrogates(descriptor)
    _reject_authority_claims(descriptor)

    raw_uri = _resolve_alias(descriptor, ("uri", "process_uri"))
    require(isinstance(raw_uri, str), "URP-IDENTITY-001")
    validated_uri = validate_uri_invocation(raw_uri.strip())

    inputs_urn = _validate_urn(_resolve_alias(descriptor, ("inputs_urn", "input_urn", "input")))
    logic_urn = _validate_urn(_resolve_alias(descriptor, ("logic_urn", "action")))
    outputs_urn = _validate_urn(_resolve_alias(descriptor, ("outputs_urn", "output_urn", "output")))

    allowset = (
        frozenset(ref.strip() for ref in allowed_runtime_refs)
        if allowed_runtime_refs is not None
        else None
    )
    raw_rt = _resolve_alias(descriptor, ("runtimeRef", "runtime_ref"))
    runtime_ref, _ = _validate_runtime_ref(raw_rt, allowset)

    contract_version = descriptor.get("contract_version")
    if contract_version is not None:
        require(
            isinstance(contract_version, str) and bool(_SEMVER_RE.fullmatch(contract_version.strip())),
            "URP-SCHEMA-001",
        )
        contract_version = contract_version.strip()

    artifact_digest = descriptor.get("artifact_digest")
    if artifact_digest is not None:
        require(
            isinstance(artifact_digest, str) and bool(_SHA256_RE.fullmatch(artifact_digest.strip())),
            "URP-INTEGRITY-001",
        )
        artifact_digest = artifact_digest.strip()

    canonical = {
        "uri": validated_uri["uri"],
        "inputs_urn": inputs_urn,
        "logic_urn": logic_urn,
        "outputs_urn": outputs_urn,
        "runtimeRef": runtime_ref,
        "contract_version": contract_version,
        "artifact_digest": artifact_digest,
    }
    return {
        "schema": PROCESS_PROFILE_SCHEMA,
        "valid": True,
        **canonical,
        "profile_digest": _canonical_digest(canonical),
        "metadata_only": True,
        "executed": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def _collect_edge(
    src: Any,
    dst: Any,
    edges: list[tuple[str, str]],
    seen: set[tuple[str, str]],
) -> None:
    require(isinstance(src, str) and bool(src.strip()), "URP-IDENTITY-001")
    require(isinstance(dst, str) and bool(dst.strip()), "URP-IDENTITY-001")
    pair = (src.strip(), dst.strip())
    if pair not in seen:
        seen.add(pair)
        edges.append(pair)


def verify_process_contract_graph(
    nodes: Sequence[Mapping[str, Any]],
    edges: Sequence[Mapping[str, Any]] = (),
    *,
    allowed_runtime_refs: Collection[str] | None = None,
    require_edge_urn_continuity: bool = True,
) -> dict[str, Any]:
    """Verify a directed graph of read-only process contracts (DAG + URN edge continuity)."""
    require(
        isinstance(nodes, Sequence) and not isinstance(nodes, (str, bytes)) and len(nodes) > 0,
        "URP-DATA-001",
    )
    require(isinstance(edges, Sequence) and not isinstance(edges, (str, bytes)), "URP-DATA-001")

    validated_nodes: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}
    norm_edges: list[tuple[str, str]] = []
    seen_edges: set[tuple[str, str]] = set()

    for node in nodes:
        require(isinstance(node, Mapping), "URP-DATA-001")
        raw_id = node.get("id")
        require(isinstance(raw_id, str) and bool(raw_id.strip()), "URP-IDENTITY-001")
        node_id = raw_id.strip()
        require(node_id not in by_id, "URP-IDENTITY-001")
        profile = validate_process_contract(node, allowed_runtime_refs=allowed_runtime_refs)
        entry = {"id": node_id, **profile}
        by_id[node_id] = entry
        validated_nodes.append(entry)
        raw_deps = node.get("depends_on")
        if raw_deps is not None:
            require(isinstance(raw_deps, list), "URP-DATA-001")
            for dep in raw_deps:
                _collect_edge(dep, node_id, norm_edges, seen_edges)

    for edge in edges:
        require(isinstance(edge, Mapping), "URP-DATA-001")
        src = edge.get("from") if "from" in edge else edge.get("source")
        dst = edge.get("to") if "to" in edge else edge.get("target")
        _collect_edge(src, dst, norm_edges, seen_edges)

    adj: dict[str, list[str]] = {nid: [] for nid in by_id}
    indeg: dict[str, int] = dict.fromkeys(by_id, 0)
    for src, dst in norm_edges:
        require(src in by_id and dst in by_id, "URP-IDENTITY-001")
        require(src != dst, "URP-SCHEMA-001")
        adj[src].append(dst)
        indeg[dst] += 1
        if require_edge_urn_continuity:
            require(by_id[src]["outputs_urn"] == by_id[dst]["inputs_urn"], "URP-SCHEMA-001")

    queue = deque(nid for nid in by_id if indeg[nid] == 0)
    topo_order: list[str] = []
    while queue:
        cur = queue.popleft()
        topo_order.append(cur)
        for nxt in adj[cur]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                queue.append(nxt)
    require(len(topo_order) == len(by_id), "URP-SCHEMA-001")

    edge_dicts = [{"from": src, "to": dst} for src, dst in norm_edges]
    canonical = {"nodes": validated_nodes, "edges": edge_dicts}
    return {
        "schema": PROCESS_GRAPH_PROFILE_SCHEMA,
        "valid": True,
        "node_count": len(validated_nodes),
        "edge_count": len(edge_dicts),
        "topological_order": topo_order,
        "nodes": validated_nodes,
        "edges": edge_dicts,
        "graph_digest": _canonical_digest(canonical),
        "metadata_only": True,
        "executed": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }
