# SPDX-License-Identifier: Apache-2.0
"""Read-only cross-repo DockURI registry resolver with 3-URN binding validation.

Reuses ``operations.urn_binding`` and ``operations.urp_io`` without modifying
``bundle.json``, schemas, or granting execution, publication, or production
authority.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

try:
    from .urn_binding import is_valid_runtime_ref, is_valid_urn
    from .urp_io import reject_nonfinite_or_surrogates
except ImportError:  # pragma: no cover - direct operations sys.path import
    from urn_binding import is_valid_runtime_ref, is_valid_urn
    from urp_io import reject_nonfinite_or_surrogates

REGISTRY_RESOLUTION_SCHEMA = "wellmanifest.uriprocess/registry-resolution/v1"
DOCKURI_MANIFEST_SCHEMA = "wellmanifest.dockuri/manifest/v1"
ALLOWED_READ_ONLY_EFFECTS = frozenset({"pure", "read"})
MAX_MANIFESTS = 64
MAX_OPERATIONS = 512
MAX_FILE_BYTES = 262_144

_PY_CALLABLE_REF_RE = re.compile(
    r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*:[A-Za-z_][A-Za-z0-9_]*$"
)
_HTTP_PREFIX_RE = re.compile(r"^https?://", re.IGNORECASE)
_PROC_URI_RE = re.compile(r"^proc://[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)+$")
_URN_SEGMENT_RE = re.compile(r"[^a-z0-9.-]+")
_SECRET_KEY_RE = re.compile(
    r"(?:^|[_-])(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|"
    r"access[_-]?key|client[_-]?secret|auth[_-]?header|bearer)(?:$|[_-])",
    re.IGNORECASE,
)
# Built dynamically so this source file holds no literal secret prefixes.
_SECRET_VALUE_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (
        r"-----BEGIN [A-Z0-9 ]+PRIV" + r"ATE KEY-----",
        r"\bsk" + r"-[A-Za-z0-9_-]{8,}",
        r"\bgh" + r"[pousr]_[A-Za-z0-9]{12,}",
        r"\bpa_" + r"at_[A-Za-z0-9_-]{8,}",
        r"\blk_" + r"svc_[A-Za-z0-9_-]{8,}",
        r"\bAK" + r"IA[0-9A-Z]{16}\b",
    )
)


def _canonical_sha256(value: Any) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _add_finding(findings: list[str], code: str) -> None:
    if code not in findings:
        findings.append(code)


def _norm_urn_segment(value: str) -> str:
    cleaned = _URN_SEGMENT_RE.sub("-", value.lower().replace("_", "-")).strip("-")
    return cleaned or "unknown"


def _is_valid_dockuri_runtime_ref(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if is_valid_runtime_ref(value):
        return True
    if not _PY_CALLABLE_REF_RE.fullmatch(value):
        return False
    rel_path, _ = value.split(":", 1)
    parts = rel_path.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _scan_secrets(value: Any, findings: list[str]) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if isinstance(key, str) and _SECRET_KEY_RE.search(key):
                if child not in (None, "", False):
                    _add_finding(findings, "secret_detected")
                    return
            _scan_secrets(child, findings)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _scan_secrets(item, findings)
    elif isinstance(value, str):
        for pattern in _SECRET_VALUE_PATTERNS:
            if pattern.search(value):
                _add_finding(findings, "secret_detected")
                return


def _derive_three_urns(
    app: str,
    op_id: str,
    op: Mapping[str, Any],
    findings: list[str],
) -> dict[str, str]:
    explicit = op.get("urns")
    if explicit is not None:
        if not isinstance(explicit, Mapping):
            _add_finding(findings, "invalid_urn")
            return {}
        out: dict[str, str] = {}
        for key in ("logic_urn", "input_schema_urn", "output_schema_urn"):
            candidate = explicit.get(key)
            if not is_valid_urn(candidate):
                _add_finding(findings, "invalid_urn")
            else:
                out[key] = str(candidate)
        return out

    norm_app = _norm_urn_segment(app)
    norm_id = _norm_urn_segment(op_id)
    derived = {
        "logic_urn": f"urn:wellmanifest:logic:{norm_app}:{norm_id}:v1",
        "input_schema_urn": f"urn:wellmanifest:schema:{norm_app}:{norm_id}:input:v1",
        "output_schema_urn": f"urn:wellmanifest:schema:{norm_app}:{norm_id}:output:v1",
    }
    for urn in derived.values():
        if not is_valid_urn(urn):
            _add_finding(findings, "invalid_urn")
    return derived


def _empty_result(
    *,
    status: str,
    findings: list[str],
    manifest_count: int = 0,
    unresolved: list[str] | None = None,
    gaps: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    unresolved_list = list(unresolved or [])
    gaps_list = list(gaps or [])
    payload = {
        "schema": REGISTRY_RESOLUTION_SCHEMA,
        "status": status,
        "manifest_count": manifest_count,
        "operation_count": 0,
        "operations": [],
        "unresolved_logical_names": unresolved_list,
        "gaps": gaps_list,
        "findings": findings,
    }
    return {
        "schema": REGISTRY_RESOLUTION_SCHEMA,
        "status": status,
        "valid": status == "PASS",
        "manifest_count": manifest_count,
        "operation_count": 0,
        "operations": [],
        "by_uri": {},
        "by_logical_name": {},
        "by_qualified_name": {},
        "logical_name_collisions": {},
        "resolved_aliases": {},
        "unresolved_logical_names": unresolved_list,
        "gaps": gaps_list,
        "findings": tuple(findings),
        "resolution_digest": _canonical_sha256(payload),
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def resolve_registry_manifests(
    manifests: Sequence[Mapping[str, Any]],
    *,
    required_logical_names: Sequence[str] = (),
    logical_name_aliases: Mapping[str, str] | None = None,
    max_manifests: int = MAX_MANIFESTS,
    max_operations: int = MAX_OPERATIONS,
) -> dict[str, Any]:
    """Resolve and validate bounded read-only DockURI manifests with 3-URN refs."""
    findings: list[str] = []
    if type(max_manifests) is not int or max_manifests <= 0:
        _add_finding(findings, "invalid_limits")
        return _empty_result(status="FAIL", findings=findings)
    if type(max_operations) is not int or max_operations <= 0:
        _add_finding(findings, "invalid_limits")
        return _empty_result(status="FAIL", findings=findings)
    if not isinstance(manifests, Sequence) or isinstance(manifests, (str, bytes)):
        _add_finding(findings, "invalid_manifests")
        return _empty_result(status="FAIL", findings=findings)
    if len(manifests) > max_manifests:
        _add_finding(findings, "manifest_limit_exceeded")
        return _empty_result(status="FAIL", findings=findings, manifest_count=len(manifests))

    entries: list[dict[str, Any]] = []
    by_uri: dict[str, dict[str, Any]] = {}
    by_logical_name: dict[str, dict[str, Any]] = {}
    by_qualified_name: dict[str, dict[str, Any]] = {}
    logical_groups: dict[str, list[str]] = {}
    seen_uris: set[str] = set()
    total_ops = 0

    for manifest in manifests:
        if not isinstance(manifest, Mapping):
            _add_finding(findings, "invalid_manifest_schema")
            continue
        try:
            reject_nonfinite_or_surrogates(manifest)
        except Exception:
            _add_finding(findings, "invalid_manifest_schema")
            continue
        _scan_secrets(manifest, findings)
        if manifest.get("schema") != DOCKURI_MANIFEST_SCHEMA:
            _add_finding(findings, "invalid_manifest_schema")
        if (
            manifest.get("authority") != "catalog_only_no_execution_grant"
            or manifest.get("grants_execution_authority") is not False
        ):
            _add_finding(findings, "authority_violation")

        app = manifest.get("app")
        repository = manifest.get("repository")
        operations = manifest.get("operations")
        if not isinstance(app, str) or not app.strip():
            _add_finding(findings, "invalid_manifest_schema")
            continue
        if not isinstance(repository, str) or not repository.strip():
            _add_finding(findings, "invalid_manifest_schema")
            continue
        if not isinstance(operations, list):
            _add_finding(findings, "invalid_manifest_schema")
            continue

        for op in operations:
            total_ops += 1
            if total_ops > max_operations:
                _add_finding(findings, "operation_limit_exceeded")
                break
            if not isinstance(op, Mapping):
                _add_finding(findings, "invalid_operation")
                continue

            op_id = op.get("id")
            uri = op.get("uri")
            effects = op.get("effects")
            runtime_ref = op.get("runtimeRef")
            input_schema = op.get("inputSchema")
            output_schema = op.get("outputSchema")
            if not isinstance(op_id, str) or not op_id.strip():
                _add_finding(findings, "invalid_operation")
                continue
            if not isinstance(uri, str) or not uri.strip():
                _add_finding(findings, "invalid_uri")
                continue
            if _HTTP_PREFIX_RE.match(uri):
                _add_finding(findings, "forbidden_http_endpoint")
                continue
            if not _PROC_URI_RE.fullmatch(uri):
                _add_finding(findings, "invalid_uri")
            if uri in seen_uris:
                _add_finding(findings, "duplicate_uri")
                continue
            seen_uris.add(uri)

            if (
                not isinstance(effects, list)
                or not effects
                or not all(isinstance(e, str) and e in ALLOWED_READ_ONLY_EFFECTS for e in effects)
            ):
                _add_finding(findings, "unsafe_effects")
            if not _is_valid_dockuri_runtime_ref(runtime_ref):
                _add_finding(findings, "invalid_runtime_ref")
            if not isinstance(input_schema, Mapping) or not isinstance(output_schema, Mapping):
                _add_finding(findings, "invalid_schema")

            urns = _derive_three_urns(app, op_id, op, findings)
            tags = [str(t) for t in op.get("tags", []) if isinstance(t, str)]
            qualified_name = f"{app}:{op_id}"
            entry = {
                "app": app,
                "repository": repository,
                "id": op_id,
                "qualified_name": qualified_name,
                "name": str(op.get("name", op_id)),
                "uri": uri,
                "effects": list(effects) if isinstance(effects, list) else [],
                "runtimeRef": runtime_ref,
                "tags": tags,
                "urns": urns,
            }
            entries.append(entry)
            by_uri[uri] = entry
            if qualified_name in by_qualified_name:
                _add_finding(findings, "duplicate_qualified_name")
            else:
                by_qualified_name[qualified_name] = entry
            logical_groups.setdefault(op_id, []).append(uri)
            if op_id not in by_logical_name:
                by_logical_name[op_id] = entry

    entries.sort(key=lambda item: item["uri"])
    collisions = {
        name: sorted(uris)
        for name, uris in sorted(logical_groups.items())
        if len(uris) > 1
    }

    # Fail closed on bare colliding logical names (never keep silent first-wins).
    for colliding_name in collisions:
        by_logical_name.pop(colliding_name, None)

    resolved_aliases: dict[str, str] = {}
    if logical_name_aliases is not None:
        if not isinstance(logical_name_aliases, Mapping):
            _add_finding(findings, "invalid_logical_name_alias")
        else:
            for alias_name, target_uri in sorted(logical_name_aliases.items()):
                if (
                    not isinstance(alias_name, str)
                    or not alias_name.strip()
                    or not isinstance(target_uri, str)
                    or target_uri not in by_uri
                ):
                    _add_finding(findings, "invalid_logical_name_alias")
                    continue
                target_entry = by_uri[target_uri]
                if (
                    (alias_name in collisions and target_uri not in collisions[alias_name])
                    or (
                        alias_name not in collisions
                        and alias_name in by_logical_name
                        and by_logical_name[alias_name]["uri"] != target_uri
                    )
                    or (alias_name not in collisions and target_entry["id"] != alias_name)
                ):
                    _add_finding(findings, "invalid_logical_name_alias")
                    continue
                by_logical_name[alias_name] = target_entry
                resolved_aliases[alias_name] = target_uri

    unresolved: list[str] = []
    gaps: list[dict[str, Any]] = []
    for req_name in required_logical_names:
        if req_name in by_logical_name or req_name in by_qualified_name:
            continue
        if req_name not in unresolved:
            unresolved.append(req_name)
            if req_name in collisions:
                gaps.append({
                    "gap_code": "GAP-REG-CONFLICT",
                    "logical_name": req_name,
                    "status": "CONFLICT",
                    "colliding_uris": list(collisions[req_name]),
                })
            else:
                gaps.append({
                    "gap_code": "GAP-REG-UNRESOLVED",
                    "logical_name": req_name,
                    "status": "UNRESOLVED",
                })

    if findings:
        status = "FAIL"
    elif unresolved:
        status = "UNKNOWN"
    else:
        status = "PASS"

    summary_payload = {
        "schema": REGISTRY_RESOLUTION_SCHEMA,
        "status": status,
        "manifest_count": len(manifests),
        "operation_count": len(entries),
        "operations": entries,
        "unresolved_logical_names": unresolved,
        "gaps": gaps,
        "findings": findings,
    }
    return {
        "schema": REGISTRY_RESOLUTION_SCHEMA,
        "status": status,
        "valid": status == "PASS",
        "manifest_count": len(manifests),
        "operation_count": len(entries),
        "operations": entries,
        "by_uri": dict(sorted(by_uri.items())),
        "by_logical_name": dict(sorted(by_logical_name.items())),
        "by_qualified_name": dict(sorted(by_qualified_name.items())),
        "logical_name_collisions": collisions,
        "resolved_aliases": dict(sorted(resolved_aliases.items())),
        "unresolved_logical_names": unresolved,
        "gaps": gaps,
        "findings": tuple(findings),
        "resolution_digest": _canonical_sha256(summary_payload),
        "authority": False,
        "auto_import": False,
        "execution_allowed": False,
        "acceptance_granted": False,
        "production_gate": "HOLD",
    }


def _load_strict_json(raw: bytes) -> Any:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=unique_object,
        parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"invalid constant: {c}")),
    )


def resolve_registry_paths(
    paths: Sequence[str | Path],
    *,
    required_logical_names: Sequence[str] = (),
    logical_name_aliases: Mapping[str, str] | None = None,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> dict[str, Any]:
    """Load DockURI JSON manifests safely (no symlinks, bounded bytes) and resolve them."""
    findings: list[str] = []
    if type(max_file_bytes) is not int or max_file_bytes <= 0:
        _add_finding(findings, "invalid_limits")
        return _empty_result(status="FAIL", findings=findings)
    if not isinstance(paths, Sequence) or isinstance(paths, (str, bytes)):
        _add_finding(findings, "invalid_paths")
        return _empty_result(status="FAIL", findings=findings)
    if len(paths) > MAX_MANIFESTS:
        _add_finding(findings, "manifest_limit_exceeded")
        return _empty_result(status="FAIL", findings=findings, manifest_count=len(paths))

    manifests: list[Mapping[str, Any]] = []
    for raw_path in paths:
        target = Path(raw_path)
        if not target.exists() or target.is_symlink() or not target.is_file():
            _add_finding(findings, "manifest_unreadable")
            continue
        if target.stat().st_size > max_file_bytes:
            _add_finding(findings, "manifest_size_limit_exceeded")
            continue
        try:
            doc = _load_strict_json(target.read_bytes())
        except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError):
            _add_finding(findings, "invalid_manifest_json")
            continue
        if not isinstance(doc, Mapping):
            _add_finding(findings, "invalid_manifest_schema")
            continue
        manifests.append(doc)

    if findings:
        return _empty_result(status="FAIL", findings=findings, manifest_count=len(paths))
    return resolve_registry_manifests(
        manifests,
        required_logical_names=required_logical_names,
        logical_name_aliases=logical_name_aliases,
    )
