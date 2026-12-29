# SPDX-License-Identifier: Apache-2.0
"""3-URN resolver parity bridge and synthetic invocation qualifier (Atlas r6.52 P3).

Composes ``operations.registry_resolver`` without modifying ``bundle.json``,
existing schemas, or granting execution, publication, or production authority.
"""

from __future__ import annotations

import hashlib
import importlib.util
import inspect
import json
import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

try:
    from .registry_resolver import DOCKURI_MANIFEST_SCHEMA, resolve_registry_manifests
except ImportError:  # pragma: no cover - direct operations sys.path import
    from registry_resolver import DOCKURI_MANIFEST_SCHEMA, resolve_registry_manifests

BRIDGE_REPORT_SCHEMA = "wellmanifest.uriprocess/resolver-parity/v1"
INVOCATION_REPORT_SCHEMA = "wellmanifest.uriprocess/invocation-qualification/v1"
REGISTRY_BINDING_SCHEMA = "wellmanifest.registry/operation-binding/v1alpha1"
ALLOWED_READ_ONLY_EFFECTS = frozenset({"pure", "read"})
FORBIDDEN_EFFECTS = frozenset({"write", "execute", "deploy", "merge", "delete", "actuate", "mutate"})
BINDING_REQUIRED_FIELDS = frozenset({
    "logical_name", "repository", "process_urn", "logic_urn",
    "schema_urn", "runtime_ref", "version", "effects",
})
BINDING_ALLOWED_FIELDS = BINDING_REQUIRED_FIELDS | {"uri", "gap_code"}

_URN_OR_PROC_RE = re.compile(
    r"\A(?:urn:[a-z0-9][a-z0-9-]{0,31}:[a-zA-Z0-9._:/-]+|proc://[a-z0-9][a-z0-9._/-]*|scope://[a-z0-9][a-z0-9._/-]*)\Z"
)
_MUTABLE_HTTP_RE = re.compile(r"\Ahttps?://", re.IGNORECASE)
_SEMVER_RE = re.compile(r"\A[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.-]+)?\Z")
_REPO_RE = re.compile(r"\A[a-z0-9_.-]+/[a-z0-9_.-]+\Z")
_GITHUB_REPO_RE = re.compile(r"\Ahttps?://github\.com/([a-z0-9_.-]+/[a-z0-9_.-]+?)(?:\.git)?/?\Z", re.IGNORECASE)
_PY_RUNTIME_REF_RE = re.compile(r"\A([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.py):([A-Za-z_][A-Za-z0-9_]*)\Z")


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _normalize_repo(repository: Any) -> str:
    if not isinstance(repository, str):
        return ""
    raw = repository.strip()
    match = _GITHUB_REPO_RE.fullmatch(raw)
    return (match.group(1) if match else raw).lower()


def _finding(code: str, detail: str) -> dict[str, str]:
    return {"code": code, "detail": detail}


def _hold_flags() -> dict[str, Any]:
    return {"authority": False, "auto_import": False, "execution_allowed": False, "production_gate": "HOLD"}


def project_to_registry_bindings(
    resolution: Mapping[str, Any],
    *,
    default_version: str = "0.1.0",
    use_qualified_logical_names: bool = False,
) -> dict[str, Any]:
    """Project a uriprocess registry-resolution payload into Registry bindings."""
    operations = resolution.get("operations", [])
    gaps = resolution.get("gaps", [])
    bindings: list[dict[str, Any]] = []
    if isinstance(operations, Sequence) and not isinstance(operations, (str, bytes)):
        for op in operations:
            if not isinstance(op, Mapping):
                continue
            urns = op.get("urns") if isinstance(op.get("urns"), Mapping) else {}
            uri = op.get("uri")
            logical_name = (
                str(op.get("qualified_name") or f"{op.get('app', '')}:{op.get('id', '')}")
                if use_qualified_logical_names
                else str(op.get("id", ""))
            )
            bindings.append({
                "logical_name": logical_name,
                "repository": _normalize_repo(op.get("repository", "")),
                "process_urn": uri if isinstance(uri, str) else "",
                "logic_urn": str(urns.get("logic_urn", "")),
                "schema_urn": str(urns.get("input_schema_urn", "")),
                "runtime_ref": op.get("runtimeRef"),
                "version": default_version,
                "effects": list(op.get("effects", [])) if isinstance(op.get("effects"), list) else [],
                "uri": uri if isinstance(uri, str) else None,
            })
    return {
        "schema": REGISTRY_BINDING_SCHEMA,
        "binding_schema": REGISTRY_BINDING_SCHEMA,
        "binding_count": len(bindings),
        "bindings": bindings,
        "unresolved_gaps": [dict(g) for g in gaps if isinstance(g, Mapping)],
        **_hold_flags(),
    }


def validate_registry_binding_parity(binding: Mapping[str, Any]) -> list[dict[str, str]]:
    """Fail-closed parity validator mirroring wellmanifest/registry 3-URN rules."""
    if not isinstance(binding, Mapping):
        return [_finding("REG-XREPO-SHAPE", "binding must be an object")]
    findings: list[dict[str, str]] = []
    actual = set(binding)
    missing = sorted(BINDING_REQUIRED_FIELDS - actual)
    unknown = sorted(actual - BINDING_ALLOWED_FIELDS)
    if missing:
        findings.append(_finding("REG-XREPO-SHAPE", f"missing fields: {', '.join(missing)}"))
    if unknown:
        findings.append(_finding("REG-XREPO-SHAPE", f"unknown fields: {', '.join(unknown)}"))
    if findings:
        return findings

    if not isinstance(binding["logical_name"], str) or not binding["logical_name"].strip():
        findings.append(_finding("REG-XREPO-SHAPE", "logical_name must be a non-empty string"))
    if not isinstance(binding["repository"], str) or not _REPO_RE.fullmatch(binding["repository"]):
        findings.append(_finding("REG-XREPO-SHAPE", f"invalid repository: {binding['repository']!r}"))
    if not isinstance(binding["version"], str) or not _SEMVER_RE.fullmatch(binding["version"]):
        findings.append(_finding("REG-XREPO-SHAPE", f"invalid semver version: {binding['version']!r}"))

    for field in ("process_urn", "logic_urn", "schema_urn", "runtime_ref", "uri"):
        val = binding.get(field)
        if isinstance(val, str) and _MUTABLE_HTTP_RE.match(val):
            findings.append(_finding("REG-XREPO-HTTP", f"mutable HTTP/HTTPS ref forbidden in {field}"))

    urn_values: list[str] = []
    for field in ("process_urn", "logic_urn", "schema_urn"):
        val = binding[field]
        if not isinstance(val, str) or _MUTABLE_HTTP_RE.match(val) or not _URN_OR_PROC_RE.fullmatch(val):
            findings.append(_finding("REG-XREPO-URN", f"invalid URN/proc ref for {field}: {val!r}"))
        else:
            urn_values.append(val)
    if len(urn_values) == 3 and len(set(urn_values)) != 3:
        findings.append(_finding("REG-XREPO-URN", "process_urn, logic_urn, and schema_urn must be distinct"))

    runtime_ref = binding["runtime_ref"]
    if runtime_ref is not None and (not isinstance(runtime_ref, str) or not runtime_ref.strip()):
        findings.append(_finding("REG-XREPO-SHAPE", "runtime_ref must be non-empty string or null"))

    uri = binding.get("uri")
    if uri is not None and (not isinstance(uri, str) or _MUTABLE_HTTP_RE.match(uri) or not _URN_OR_PROC_RE.fullmatch(uri)):
        findings.append(_finding("REG-XREPO-URN", f"invalid uri: {uri!r}"))

    gap_code = binding.get("gap_code")
    if gap_code is not None and (not isinstance(gap_code, str) or not gap_code.strip()):
        findings.append(_finding("REG-XREPO-SHAPE", "gap_code must be non-empty string or null"))

    effects = binding["effects"]
    if not isinstance(effects, list) or not effects or not all(isinstance(e, str) and e for e in effects):
        findings.append(_finding("REG-XREPO-EFFECT", "effects must be a non-empty list of strings"))
    else:
        for eff in effects:
            if eff in FORBIDDEN_EFFECTS or eff not in ALLOWED_READ_ONLY_EFFECTS:
                findings.append(_finding("REG-XREPO-EFFECT", f"non-read-only effect forbidden: {eff!r}"))
    return findings


def compare_three_urn_resolvers(
    manifests: Sequence[Mapping[str, Any]],
    *,
    required_logical_names: Sequence[str] = (),
    logical_name_aliases: Mapping[str, str] | None = None,
    use_qualified_logical_names: bool = False,
    default_version: str = "0.1.0",
    registry_validator: Callable[[Mapping[str, Any]], list[dict[str, str]]] | None = None,
) -> dict[str, Any]:
    """Compare uriprocess resolver output against Registry 3-URN binding validation."""
    resolution = resolve_registry_manifests(
        manifests,
        required_logical_names=required_logical_names,
        logical_name_aliases=logical_name_aliases,
    )
    projected = project_to_registry_bindings(
        resolution,
        default_version=default_version,
        use_qualified_logical_names=use_qualified_logical_names,
    )
    validator = registry_validator or validate_registry_binding_parity

    binding_findings: list[dict[str, Any]] = []
    registry_valid = 0
    registry_invalid = 0
    for binding in projected["bindings"]:
        issues = validator(binding)
        if issues:
            registry_invalid += 1
            binding_findings.append({"logical_name": binding["logical_name"], "uri": binding["uri"], "findings": issues})
        else:
            registry_valid += 1

    uriprocess_status = str(resolution["status"])
    gaps = list(projected["unresolved_gaps"])
    divergences: list[dict[str, str]] = []
    if uriprocess_status == "PASS" and registry_invalid > 0:
        divergences.append(_finding("RESOLVER-DIVERGENCE", "uriprocess returned PASS but registry validation failed"))
    if uriprocess_status == "FAIL" and registry_valid > 0 and registry_invalid == 0:
        divergences.append(_finding("RESOLVER-DIVERGENCE", "uriprocess returned FAIL while projected bindings passed"))

    status = "FAIL" if (divergences or registry_invalid > 0 or uriprocess_status == "FAIL") else (
        "UNKNOWN" if (gaps or uriprocess_status == "UNKNOWN") else "PASS"
    )
    payload = {
        "schema": BRIDGE_REPORT_SCHEMA,
        "status": status,
        "uriprocess_status": uriprocess_status,
        "uriprocess_digest": resolution["resolution_digest"],
        "registry_valid_count": registry_valid,
        "registry_invalid_count": registry_invalid,
        "binding_findings": binding_findings,
        "divergences": divergences,
        "gaps": gaps,
    }
    return {**payload, "bindings": projected["bindings"], "parity_digest": _canonical_sha256(payload), **_hold_flags()}


def _resolve_local_callable(runtime_ref: str, base_dir: Path) -> Any:
    match = _PY_RUNTIME_REF_RE.fullmatch(runtime_ref)
    if not match:
        return None
    rel_path, symbol = match.groups()
    parts = rel_path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    root = base_dir.resolve()
    candidate = base_dir / rel_path
    cur = candidate
    while cur != base_dir and cur != cur.parent:
        if cur.is_symlink():
            return None
        cur = cur.parent
    resolved = candidate.resolve()
    if not resolved.is_relative_to(root) or not resolved.is_file():
        return None
    spec = importlib.util.spec_from_file_location("_urp_qual_" + "_".join(parts).removesuffix(".py"), resolved)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return getattr(module, symbol, None)


def _fail_qualification(error: str, op_count: int = 0) -> dict[str, Any]:
    payload = {
        "schema": INVOCATION_REPORT_SCHEMA, "status": "FAIL", "error": error,
        "operation_count": op_count, "callable_count": 0, "invoked_pass_count": 0,
        "invoked_error_count": 0, "callable_only_count": 0, "blocked_count": 0, "results": [],
    }
    return {**payload, "report_digest": _canonical_sha256(payload), **_hold_flags()}


def qualify_synthetic_invocations(
    manifest: Mapping[str, Any],
    cases: Mapping[str, Mapping[str, Any]],
    *,
    base_dir: str | Path | None = None,
    callable_resolver: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Qualify read-only DockURI operations with explicit callable vs invoked states."""
    if not isinstance(manifest, Mapping):
        return _fail_qualification("invalid_manifest_schema")
    if (
        manifest.get("schema") != DOCKURI_MANIFEST_SCHEMA
        or manifest.get("authority") != "catalog_only_no_execution_grant"
        or manifest.get("grants_execution_authority") is not False
    ):
        return _fail_qualification("authority_violation")
    operations = manifest.get("operations")
    if not isinstance(operations, list):
        return _fail_qualification("invalid_manifest_schema")

    root = Path(base_dir) if base_dir is not None else None
    results: list[dict[str, Any]] = []
    counts = {"callable": 0, "pass": 0, "error": 0, "callable_only": 0, "blocked": 0}

    for op in operations:
        if not isinstance(op, Mapping):
            counts["blocked"] += 1
            results.append({"id": None, "status": "blocked_unsafe_effect"})
            continue
        op_id = str(op.get("id", ""))
        runtime_ref = op.get("runtimeRef")
        effects = op.get("effects")
        if not isinstance(effects, list) or not effects or not all(isinstance(e, str) and e in ALLOWED_READ_ONLY_EFFECTS for e in effects):
            counts["blocked"] += 1
            results.append({"id": op_id, "runtimeRef": runtime_ref, "status": "blocked_unsafe_effect"})
            continue
        if not isinstance(runtime_ref, str) or not runtime_ref:
            results.append({"id": op_id, "runtimeRef": runtime_ref, "status": "missing_callable"})
            continue

        try:
            target = callable_resolver(runtime_ref) if callable_resolver is not None else (
                _resolve_local_callable(runtime_ref, root) if root is not None else None
            )
        except Exception as exc:
            results.append({"id": op_id, "runtimeRef": runtime_ref, "status": "missing_callable", "error_type": type(exc).__name__, "error_message": str(exc)})
            continue

        if not callable(target):
            results.append({"id": op_id, "runtimeRef": runtime_ref, "status": "missing_callable"})
            continue
        counts["callable"] += 1

        schema = op.get("inputSchema") if isinstance(op.get("inputSchema"), Mapping) else {}
        declared = set(schema.get("properties", {})) if isinstance(schema.get("properties"), Mapping) else set()
        required = set(schema.get("required", [])) if isinstance(schema.get("required"), list) else set()
        params = set(inspect.signature(target).parameters)
        if not required.issubset(params) or not declared.issubset(params):
            results.append({"id": op_id, "runtimeRef": runtime_ref, "status": "signature_mismatch"})
            continue

        if op_id not in cases:
            counts["callable_only"] += 1
            results.append({"id": op_id, "runtimeRef": runtime_ref, "status": "callable_only_not_invoked"})
            continue

        case = cases[op_id]
        try:
            output = target(**dict(case.get("kwargs", {})))
        except Exception as exc:
            counts["error"] += 1
            results.append({"id": op_id, "runtimeRef": runtime_ref, "status": "synthetic_invoked_error", "error_type": type(exc).__name__, "error_message": str(exc)})
            continue

        err_msg: str | None = None
        if case.get("expect_keys") is not None and (not isinstance(output, Mapping) or not set(case["expect_keys"]).issubset(output.keys())):
            err_msg = "missing expected keys in output"
        if err_msg is None and case.get("expect_field_equals") is not None and (not isinstance(output, Mapping) or any(output.get(k) != v for k, v in case["expect_field_equals"].items())):
            err_msg = "output field mismatch"

        if err_msg is not None:
            counts["error"] += 1
            results.append({"id": op_id, "runtimeRef": runtime_ref, "status": "synthetic_invoked_error", "error_type": "AssertionError", "error_message": err_msg})
        else:
            counts["pass"] += 1
            results.append({"id": op_id, "runtimeRef": runtime_ref, "status": "synthetic_invoked_pass"})

    status = "FAIL" if (counts["error"] or counts["blocked"]) else ("UNKNOWN" if counts["callable_only"] else "PASS")
    payload = {
        "schema": INVOCATION_REPORT_SCHEMA,
        "status": status,
        "operation_count": len(operations),
        "callable_count": counts["callable"],
        "invoked_pass_count": counts["pass"],
        "invoked_error_count": counts["error"],
        "callable_only_count": counts["callable_only"],
        "blocked_count": counts["blocked"],
        "results": results,
    }
    return {**payload, "report_digest": _canonical_sha256(payload), **_hold_flags()}
