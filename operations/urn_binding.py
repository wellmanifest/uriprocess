# SPDX-License-Identifier: Apache-2.0
"""Read-only 3-URN, runtimeRef, and registry-binding gap verifier for URP-012.

Reuses ``operations.uri_contract.validate_uri_invocation`` and
``operations.urp_io`` without modifying ``bundle.json``, schemas, or granting
execution, publication, or production authority.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

try:
    from .uri_contract import validate_uri_invocation
    from .urp_io import (
        ConformanceError,
        has_surrogate,
        is_forbidden_uri_char,
        reject_nonfinite_or_surrogates,
        require,
    )
except ImportError:  # pragma: no cover - direct operations sys.path import
    from uri_contract import validate_uri_invocation
    from urp_io import (
        ConformanceError,
        has_surrogate,
        is_forbidden_uri_char,
        reject_nonfinite_or_surrogates,
        require,
    )

URN_BINDING_SCHEMA = "wellmanifest.uriprocess/urn-binding/v1"
REGISTRY_GAP_SCHEMA = "wellmanifest.uriprocess/registry-gap-report/v1"

_URN_RE = re.compile(r"^urn:[a-z0-9][a-z0-9-]{0,31}:[A-Za-z0-9._:/@+-]+$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SEMVER_RE = re.compile(r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[A-Za-z0-9.]+)?$")
_LOGICAL_NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,120}$")
_FORBIDDEN_HTTP_SCHEMES = frozenset({"http", "https"})
_REQUIRED_REGISTRY_FIELDS = (
    "native_uri",
    "input_schema_urn",
    "logic_urn",
    "output_schema_urn",
    "runtime_ref",
)


def _canonical_sha256(value: Any) -> str:
    raw = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def is_valid_urn(value: Any) -> bool:
    """Return True only when value is a well-formed, surrogate-free URN string."""
    return (
        isinstance(value, str)
        and not has_surrogate(value)
        and not any(is_forbidden_uri_char(ch) for ch in value)
        and bool(_URN_RE.fullmatch(value))
    )


def is_valid_runtime_ref(value: Any) -> bool:
    """Accept either a valid URN or a pinned ``sha256:<64-hex>`` digest."""
    return is_valid_urn(value) or (isinstance(value, str) and bool(_SHA256_RE.fullmatch(value)))


def _check_authority_flags(mapping: Mapping[str, Any]) -> None:
    if (
        mapping.get("execution_authority") is True
        or mapping.get("publication_authority") is True
        or mapping.get("production_verified") is True
    ):
        raise ConformanceError("URP-AUTHORITY-001")


def _parse_process_uri(raw_uri: Any, *, forbid_http_endpoints: bool) -> dict[str, Any]:
    parsed = validate_uri_invocation(raw_uri)
    if forbid_http_endpoints and parsed["scheme"].lower() in _FORBIDDEN_HTTP_SCHEMES:
        raise ConformanceError("URP-IDENTITY-001")
    return parsed


def validate_process_binding(
    binding: Mapping[str, Any],
    *,
    forbid_http_endpoints: bool = True,
) -> dict[str, Any]:
    """Validate one process URI paired with 3 distinct URNs, runtime_ref, and semver."""
    if type(forbid_http_endpoints) is not bool:
        raise TypeError("forbid_http_endpoints must be a bool")
    require(isinstance(binding, Mapping), "URP-BINDING-001")
    reject_nonfinite_or_surrogates(dict(binding))
    _check_authority_flags(binding)

    parsed = _parse_process_uri(binding.get("process_uri"), forbid_http_endpoints=forbid_http_endpoints)

    inputs_urn = binding.get("inputs_urn")
    logic_urn = binding.get("logic_urn")
    outputs_urn = binding.get("outputs_urn")
    require(
        is_valid_urn(inputs_urn) and is_valid_urn(logic_urn) and is_valid_urn(outputs_urn),
        "URP-URN-001",
    )
    require(len({inputs_urn, logic_urn, outputs_urn}) == 3, "URP-URN-002")

    runtime_ref = binding.get("runtime_ref")
    require(is_valid_runtime_ref(runtime_ref), "URP-RUNTIME-001")

    contract_version = binding.get("contract_version")
    require(
        isinstance(contract_version, str) and bool(_SEMVER_RE.fullmatch(contract_version)),
        "URP-VERSION-001",
    )

    body = {
        "schema": URN_BINDING_SCHEMA,
        "valid": True,
        "process_uri": parsed["uri"],
        "scheme": parsed["scheme"],
        "inputs_urn": inputs_urn,
        "logic_urn": logic_urn,
        "outputs_urn": outputs_urn,
        "runtime_ref": runtime_ref,
        "contract_version": contract_version,
        "execution_authority": False,
        "publication_authority": False,
        "production_verified": False,
        "production_gate": "HOLD",
    }
    return {**body, "binding_digest": _canonical_sha256(body)}


def _evaluate_registry_entry(
    entry: Any,
    seen_names: set[str],
    *,
    forbid_http_endpoints: bool,
) -> tuple[dict[str, Any], list[str]]:
    if not isinstance(entry, Mapping):
        return {"logical_name": None, "state": "INVALID", "missing_fields": (), "errors": ("invalid_entry",)}, [
            "invalid_entry"
        ]
    logical_name = entry.get("logical_name")
    errors: list[str] = []
    if not isinstance(logical_name, str) or not _LOGICAL_NAME_RE.fullmatch(logical_name):
        errors.append("invalid_logical_name")
        name_key = None
    else:
        name_key = logical_name
        if logical_name in seen_names:
            errors.append(f"duplicate_logical_name:{logical_name}")
        seen_names.add(logical_name)

    try:
        reject_nonfinite_or_surrogates(dict(entry))
        _check_authority_flags(entry)
    except ConformanceError as exc:
        errors.append(f"authority_violation:{exc.code}" if exc.code == "URP-AUTHORITY-001" else exc.code)

    values = {field: entry.get(field) for field in _REQUIRED_REGISTRY_FIELDS}
    missing = tuple(sorted(field for field, val in values.items() if val is None))

    native_uri = values["native_uri"]
    if native_uri is not None:
        try:
            _parse_process_uri(native_uri, forbid_http_endpoints=forbid_http_endpoints)
        except ConformanceError as exc:
            errors.append(f"native_uri:{exc.code}")

    present_urns: list[str] = []
    for urn_field in ("input_schema_urn", "logic_urn", "output_schema_urn"):
        val = values[urn_field]
        if val is None:
            continue
        if not is_valid_urn(val):
            errors.append(f"{urn_field}:URP-URN-001")
        else:
            present_urns.append(val)
    if len(present_urns) != len(set(present_urns)):
        errors.append("non_distinct_urns:URP-URN-002")

    runtime_ref = values["runtime_ref"]
    if runtime_ref is not None and not is_valid_runtime_ref(runtime_ref):
        errors.append("runtime_ref:URP-RUNTIME-001")

    contract_version = entry.get("contract_version")
    if contract_version is not None and (
        not isinstance(contract_version, str) or not _SEMVER_RE.fullmatch(contract_version)
    ):
        errors.append("contract_version:URP-VERSION-001")

    if errors:
        return {
            "logical_name": name_key,
            "state": "INVALID",
            "missing_fields": missing,
            "errors": tuple(errors),
        }, errors
    if missing:
        return {
            "logical_name": name_key,
            "state": "GAP_UNRESOLVED",
            "missing_fields": missing,
            "errors": (),
        }, []

    digest_payload = {
        "logical_name": name_key,
        **values,
        "contract_version": contract_version,
    }
    return {
        "logical_name": name_key,
        "state": "RESOLVED",
        "missing_fields": (),
        "errors": (),
        "binding_digest": _canonical_sha256(digest_payload),
    }, []


def classify_registry_bindings(
    bindings: Sequence[Mapping[str, Any]],
    *,
    forbid_http_endpoints: bool = True,
) -> dict[str, Any]:
    """Classify logical registry bindings into RESOLVED, GAP_UNRESOLVED, or INVALID."""
    if not isinstance(bindings, Sequence) or isinstance(bindings, (str, bytes)):
        raise TypeError("bindings must be a sequence of mappings")
    if type(forbid_http_endpoints) is not bool:
        raise TypeError("forbid_http_endpoints must be a bool")

    if not bindings:
        summary = {
            "schema": REGISTRY_GAP_SCHEMA,
            "status": "INVALID",
            "total": 0,
            "resolved_count": 0,
            "unresolved_count": 0,
            "invalid_count": 0,
            "entries": [],
            "findings": ["empty_bindings"],
        }
        return {
            **summary,
            "entries": (),
            "findings": ("empty_bindings",),
            "report_digest": _canonical_sha256(summary),
            "execution_authority": False,
            "publication_authority": False,
            "production_verified": False,
            "production_gate": "HOLD",
        }

    seen_names: set[str] = set()
    evaluated: list[dict[str, Any]] = []
    findings: list[str] = []
    for entry in bindings:
        row, errs = _evaluate_registry_entry(
            entry, seen_names, forbid_http_endpoints=forbid_http_endpoints
        )
        evaluated.append(row)
        findings.extend(errs)

    resolved_count = sum(1 for row in evaluated if row["state"] == "RESOLVED")
    unresolved_count = sum(1 for row in evaluated if row["state"] == "GAP_UNRESOLVED")
    invalid_count = sum(1 for row in evaluated if row["state"] == "INVALID")

    if invalid_count > 0:
        status = "INVALID"
    elif unresolved_count > 0:
        status = "GAP_REQUIRED"
    else:
        status = "COMPLETE"

    digest_body = {
        "schema": REGISTRY_GAP_SCHEMA,
        "status": status,
        "total": len(evaluated),
        "resolved_count": resolved_count,
        "unresolved_count": unresolved_count,
        "invalid_count": invalid_count,
        "entries": evaluated,
        "findings": findings,
    }
    return {
        "schema": REGISTRY_GAP_SCHEMA,
        "status": status,
        "total": len(evaluated),
        "resolved_count": resolved_count,
        "unresolved_count": unresolved_count,
        "invalid_count": invalid_count,
        "entries": tuple(evaluated),
        "findings": tuple(findings),
        "report_digest": _canonical_sha256(digest_body),
        "execution_authority": False,
        "publication_authority": False,
        "production_verified": False,
        "production_gate": "HOLD",
    }
