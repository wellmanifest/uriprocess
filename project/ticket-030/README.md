# Ticket 030: type remaining 7 DockURI outputSchema contracts for 16/16 coverage

- **ID**: ticket-030
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-29
- **Authorization**: SESSION_EXECUTION_AUTHORIZATION

## Goal and scope

Replace the remaining seven bare `{"type": "object"}` `outputSchema` entries in `operations/dockuri.json` (`validate_process_binding`, `classify_registry_bindings`, `validate_process_contract`, `verify_process_contract_graph`, `project_to_registry_bindings`, `compare_three_urn_resolvers`, `qualify_synthetic_invocations`) with strict closed Draft 2020-12 JSON Schemas to reach 16/16 typed coverage, verified by a standalone test module `tests/test_dockuri_output_schemas.py`.

Leaves the 9 already-typed operations, all `operations/*.py` runtime modules, and `docs/evidence/PR-12.json` untouched.

## Acceptance criteria

- [x] AC-01: All 16/16 operations in `operations/dockuri.json` declare closed (`additionalProperties: false`) Draft 2020-12 `outputSchema` definitions preserving non-authority constants and `production_gate: "HOLD"`.
- [x] AC-02: `tests/test_dockuri_output_schemas.py` (`< 500` lines) validates live outputs of all 7 newly typed operations (after JSON round-trip), rejects authority-escalation mutations, and passes under both stdlib `python3` and `.venv/bin/python` `unittest` discovery.
- [x] AC-03: `wellman check` reports 0 errors and `./project/governance-check.sh` reports `GOV-PASS`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
