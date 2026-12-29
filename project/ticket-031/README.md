# Ticket 031: publish P0 UR-01 independent acceptance review dossier

- **ID**: ticket-031
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-29
- **Authorization**: SESSION_EXECUTION_AUTHORIZATION

## Goal and scope

Publish the read-only P0 `UR-01` (`PLF-005` / `PR-12.json`) independent acceptance review dossier under `docs/analysis/ur-01-independent-acceptance-dossier.{md,report.json}` (indexed in `docs/README.md`) binding exact component revisions, all three SHA-256 hash types, live `URG`, `Validation Attestation #31`, `Planfile #687`, `URIReactor`, `Report #45`, and `ApiFit` outputs, explicit missing authority prerequisites, and the KPI snapshot.

Zero edits to `operations/*.py`, `docs/evidence/PR-12.json`, or live `.planfile/**`. Preserves `acceptance_granted: false` and `production_gate: "HOLD"`.

## Acceptance criteria

- [x] AC-01: Dossier JSON and Markdown record all 7 exact component revisions, all 3 SHA-256 hash types (with `2/2` at-merge fixture blob parity), live read-only verdicts, missing authority prerequisites, and KPI snapshot with zero host paths or secrets.
- [x] AC-02: Zero mutations to live `.planfile/**`, `operations/*.py`, or `docs/evidence/PR-12.json`; full `.venv` unit test suite passes (`75 ran, OK`).
- [x] AC-03: `wellman check` reports 0 errors and `./project/governance-check.sh` reports `GOV-PASS`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
