# Ticket 012: Refresh stale artifact digests in dsl-manifest.json

- **ID**: ticket-012
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION

## Goal and scope

Refresh the three stale SHA-256 artifact digests in `dsl-manifest.json` (`policy.json`, `schemas/package.schema.json`, `README.md`) left out of sync after `ticket-011` (`aa99635`), restoring `dsl_check.py validate dsl-manifest.json --root .` from 3 errors to `DSL-PASS`.

`SESSION_EXECUTION_AUTHORIZATION`: Authorized continuation (`"kontynuuuj"`) executing unblocked `wellmanifest/*` DSL conformance work while `digitaltwin-run/twin` awaits owner promotion of `subactor/validator-agent@46150d2f`. Protected publication only.

## Acceptance criteria

- [x] AC-01: All three artifact digests in `dsl-manifest.json` match the exact SHA-256 of the files on disk.
- [x] AC-02: `dsl_check.py validate dsl-manifest.json --root .` reports `DSL-PASS: passed (0 errors)`.
- [x] AC-03: `python3 -B operations/bundle.py --check`, `make test`, and `./project/governance-check.sh --no-cache` pass.

## Evidence

- Base SHA: `aa99635` (`ticket-011`, PR `#14`).
