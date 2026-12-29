# Ticket 017: Add read-only cross-repo DockURI registry resolver and catalog manifest

- **ID**: ticket-017
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Close Atlas r6.49 `GAP-REG-RESOLVE-001` by adding
`operations/registry_resolver.py` (reusing `urn_binding.py` and `urp_io.py`),
`operations/dockuri.json` declaring 6 pure/read-only operations, and zero-skip
unit tests in `tests/test_registry_resolver.py`. Leaves `bundle.json`,
`dsl-manifest.json`, `policy.json`, `schemas/*`, and existing `operations/*.py`
untouched.

## Acceptance criteria

- [x] AC-01: `resolve_registry_manifests` and `resolve_registry_paths` validate DockURI manifests fail-closed with deterministic 3-URN refs, gap reporting, and `HOLD` non-authority invariants.
- [x] AC-02: `operations/dockuri.json` resolves cleanly through `resolve_registry_paths` with 6 unique callable operations and parameter-name parity.
- [x] AC-03: `make test`, `git diff --check`, and `./project/governance-check.sh` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
