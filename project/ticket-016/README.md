# Ticket 016: Add read-only 3-URN and runtimeRef process contract profile verifier

- **ID**: ticket-016
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Add a pure stdlib, strictly additive, read-only `uriprocess.contract-profile/v1` verifier (`operations/process_profile.py`) and test suite (`tests/test_process_profile.py`) validating process URI, 3-URN refs (`inputs_urn`, `logic_urn`, `outputs_urn`), metadata-only `runtimeRef`, and directed process-graph continuity without modifying the closed `uriprocess.invocation/v1` schema or pinned `dsl-manifest.json` artifacts.

Boundaries: `metadata_only: true`, `executed: false`, `execution_allowed: false`, `acceptance_granted: false`, `production_gate: HOLD`, `0` new canonical Atlas IDs.

## Acceptance criteria

- [x] AC-01: Single contracts and directed graphs validate deterministically with documented `URP-*` error codes only.
- [x] AC-02: Closed `uriprocess.invocation/v1` schema and pinned manifest artifacts remain untouched (`bundle.py --check` passes).
- [x] AC-03: `make test`, 4-repo live read-only parity smoke, `wellman check`, and `./project/governance-check.sh` pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 52/100 |
| Complexity | M |
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
