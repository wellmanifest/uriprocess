# Ticket 023: resolver-parity-markdown

- **ID**: ticket-023
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add standalone `operations/resolver_parity_markdown.py` with
`render_three_urn_parity_markdown(report)` (leaving
`operations/resolver_bridge.py` untouched under the 500-line budget) and
register `proc://wellmanifest-uriprocess/render-three-urn-parity-markdown/v1`
as the 10th pure op in `operations/dockuri.json`.

## Acceptance criteria

- [x] AC-01: Deterministic renderer verifies `parity_digest`, HOLD invariants, and secret/path/PAN patterns; `test_hardening.py`, `test_registry_resolver.py`, and `test_resolver_bridge.py` pass with 10 operations.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 40/100 |
| Complexity | M |
| Estimated effort | 40 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
