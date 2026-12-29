# Ticket 025: process-graph-markdown

- **ID**: ticket-025
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add standalone `operations/process_profile_markdown.py` with
`render_process_contract_graph_markdown()` and register
`proc://wellmanifest-uriprocess/render-process-contract-graph-markdown/v1` as
the 12th pure op in `operations/dockuri.json`.

## Acceptance criteria

- [x] AC-01: All `uriprocess` tests (including `test_hardening.py` 500-line budget) pass with 12 operations.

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
