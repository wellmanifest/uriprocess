# Ticket 024: invocation-qualification-markdown

- **ID**: ticket-024
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Add `render_synthetic_invocation_qualification_markdown()` to standalone
`operations/resolver_parity_markdown.py`, register
`proc://wellmanifest-uriprocess/render-synthetic-invocation-qualification-markdown/v1`
as the 11th pure op in `operations/dockuri.json`, and update tests while keeping
every module strictly under 500 lines.

## Acceptance criteria

- [x] AC-01: All `uriprocess` tests (including `test_hardening.py` 500-line budget) pass with 11 operations.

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
