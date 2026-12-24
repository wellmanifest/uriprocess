# Ticket 009: Migrate schema host to wellmanifest.com

- **ID**: ticket-009
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-17

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION covers the fleet schema host migration. This ticket contains the host-only substitutions in the owning workstream.

The owner approved the takeover from the stopped `agent:codex` session on 2026-12-24.
The takeover adds the missing digest refresh in `dsl-manifest.json` and `bundle.json`.

## Acceptance criteria

- [x] AC-01: The scoped substitutions apply cleanly and the edited JSON parses.
- [x] AC-02: `make test` passes and `dsl_check.py validate` accepts the manifest.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 60/100 |
| Complexity | L |
| Estimated effort | 62 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
