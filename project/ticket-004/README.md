# Ticket 004: Adopt wellmanifest/new-project 0.20.168 terminal lease settlement

- **ID**: ticket-004
- **Owner**: agent:gemini
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-11-29

## Goal and scope

Adopt the published immutable `wellmanifest/new-project` `0.20.168` governance package (`b7d2de9ad8d1e993262d99cd92d89dfede23a116`) including `terminal_lease_release.py` controller settlement support.

## Acceptance criteria

- [x] AC-01: Immutable `0.20.168` governance package applied via `create_adoption_lock.py --upgrade` and verified with `./project/governance-check.sh` (`wellman check`).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 72/100 |
| Complexity | L |
| Estimated effort | 177 min |
| Planning budget | 120 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
