# Ticket 008: Add errors catalog and URP runbooks for wellmanifest/logs

- **ID**: ticket-008
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-14

## Goal and scope

Add the `wellmanifest/logs` error catalog (`errors/README.md`) and per-code
runbooks (`errors/URP-*.md`) covering all structured `ConformanceError` codes
declared in `policy.json` and emitted in `operations/` (`URP-DATA-001`,
`URP-IDENTITY-001`, `URP-INTEGRITY-001`, `URP-PATH-001`, `URP-SCHEMA-001`,
`URP-TESTS-001`), clearing `GOV-LOGS-MISSING` in `wellman check`.

## Acceptance criteria

- [x] AC-01: `errors/README.md` indexes every `URP-*` error code from `policy.json` and links to its `errors/{CODE}.md` runbook.
- [x] AC-02: `wellman check` reports `0` errors in the candidate worktree (`GOV-LOGS-MISSING` cleared).
- [x] AC-03: `make test` and `./project/governance-check.sh --base origin/main` pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 44 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
