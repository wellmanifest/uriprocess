# Ticket 007: Declare errors directory ownership in governance workstream

- **ID**: ticket-007
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-14

## Goal and scope

Add `"errors/**"` to `coordination.workstreams.governance.ownedPaths` in
`.governance/manifest.json` so a follow-up `governance` ticket can author the
`wellmanifest/logs` error catalog (`errors/README.md`) and `errors/URP-*.md`
runbooks without scope ownership rejection (`GOV-LOGS-MISSING`).

## Acceptance criteria

- [x] AC-01: `.governance/manifest.json` lists `"errors/**"` under `coordination.workstreams.governance.ownedPaths`.
- [x] AC-02: `./project/governance-check.sh --base origin/main` and `make test` pass.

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
