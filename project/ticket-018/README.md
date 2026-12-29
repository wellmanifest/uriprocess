# Ticket 018: Add 3-URN resolver parity bridge and synthetic invocation qualifier (Atlas r6.52 P3)

- **ID**: ticket-018
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

Implement Atlas r6.52 P3 in `wellmanifest/uriprocess`:
- Add `operations/resolver_bridge.py` (pure stdlib, <450 lines) bridging
  `operations.registry_resolver` outputs to `wellmanifest.registry/operation-binding/v1alpha1`,
  comparing both 3-URN resolver validations (`compare_three_urn_resolvers`), and
  providing bounded synthetic invocation qualification (`qualify_synthetic_invocations`)
  that explicitly distinguishes `callable_only_not_invoked` from `synthetic_invoked_pass`,
  `synthetic_invoked_error`, and `blocked_unsafe_effect`.
- Register all 3 new pure/read-only operations in `operations/dockuri.json` (`6 -> 9`).
- Verify with zero-skip tests in `tests/test_resolver_bridge.py` invoking all 9
  catalog operations synthetically.

## Acceptance criteria

- [x] AC-01: `operations/resolver_bridge.py` stays under 450 lines and satisfies `bundle.py --check` + `test_hardening.py`.
- [x] AC-02: `operations/dockuri.json` declares 9 closed pure/read-only operations with `grants_execution_authority: false`.
- [x] AC-03: `tests/test_resolver_bridge.py` verifies parity, fail-closed guards, and 9/9 synthetic invocations.
- [x] AC-04: `ruff check`, `make test`, and `./project/governance-check.sh` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
