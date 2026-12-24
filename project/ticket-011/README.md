# ticket-011: Define packaging and execution boundary contract, schema, conformance checks, bundle digests, docs, and tests for DEV-004

- **ID**: ticket-011
- **Owner**: agent:coding-agent
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION

## Goal and scope

The uriprocess standard enforces and documents the packaging and execution boundary between reproducible URIprocess artifacts and external taskand execution, with read-only conformance validation, updated bundle digests, and boundary tests.

SESSION_EXECUTION_AUTHORIZATION: validated native ticket PLF-40560; Willman request 9c7d576e-1ae6-4757-84f4-68f7bf7dc812; protected publication only.

## Acceptance criteria

- [x] AC-01: policy.json and schemas/package.schema.json define the packaging and execution boundary for reproducible URIprocess artifacts, licenses, provenance, execution permissions, embedded local HID executor vs external taskand tasks, and separation of grants from verified receipts.
- [x] AC-02: operations/conformance.py validates exact artifact SHA, licenses, provenance, execution permissions, and grants/receipts separation read-only without executing processes or claiming execution authority.
- [x] AC-03: bundle.json digests are regenerated and verified against policy.json, schemas/package.schema.json, and operations/conformance.py.
- [x] AC-04: README.md documents the manufacturing/provenance vs execution boundary between wellmanifest/uriprocess and wellmanifest/taskand, including embedded local HID execution without cloud orchestration dependency.
- [x] AC-05: tests/test_packaging_boundary.py covers positive and negative conformance cases for packaging boundary validation, and all unit tests and governance checks pass.

## Evidence

- acceptedBaseSha: fa61de6128bdcb82d8e691fa2a5930e89358eeb5 (frozen main base).
- `python3 -B operations/bundle.py --check` -> `Standard bundle: verified`.
- `python3 -B -m unittest discover -s tests` -> 37 tests OK (8 packaging boundary cases).
- `git diff --check` -> clean; all changes inside intent.json allowlist.
- Runtime execution, taskand orchestration, Guard authority and publication authority remain unimplemented/ungranted by design (non-goals).
