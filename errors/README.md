# Error Runbooks — wellmanifest/uriprocess

Diagnostic runbook catalog aligned with `wellmanifest/logs` for structured
`ConformanceError` codes declared in [policy.json](../policy.json) and emitted
by the conformance and invocation modules under `operations/`.

## Repository scope

Every structured error code defined in [policy.json](../policy.json) and emitted
by `operations/conformance.py`, `operations/urp_io.py`, or
`operations/uri_contract.py` has a dedicated runbook at `errors/{CODE}.md`.

## Error code catalog

| Code | Severity | Summary | Runbook |
| --- | --- | --- | --- |
| `URP-DATA-001` | ERROR | Malformed, duplicate-key, non-finite, surrogate, or oversized input document | [`URP-DATA-001.md`](./URP-DATA-001.md) |
| `URP-IDENTITY-001` | ERROR | URI or native/Rust package identity differs from its preserved contract | [`URP-IDENTITY-001.md`](./URP-IDENTITY-001.md) |
| `URP-INTEGRITY-001` | ERROR | Package file set, source SHA-256 digest, or executable mode differs | [`URP-INTEGRITY-001.md`](./URP-INTEGRITY-001.md) |
| `URP-PATH-001` | ERROR | Unsafe path, symlink, non-regular file, or inventory limit violated | [`URP-PATH-001.md`](./URP-PATH-001.md) |
| `URP-SCHEMA-001` | ERROR | Input violates a supported package or provenance schema | [`URP-SCHEMA-001.md`](./URP-SCHEMA-001.md) |
| `URP-TESTS-001` | ERROR | Required original tests are absent from provenance | [`URP-TESTS-001.md`](./URP-TESTS-001.md) |
