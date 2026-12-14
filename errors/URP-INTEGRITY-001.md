# URP-INTEGRITY-001: Package file set, source digest or executable mode differs

- **Severity**: ERROR
- **Declared in**: `policy.json` (`errors.URP-INTEGRITY-001`)
- **Emitted by**: `operations/conformance.py` (`validate_poa`, `validate_native`, `validate_rust_uri`, `check_package`)

## Situation

A packaged file's SHA-256 digest or POSIX permission mode differs from
`provenance.json`, `bin.mjs` lacks mode `0o755`, generated and copied file sets
overlap, or unexpected/missing files appear in the package directory.

## Remediation

1. Compare the packaged file inventory, SHA-256 digests, and POSIX modes against
   `provenance.json` and the profile's `generated_files`.
2. Restore exact upstream file bytes and executable permissions (e.g. `0o755` for
   `bin.mjs`) or rebuild the package from a verified commit.
3. Re-run `python3 operations/conformance.py --package /path/to/package` and `make test`.

## Do not

- Do not hand-edit hashes in `provenance.json` to mask unverified byte changes.
