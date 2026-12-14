# URP-TESTS-001: Required original tests are absent from provenance

- **Severity**: ERROR
- **Declared in**: `policy.json` (`errors.URP-TESTS-001`)
- **Emitted by**: `operations/conformance.py` (`validate_poa`, `validate_native`, `validate_rust_uri`)

## Situation

One or more preserved upstream test paths expected for the package (`tests/**` or
declared source test records) are absent from `provenance.json` or the packaged
source inventory.

## Remediation

1. Restore the complete upstream test files for the selected source commit into the
   package and record them in `provenance.json`.
2. Re-run `python3 operations/conformance.py --package /path/to/package` and `make test`.

## Do not

- Do not drop original upstream tests when regenerating `provenance.json`.
