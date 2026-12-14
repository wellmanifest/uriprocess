# URP-SCHEMA-001: Input violates a supported package or provenance schema

- **Severity**: ERROR
- **Declared in**: `policy.json` (`errors.URP-SCHEMA-001`)
- **Emitted by**: `operations/conformance.py` (`validate_schema`, `check_package`)

## Situation

A package manifest or `provenance.json` failed JSON Schema validation against
`schemas/package.schema.json`, matched zero or multiple profiles, omitted
required `mode` metadata on `python-native-v1` / `rust-uri-v1`, or lacked a JSON
object root.

## Remediation

1. Validate `uriprocess.json` and `provenance.json` against
   `schemas/package.schema.json` and the active profile declared in `policy.json`.
2. Ensure exactly one supported profile (`poa-node-v1`, `python-native-v1`, or
   `rust-uri-v1`) matches the manifest, including `mode` entries where required.
3. Re-run `python3 operations/conformance.py --package /path/to/package` and `make test`.

## Do not

- Do not introduce undocumented profile fields without updating `schemas/package.schema.json`
  and `policy.json`.
