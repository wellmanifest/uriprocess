# URP-DATA-001: Malformed, duplicate-key or oversized input document

- **Severity**: ERROR
- **Declared in**: `policy.json` (`errors.URP-DATA-001`)
- **Emitted by**: `operations/urp_io.py` (`strict_json_loads`, `read_file`), `operations/uri_contract.py` (`parse_uri_payload`), `operations/conformance.py` (`uri`)

## Situation

A JSON/JSONL payload or packaged JSON artifact failed strict decoding, bounded-size
reading, or numeric/Unicode safety validation. Typical triggers include duplicate
object keys, `NaN`/`Infinity` non-finite floats, lone UTF-16 surrogates, invalid
UTF-8 bytes, empty JSONL payloads, or files exceeding the bounded read limit.

## Remediation

1. Inspect the JSON/JSONL document for duplicate keys, non-finite numbers (`NaN`,
   `Infinity`), or lone surrogate code points.
2. Verify UTF-8 encoding and confirm the input size stays within bounded limits.
3. Regenerate the package manifest or invocation envelope deterministically and
   re-run conformance (`make test`).

## Do not

- Do not relax `strict_json_loads` duplicate-key or non-finite-float rejection.
- Do not bypass bounded read limits.
