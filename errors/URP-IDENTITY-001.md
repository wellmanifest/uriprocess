# URP-IDENTITY-001: URI or native package identity differs from its preserved contract

- **Severity**: ERROR
- **Declared in**: `policy.json` (`errors.URP-IDENTITY-001`)
- **Emitted by**: `operations/urp_io.py` (`check_uri`), `operations/uri_contract.py` (`validate_uri_invocation`), `operations/conformance.py` (`validate_uri`, `validate_poa`, `validate_native`, `validate_rust_uri`, `scan_uri_links`, `uri`)

## Situation

A package manifest, polyglot invocation link, or `uri()` call failed identity
checks. Typical triggers include empty/missing URIs, embedded credentials,
forbidden control characters or dot segments, unknown/unregistered target URIs, or
drift in native/Rust metadata (`entry_points`, `dependencies`, routes, Cargo
`crate`/`cdylib`/`ffi_symbol`).

## Remediation

1. Verify the target URI matches `<scheme>://<authority>/<path>[?query]` without
   credentials, control characters, quotes, or dot segments.
2. Confirm native or Rust package manifests preserve the declared upstream
   distribution, crate identity, entry points, `cdylib`/`ffi_symbol`, and routes.
3. Register any new URI process route before invoking `uri()` in-process and re-run
   `make test`.

## Do not

- Do not reuse another owner's URI identity or strip native contract metadata.
