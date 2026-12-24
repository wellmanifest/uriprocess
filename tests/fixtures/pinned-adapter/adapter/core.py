"""Synthetic read-only adapter fixture; conformance checks must never execute this file."""
def bindings() -> dict[str, str]:
    raise AssertionError("conformance must never execute adapter code")
