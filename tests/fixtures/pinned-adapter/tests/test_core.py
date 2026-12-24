"""Synthetic fixture test marker; conformance verifies presence without execution."""
def test_never_executed_during_conformance() -> None:
    raise AssertionError("conformance must never execute fixture tests")
