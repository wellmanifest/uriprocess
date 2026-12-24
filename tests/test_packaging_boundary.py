"""Read-only packaging/execution boundary conformance for DEV-004 (ticket-011)."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "operations"))

from conformance import (  # noqa: E402
    ConformanceError,
    check_packaging,
    validate_packaging_boundary,
)


class PackagingBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.artifact = b"# embedded hid executor artifact fixture\n"
        self.provenance = {
            "schema": "uriprocess.provenance/v1",
            "repository": "https://example.test/owner/embedded",
            "revision": "c" * 40,
            "files": [
                {
                    "source": "original/embedded.bin",
                    "destination": "embedded.bin",
                    "sha256": hashlib.sha256(self.artifact).hexdigest(),
                    "mode": 0o644,
                }
            ],
        }
        self.document = {
            "schema": "uriprocess.packaging-boundary/v1",
            "artifacts": [
                {
                    "path": "embedded.bin",
                    "sha256": hashlib.sha256(self.artifact).hexdigest(),
                    "license": "Apache-2.0",
                }
            ],
            "licenses": {
                "spdx_expression": "Apache-2.0",
                "files": ["LICENSE"],
            },
            "provenance": {
                "repository": self.provenance["repository"],
                "revision": self.provenance["revision"],
                "source_document": "provenance.json",
            },
            "execution": {
                "embedded_local_executor": "hid-onmykey",
                "cloud_orchestration_required": False,
                "external_task_owner": "wellmanifest/taskand",
                "external_tasks_only": True,
            },
            "grants": [
                {"id": "hid-exec", "capability": "embedded local execution", "verified": False}
            ],
            "receipts": [
                {
                    "id": "receipt-1",
                    "grant_id": "hid-exec",
                    "sha256": "d" * 64,
                    "verified": True,
                }
            ],
        }
        self.write("embedded.bin", self.artifact)
        self.write("LICENSE", b"Apache License 2.0\n")
        self.write("provenance.json", json.dumps(self.provenance).encode())
        self.write("packaging.json", json.dumps(self.document).encode())

    def write(self, name: str, value: bytes) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value)

    def rejected(self, code: str) -> None:
        with self.assertRaises(ConformanceError) as error:
            check_packaging(self.root)
        self.assertEqual(error.exception.code, code)

    def test_embedded_boundary_is_read_only_and_claims_no_execution_authority(self) -> None:
        before = {
            path: (path.read_bytes(), path.stat().st_mtime_ns)
            for path in self.root.rglob("*")
            if path.is_file()
        }
        first = check_packaging(self.root)
        second = check_packaging(self.root)
        after = {
            path: (path.read_bytes(), path.stat().st_mtime_ns)
            for path in self.root.rglob("*")
            if path.is_file()
        }
        self.assertEqual(first, second)
        self.assertEqual(before, after)
        self.assertEqual(first["status"], "passed")
        self.assertEqual(first["embedded_local_executor"], "hid-onmykey")
        self.assertIs(first["cloud_orchestration_required"], False)
        self.assertIs(first["grants_verified"], False)
        self.assertIs(first["receipts_verified"], True)
        self.assertIs(first["execution_authority"], False)

    def test_direct_document_validation_without_file_projection(self) -> None:
        result = validate_packaging_boundary(self.document)
        self.assertEqual(result["status"], "passed")
        self.assertIs(result["execution_authority"], False)

    def test_exact_artifact_sha_and_license_are_enforced(self) -> None:
        self.write("embedded.bin", self.artifact + b"tampered")
        self.rejected("URP-BOUNDARY-001")
        self.write("embedded.bin", self.artifact)
        self.document["artifacts"][0]["license"] = "GPL-3.0"
        self.write("packaging.json", json.dumps(self.document).encode())
        self.rejected("URP-BOUNDARY-001")

    def test_missing_license_file_is_rejected(self) -> None:
        (self.root / "LICENSE").unlink()
        self.rejected("URP-PATH-001")

    def test_provenance_revision_and_repository_must_match(self) -> None:
        self.document["provenance"]["revision"] = "e" * 40
        self.write("packaging.json", json.dumps(self.document).encode())
        self.rejected("URP-BOUNDARY-001")
        self.document["provenance"]["revision"] = self.provenance["revision"]
        self.document["provenance"]["repository"] = "https://example.test/other/repo"
        self.write("packaging.json", json.dumps(self.document).encode())
        self.rejected("URP-BOUNDARY-001")

    def test_cloud_orchestration_and_verified_grant_are_rejected(self) -> None:
        self.document["execution"]["cloud_orchestration_required"] = True
        self.write("packaging.json", json.dumps(self.document).encode())
        self.rejected("URP-SCHEMA-001")
        self.document["execution"]["cloud_orchestration_required"] = False
        self.document["grants"][0]["verified"] = True
        self.write("packaging.json", json.dumps(self.document).encode())
        self.rejected("URP-SCHEMA-001")

    def test_receipt_must_bind_an_existing_grant(self) -> None:
        self.document["receipts"][0]["grant_id"] = "unknown-grant"
        self.write("packaging.json", json.dumps(self.document).encode())
        self.rejected("URP-BOUNDARY-001")

    def test_unknown_boundary_schema_is_rejected(self) -> None:
        self.document["schema"] = "uriprocess.packaging-boundary/v2"
        self.write("packaging.json", json.dumps(self.document).encode())
        self.rejected("URP-SCHEMA-001")


if __name__ == "__main__":
    unittest.main()
