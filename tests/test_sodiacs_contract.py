"""Offline contract tests for the supplied SODIACS API documents."""
import hashlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit, parse_qs
from urllib.error import HTTPError

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integration/ci"))
from sodiacs_client import APIError, PART_SIZE, Sodiacs, digest_file
import vendor_adapter

BASE = "https://demo.sodiacs-staging.com/WebAPI"
KEY = "fake-offline-test-key"
CDN = "https://downloads.example.invalid/object?token=fake-signed-url"

class Response(io.BytesIO):
    def __init__(self, code, body=b"", headers=None):
        super().__init__(body if isinstance(body, bytes) else json.dumps(body).encode())
        self.code = code
        self.headers = headers or {}
    def getcode(self): return self.code

class ContractServer:
    """In-memory HTTP transport: real Request objects, no network or vendor operations."""
    def __init__(self):
        self.requests = []
        self.upload = None
        self.uploaded = {}
        self.scan_states = ["Pending", "Preparing", "InProgress", "Finalizing", "Completed"]
        self.dedup = False
        self.bad_part = False
        self.download_bytes = b"customer test artifact\n"
        self.download_digest = hashlib.sha256(self.download_bytes).hexdigest()
        self.fail_content = None
        self.redirect = CDN
        self.package_id = "package1"
        self.scan_id = "scan1"
    def open(self, req, timeout):
        u = urlsplit(req.full_url)
        path = u.path.removeprefix("/WebAPI")
        method = req.get_method()
        headers = {k.lower(): v for k,v in req.header_items()}
        data = req.data
        self.requests.append((method, path, headers, len(data or b"")))
        if u.hostname == "downloads.example.invalid":
            assert "x-api-key" not in headers and "authorization" not in headers
            return Response(200, self.download_bytes)
        assert u.hostname == "demo.sodiacs-staging.com"
        assert headers.get("x-api-key") == KEY and "authorization" not in headers
        if method == "POST" and path == "/SoftwarePackages":
            assert json.loads(data)["visibility"] == "Private"
            return Response(201, {"id": self.package_id, "visibility": "Private"})
        base = "/SoftwarePackages/" + self.package_id
        if method == "POST" and path == base + "/uploads":
            self.upload = json.loads(data)
            assert self.upload["checksumAlgorithm"] == "SHA256"
            if self.dedup:
                return Response(200, {"id": "file1", **self.upload})
            return Response(201, {"id": "upload1", "softwarePackageId": self.package_id,
                "fileName": self.upload["fileName"], "fileSizeBytes": self.upload["fileSizeBytes"],
                "partSizeBytes": PART_SIZE,
                "totalParts": (self.upload["fileSizeBytes"] + PART_SIZE - 1)//PART_SIZE})
        if method == "PUT" and path.startswith(base+"/uploads/upload1/parts/"):
            n = int(path.rsplit("/",1)[1])
            assert headers["content-type"] == "application/octet-stream"
            assert int(headers["content-length"]) == len(data)
            self.uploaded[n] = data
            return Response(200, {"partNumber": n, "sizeBytes": len(data)+(1 if self.bad_part else 0)})
        if method == "POST" and path == base + "/uploads/upload1/complete":
            assert data == b"" and headers.get("content-length") == "0"
            all_bytes = b"".join(self.uploaded[n] for n in sorted(self.uploaded))
            assert len(all_bytes) == self.upload["fileSizeBytes"]
            assert hashlib.sha256(all_bytes).hexdigest() == self.upload["checksum"]
            return Response(201, {"id": "file1", **self.upload})
        if method == "DELETE" and path == base + "/uploads/upload1":
            return Response(204)
        if method == "POST" and path == base + "/scans":
            payload = json.loads(data)
            assert payload == {"scanType": "ExtendedSoftwareScan", "options": {
                "vulnerabilityScan": True, "sbomScan": True, "securityScan": False}}
            return Response(202, {"id": self.scan_id, "softwarePackageId": self.package_id,
                                 "scanType": "ExtendedSoftwareScan", "status": "Pending"})
        if method == "GET" and path == base + "/scans/" + self.scan_id:
            status = self.scan_states.pop(0) if self.scan_states else "Completed"
            return Response(200, {"id": self.scan_id, "softwarePackageId": self.package_id,
                "scanType": "ExtendedSoftwareScan", "status": status, "files": [self.upload],
                "vulnerabilityScanEnabled": True, "sbomScanEnabled": True})
        if method == "GET" and path.endswith("/summary"):
            return Response(200, {"id": self.scan_id, "status": "Completed", "scanType": "ExtendedSoftwareScan",
                "vulnerabilityCounts": {"critical": 0, "high": 0, "medium": 1, "low": 0, "unknown": 0, "total": 1}})
        if method == "GET" and path.endswith("/download"):
            query = parse_qs(u.query)
            assert query["artifact"][0] in {"vulns","sbom","vex"}
            return Response(200, b"%PDF-1.7 fixture" if query["format"] == ["pdf"] else b'{"mock":true}')
        if method == "GET" and path == "/ProductVersions/pv1/files/f1":
            return Response(200, {"id": "f1", "fileName": "package.zip", "fileSizeBytes": len(self.download_bytes),
                "checksum": self.download_digest, "checksumAlgorithm": "SHA256"})
        if method == "GET" and path == "/ProductVersions/pv1/files/f1/content":
            if self.fail_content:
                return Response(self.fail_content, b"policy denied")
            raise HTTPError(req.full_url, 302, "redirect", {"Location": self.redirect}, io.BytesIO())
        raise AssertionError(f"Unexpected request: {method} {path}")

class ContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=ROOT/"tests")
        self.folder = pathlib.Path(self.temp.name)
        self.server = ContractServer()
        self.events = []
        self.c = Sodiacs(BASE, KEY, opener=self.server, trace=self.events.append)
    def tearDown(self):
        self.temp.cleanup()

    def test_two_parts_and_complete_length_zero(self):
        path = self.folder/"source.zip"
        with path.open("wb") as stream:
            stream.write(b"x"*PART_SIZE)
            stream.write(b"last!")
        m = self.c.upload("package1", path)
        self.assertEqual(m["checksum"], digest_file(path)[0])
        self.assertEqual([len(x) for x in self.server.uploaded.values()], [PART_SIZE, 5])

    def test_deduplicated_file_skips_parts(self):
        self.server.dedup = True
        p = self.folder/"example.zip"; p.write_bytes(b"x")
        self.c.upload("package1", p)
        self.assertFalse(self.server.uploaded)
        self.assertEqual(len(self.server.requests), 1)

    def test_bad_part_aborts_only_upload_session(self):
        self.server.bad_part = True
        p = self.folder/"example.zip"; p.write_bytes(b"x")
        with self.assertRaisesRegex(APIError, "acknowledgement"):
            self.c.upload("package1", p)
        self.assertEqual(self.server.requests[-1][:2], ("DELETE", "/SoftwarePackages/package1/uploads/upload1"))

    def test_scan_terminal_states(self):
        self.server.scan_states = ["Pending", "Preparing", "InProgress", "Finalizing", "Completed"]
        self.assertEqual(self.c.wait_scan("package1", "scan1", seconds=1, interval=0, sleep=lambda _: None)["status"], "Completed")
        for state in ("Failed", "Canceled", "Unrecognized"):
            self.server.scan_states = [state]
            with self.assertRaises(APIError):
                self.c.wait_scan("package1", "scan1", seconds=1, interval=0, sleep=lambda _: None)

    def test_customer_download_and_checksum(self):
        m = self.c.download_customer("pv1", "f1", self.folder, cdn_hosts=["downloads.example.invalid"], accept_terms=True)
        self.assertEqual((self.folder/"package.zip").read_bytes(), self.server.download_bytes)
        self.assertEqual(m["checksum"], self.server.download_digest)
        self.assertNotIn(KEY, str(self.events)); self.assertNotIn("fake-signed-url", str(self.events))
        with self.assertRaises(APIError):
            self.c.download_customer("pv1", "f1", self.folder, cdn_hosts=["downloads.example.invalid"], accept_terms=True)

    def test_customer_fail_closed_without_license_checksum_or_cdn_approval(self):
        with self.assertRaises(APIError):
            self.c.download_customer("pv1", "f1", self.folder, cdn_hosts=["downloads.example.invalid"])
        self.assertEqual(len(self.server.requests), 0)
        with self.assertRaisesRegex(APIError, "allowlisted"):
            self.c.download_customer("pv1", "f1", self.folder, cdn_hosts=["not-approved.example"], accept_terms=True)
        self.server.download_digest = "0"*64
        with self.assertRaisesRegex(APIError, "SHA-256 mismatch"):
            self.c.download_customer("pv1", "f1", self.folder, cdn_hosts=["downloads.example.invalid"], accept_terms=True)
        self.assertFalse((self.folder/"package.zip").exists())
        self.assertFalse(list(self.folder.glob(".sodiacs-*")))
        self.server.fail_content = 403
        with self.assertRaises(APIError) as ex:
            self.c.download_customer("pv1", "f1", self.folder, cdn_hosts=["downloads.example.invalid"], accept_terms=True)
        self.assertEqual(ex.exception.status, 403)

    def test_invalid_endpoint_or_key(self):
        for url in ("http://demo.sodiacs.com/WebAPI", "https://demo.sodiacs.com.evil.invalid/WebAPI",
                    "https://demo.sodiacs.com/WebAPI?token=x", "https://demo.sodiacs.com:8443/WebAPI"):
            with self.assertRaises(APIError):
                Sodiacs(url, KEY, opener=self.server)
        for key in ("", "a\nb", "x,y"):
            with self.assertRaises(APIError):
                Sodiacs(BASE, key, opener=self.server)

    def test_full_scan_pinned_git_archive_and_release_block(self):
        repo = self.folder/"repo"; repo.mkdir()
        command = lambda *args: subprocess.check_output(["git", "-C", str(repo), *args], text=True, stderr=subprocess.DEVNULL)
        command("init"); command("config", "user.name", "Test"); command("config", "user.email", "test@example.invalid")
        (repo/"code.txt").write_text("test committed code")
        command("add", "code.txt"); command("commit", "-m", "test")
        commit = command("rev-parse", "HEAD").strip()
        (repo/"local-secret.txt").write_text("uncommitted test secret")
        cwd = pathlib.Path.cwd()
        self.server.scan_states = ["Completed"]
        try:
            os.chdir(repo)
            env = {"REPOSITORY":"owner/repo", "BRANCH":"main", "COMMIT":commit, "SODIACS_SCAN_BASE":BASE,
                   "SODIACS_SCAN_TOKEN":KEY, "SODIACS_ENABLE_UPLOAD":"yes", "REVIEWER":"test-reviewer"}
            with patch.dict(os.environ,env), patch.object(vendor_adapter,"Sodiacs",return_value=self.c):
                with patch.dict(os.environ, {"SODIACS_ENABLE_UPLOAD":"no"}):
                    with self.assertRaises(APIError): vendor_adapter.scan()
                self.assertFalse(self.server.requests)
                vendor_adapter.scan()
                report = json.loads((repo/"evidence/scan-report.json").read_text())
                self.assertEqual(report["commit"], commit)
                self.assertEqual(report["status"], "COMPLETED")
                self.assertEqual(len(report["artifacts"]), 4)
                self.assertEqual(report["source"]["sha256"], self.server.upload["checksum"])
                import zipfile
                archive = io.BytesIO(b"".join(self.server.uploaded[n] for n in sorted(self.server.uploaded)))
                with zipfile.ZipFile(archive) as z:
                    self.assertIn("code.txt", z.namelist()); self.assertNotIn("local-secret.txt", z.namelist())
                with self.assertRaisesRegex(NotImplementedError, "publication blocked"):
                    vendor_adapter.release()
        finally:
            os.chdir(cwd)

if __name__ == "__main__":
    unittest.main(verbosity=2)
