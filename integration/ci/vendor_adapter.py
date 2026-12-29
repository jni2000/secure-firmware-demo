#!/usr/bin/env python3
"""Illustrative vendor contract adapter. Replace schemas/endpoints with official vendor contracts.
Production signing, verification and publication intentionally fail closed until implemented.
"""
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

def env(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("Unexpected redirect; validate download hosts explicitly")

def origin(url):
    p = urllib.parse.urlsplit(url)
    if p.scheme != "https" or not p.hostname or p.username or p.password:
        raise RuntimeError("Expected HTTPS endpoint without embedded credentials")
    return (p.scheme, p.hostname, p.port or 443)

def request(base, token, method, path, payload=None):
    url = base.rstrip("/") + path if path.startswith("/") else path
    if origin(base) != origin(url):
        raise RuntimeError("Download origin not allowlisted")
    body = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=body, method=method, headers={
        "Authorization": "Bearer " + token, "Accept": "application/json", "Content-Type": "application/json"})
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=25) as response:
        data = response.read(10_000_001)
        if len(data) > 10_000_000:
            raise RuntimeError("Response too large")
        return json.loads(data)

def scan():
    base, token = env("SODIACS_SCAN_BASE"), env("SODIACS_SCAN_TOKEN")
    binding = {"repository": env("REPOSITORY"), "branch": env("BRANCH"), "commit": env("COMMIT")}
    # Placeholder API body: inspect supported scan source/authentication with vendor.
    result = request(base, token, "POST", "/scans", binding)
    scan_id = urllib.parse.quote(str(result["scan_id"]), safe="")
    deadline = time.monotonic() + 20 * 60
    failures = 0
    while time.monotonic() < deadline:
        try:
            status = request(base, token, "GET", "/scans/" + scan_id)
            failures = 0
        except (urllib.error.URLError, TimeoutError):
            failures += 1
            if failures >= 3:
                raise
            time.sleep(10 * failures)
            continue
        if status["status"] == "COMPLETED":
            report = request(base, token, "GET", status["download_url"])
            if any(report.get(k) != v for k, v in binding.items()):
                raise RuntimeError("Report does not match repository, branch and commit")
            if report.get("status") != "COMPLETED":
                raise RuntimeError("Invalid report state")
            pathlib.Path("evidence").mkdir(exist_ok=True)
            pathlib.Path("evidence/scan-report.json").write_text(json.dumps(report, indent=2))
            return
        if status["status"] not in {"QUEUED", "RUNNING"}:
            raise RuntimeError("Scan failed or unexpected status")
        time.sleep(5)
    raise TimeoutError("Scan deadline exceeded")

def release():
    report = json.loads(pathlib.Path("evidence/scan-report.json").read_text())
    binding = {"repository": env("REPOSITORY"), "branch": env("BRANCH"), "commit": env("COMMIT")}
    if any(report.get(k) != v for k, v in binding.items()):
        raise RuntimeError("Report binding mismatch")
    if report.get("status") != "COMPLETED" or any(report["counts"][s] != 0 for s in ("critical", "high")):
        raise RuntimeError("Scan policy failed")
    if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != binding["commit"]:
        raise RuntimeError("Checkout mismatch")
    env("REVIEWER")  # audit display only: identity must be independently enforced by protected controls
    pathlib.Path("release").mkdir(exist_ok=True)
    pathlib.Path("release/scan-report.json").write_text(json.dumps(report, indent=2))
    # REQUIRED: build reproducible firmware; compute digests; call actual PRiSM API using scoped secrets;
    # retrieve and cryptographically verify signatures against trusted keys and exact artifact digests;
    # optionally sign the report; bind approval identity and scan report hash in an evidence manifest;
    # then upload verified binary/signatures/manifest using the actual SODIACS API and verify the receipt.
    # Nothing is published until these contracts and verification logic are implemented.
    raise NotImplementedError("Configure vendor signing, verification, and publication contracts before enabling live release")

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("scan", "release"):
        raise SystemExit("Usage: vendor_adapter.py scan|release")
    globals()[sys.argv[1]]()
