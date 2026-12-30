#!/usr/bin/env python3
"""Scan the exact Git commit with SODIACS; fail closed before unsupported release operations."""
from __future__ import annotations
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
from sodiacs_client import APIError, Sodiacs, digest_file, digest_value, key_from_env_or_file, require

def env(name):
    value = os.environ.get(name)
    if not value:
        raise APIError(f"Missing required environment variable: {name}")
    return value

def binding():
    result = {"repository": env("REPOSITORY"), "branch": env("BRANCH"), "commit": env("COMMIT")}
    require(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", result["repository"]), "Invalid repository")
    require(re.fullmatch(r"[0-9a-f]{40}", result["commit"]), "Invalid commit SHA")
    require(subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() == result["commit"],
            "Git checkout does not match requested commit")
    return result

def trace(event):
    print("SODIACS_EVENT|" + json.dumps(event, separators=(",", ":")), flush=True)

def dump(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")

def scan():
    b = binding()
    base = env("SODIACS_SCAN_BASE")
    key = key_from_env_or_file("SODIACS_SCAN_TOKEN", "SODIACS_SCAN_KEY_FILE")
    # Explicit opt-in: do not transfer source merely because a key was configured.
    require(env("SODIACS_ENABLE_UPLOAD") == "yes", "Source upload requires explicit SODIACS_ENABLE_UPLOAD=yes")
    seconds = int(os.environ.get("SODIACS_SCAN_TIMEOUT", "1200"))
    require(1 <= seconds <= 1500, "Invalid scan timeout")
    fmt = os.environ.get("SODIACS_SOURCE_FORMAT", "zip")
    require(fmt == "zip", "Only ZIP source snapshots are currently supported")
    client = Sodiacs(base, key, trace=trace)
    evidence = pathlib.Path("evidence")
    evidence.mkdir(mode=0o700, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="sodiacs-snapshot-") as temp:
        archive = pathlib.Path(temp) / f"source-{b['commit']}.zip"
        # Git archive includes the committed tree (subject to Git export-ignore);
        # no .git, workspace-only files, environment variables or credentials.
        subprocess.run(["git", "archive", "--format=zip", "-o", str(archive), b["commit"]], check=True)
        checksum, size = digest_file(archive)
        package = client.create_package(f"{b['repository']}-{b['commit']}",
                                        f"Git {b['repository']} branch {b['branch']} commit {b['commit']}")
        package_id = package["id"]
        dump(evidence / "package.json", {"id": package_id, **b, "sourceChecksum": checksum, "sourceSizeBytes": size})
        uploaded = client.upload(package_id, archive)
        require(uploaded["checksum"].lower() == checksum and uploaded["fileSizeBytes"] == size, "Upload digest mismatch")
        scan_request = client.start_scan(package_id, "ExtendedSoftwareScan", vulnerability=True, sbom=True, security=False)
        scan_id = scan_request["id"]
        dump(evidence / "scan-submission.json", scan_request)
        detail = client.wait_scan(package_id, scan_id, seconds=seconds)
        require(detail.get("scanType") == "ExtendedSoftwareScan" and
                detail.get("vulnerabilityScanEnabled") is True and detail.get("sbomScanEnabled") is True,
                "Unexpected scan type/options")
        files = detail.get("files")
        require(isinstance(files, list) and len(files) == 1, "Scan file snapshot must contain exactly the uploaded archive")
        scanned = files[0]
        require(isinstance(scanned, dict) and scanned.get("fileName") == archive.name
                and scanned.get("fileSizeBytes") == size and digest_value(scanned.get("checksum")) == checksum,
                "Scan snapshot does not match exact uploaded commit archive")
        dump(evidence / "scan-detail.json", detail)
        summary = client.scan_summary(package_id, scan_id)
        require(summary.get("scanType") == "ExtendedSoftwareScan", "Unexpected scan summary type")
        counts = summary.get("vulnerabilityCounts")
        require(isinstance(counts, dict) and all(type(counts.get(k)) is int and counts[k] >= 0
                for k in ("critical", "high", "medium", "low", "unknown", "total")), "Missing/invalid vulnerability counts")
        dump(evidence / "scan-summary.json", summary)
        artifacts = []
        for artifact, format in (("vulns", "json"), ("vulns", "pdf"), ("sbom", "json"), ("vex", "json")):
            target = evidence / f"{artifact}.{format}"
            meta = client.download_scan(package_id, scan_id, artifact, format, target)
            artifacts.append(meta)
        # This is a local evidence index (not a vendor-signed report). Keep raw documents alongside it.
        dump(evidence / "scan-report.json", {**b, "status": "COMPLETED", "counts": counts,
                 "softwarePackageId": package_id, "scanId": scan_id,
                 "source": {"fileName": archive.name, "sha256": checksum, "sizeBytes": size},
                 "artifacts": artifacts})
    trace({"event": "scan-evidence-ready", "packageId": package_id, "scanId": scan_id})

def release():
    report = json.loads(pathlib.Path("evidence/scan-report.json").read_text())
    b = binding()
    require(all(report.get(k) == v for k, v in b.items()), "Report binding mismatch")
    require(report.get("status") == "COMPLETED" and
            all(type(report["counts"].get(k)) is int and report["counts"][k] == 0 for k in ("critical", "high")),
            "Scan policy failed")
    for artifact in report["artifacts"]:
        name = artifact["fileName"]
        require(name in {"vulns.json", "vulns.pdf", "sbom.json", "vex.json"}, "Unexpected artifact")
        digest, size = digest_file(pathlib.Path("evidence") / name)
        require(digest == digest_value(artifact["checksum"]) and size == artifact["fileSizeBytes"],
                "Scan artifact integrity mismatch")
    env("REVIEWER")
    # There is no PRiSM contract and the supplied SODIACS vendor API does not
    # define creation, attachment or publication of customer-visible versions.
    # Do not mistake private SoftwarePackages upload for customer publication.
    raise NotImplementedError("Live signing and publication blocked: PRiSM and product-version write contracts required")

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("scan", "release"):
        raise SystemExit("Usage: vendor_adapter.py scan|release")
    try:
        globals()[sys.argv[1]]()
    except (APIError, NotImplementedError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
