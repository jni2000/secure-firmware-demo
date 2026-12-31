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
from sodiacs_client import APIError, Sodiacs, digest_file, digest_value, sodiacs_connection, require, segment
from prism_client import Prism, config_path, load_prism_settings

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

def prism_trace(event):
    print("PRISM_EVENT|" + json.dumps(event, separators=(",", ":")), flush=True)

def dump(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")

def scan_timeout():
    try:
        seconds = int(os.environ.get("SODIACS_SCAN_TIMEOUT", "1200"))
    except ValueError:
        raise APIError("Invalid scan timeout") from None
    require(1 <= seconds <= 1500, "Invalid scan timeout")
    return seconds

def scan():
    b = binding()
    base, key = sodiacs_connection("scan")
    # Explicit opt-in: do not transfer source merely because a key was configured.
    require(env("SODIACS_ENABLE_UPLOAD") == "yes", "Source upload requires explicit SODIACS_ENABLE_UPLOAD=yes")
    seconds = scan_timeout()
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
        dump(evidence / "upload-file.json", uploaded)
        scan_request = client.start_scan(package_id, "ExtendedSoftwareScan", vulnerability=True, sbom=True, security=False)
        scan_id = scan_request["id"]
        dump(evidence / "scan-submission.json", scan_request)
        collect_scan(client, b, evidence, package_id, scan_id, checksum, size,
                     uploaded, archive.name, seconds)

def collect_scan(client, b, evidence, package_id, scan_id, checksum, size,
                 uploaded, archive_name, seconds):
    detail = client.wait_scan(package_id, scan_id, seconds=seconds)
    require(detail.get("scanType") == "ExtendedSoftwareScan" and
            detail.get("vulnerabilityScanEnabled") is True and detail.get("sbomScanEnabled") is True,
            "Unexpected scan type/options")
    files = detail.get("files")
    require(isinstance(files, list) and len(files) == 1, "Scan file snapshot must contain exactly the uploaded archive")
    scanned = files[0]
    require(isinstance(scanned, dict) and scanned.get("fileName") == archive_name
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
    receipts = []
    for name in ("package.json","upload-file.json","scan-submission.json","scan-detail.json","scan-summary.json"):
        digest, length = digest_file(evidence / name)
        receipts.append({"fileName":name,"checksum":digest,"fileSizeBytes":length})
    # This is a local evidence index (not a vendor-signed report). Keep raw documents alongside it.
    dump(evidence / "scan-report.json", {**b, "status": "COMPLETED", "counts": counts,
             "softwarePackageId": package_id, "scanId": scan_id,
             "source": {"fileName": archive_name, "sha256": digest_value(scanned["checksum"]), "sizeBytes": size, "fileId": uploaded["id"]},
             "receipts": receipts, "artifacts": artifacts})
    trace({"event": "scan-evidence-ready", "packageId": package_id, "scanId": scan_id})

# Only the original three receipts are reused. All completed-scan evidence is
# retrieved afresh and must pass exactly the same checks as a new scan.
RESUME_RECEIPTS = ("package.json", "upload-file.json", "scan-submission.json")

def resume_scan():
    b = binding()
    seconds = scan_timeout()
    evidence = pathlib.Path("evidence")
    require(evidence.is_dir() and not evidence.is_symlink() and
            {p.name for p in evidence.iterdir()} == set(RESUME_RECEIPTS),
            "Resume requires exactly the three original upload/scan receipts")
    def receipt(name):
        p = read_evidence(name)
        require(p.stat().st_size <= 4 * 1024 * 1024, "Recovery receipt too large")
        try:
            data = json.loads(p.read_text())
        except (OSError, ValueError):
            raise APIError("Cannot read recovery receipt") from None
        require(isinstance(data, dict), "Invalid recovery receipt")
        return data
    package, uploaded, submission = (receipt(name) for name in RESUME_RECEIPTS)
    require(all(package.get(k) == v for k, v in b.items()), "Recovery commit binding mismatch")
    package_id, scan_id = package.get("id"), submission.get("id")
    segment(package_id)
    segment(scan_id)
    require(submission.get("softwarePackageId") == package_id and
            submission.get("scanType") == "ExtendedSoftwareScan" and
            submission.get("vulnerabilityScanEnabled") is True and
            submission.get("sbomScanEnabled") is True and
            submission.get("securityScanEnabled") is False,
            "Recovery scan identity/options mismatch")
    checksum = digest_value(package.get("sourceChecksum"))
    size = package.get("sourceSizeBytes")
    require(type(size) is int and size > 0, "Invalid original source size")
    archive_name = "source-" + b["commit"] + ".zip"
    Sodiacs.check_file(uploaded, archive_name, size, checksum)
    # Verify that the receipt actually describes the ZIP for this exact Git
    # revision. This ZIP is temporary and is never sent over the network.
    with tempfile.TemporaryDirectory(prefix="sodiacs-recovery-") as temp:
        archive = pathlib.Path(temp) / archive_name
        subprocess.run(["git", "archive", "--format=zip", "-o", str(archive), b["commit"]], check=True)
        require(digest_file(archive) == (checksum, size),
                "Recreated source ZIP differs from original upload; recovery refused")
    base, key = sodiacs_connection("scan")
    client = Sodiacs(base, key, trace=trace)
    trace({"event": "scan-resumed", "packageId": package_id, "scanId": scan_id})
    collect_scan(client, b, evidence, package_id, scan_id, checksum, size,
                 uploaded, archive_name, seconds)

REPORT_FILES = {"vulns.json","vulns.pdf","sbom.json","vex.json"}
RECEIPT_FILES = {"package.json","upload-file.json","scan-submission.json","scan-detail.json","scan-summary.json"}

def read_evidence(name):
    path=pathlib.Path("evidence") / name
    require(path.is_file() and not path.is_symlink() and not path.parent.is_symlink(), "Missing or unsafe evidence file")
    return path

def verified_file_list(entries, expected):
    require(isinstance(entries,list) and len(entries)==len(expected),"Incomplete evidence file list")
    require(all(isinstance(x,dict) for x in entries),"Invalid evidence file entry")
    require({x.get("fileName") for x in entries}==expected,"Unexpected or duplicate evidence file names")
    result={}
    for item in entries:
        name=item["fileName"]
        digest,size=digest_file(read_evidence(name))
        require(digest==digest_value(item.get("checksum")) and size==item.get("fileSizeBytes"),
                "Approved evidence integrity mismatch: "+name)
        result[name]=(digest,size)
    return result

def approved_inputs():
    b=binding()
    expected=digest_value(env("SCAN_REPORT_SHA256"))
    path=read_evidence("scan-report.json")
    require(digest_file(path)[0]==expected,"Scan index differs from the approved SHA-256")
    report=json.loads(path.read_text())
    require(all(report.get(k)==v for k,v in b.items()),"Report binding mismatch")
    require(report.get("status")=="COMPLETED" and
            all(type(report["counts"].get(k)) is int and report["counts"][k]==0 for k in ("critical","high")),
            "Scan policy failed")
    verified_file_list(report.get("receipts"),RECEIPT_FILES)
    reports=verified_file_list(report.get("artifacts"),REPORT_FILES)
    detail=json.loads(read_evidence("scan-detail.json").read_text())
    upload=json.loads(read_evidence("upload-file.json").read_text())
    package=json.loads(read_evidence("package.json").read_text())
    submission=json.loads(read_evidence("scan-submission.json").read_text())
    summary=json.loads(read_evidence("scan-summary.json").read_text())
    source=report["source"]
    require(all(package.get(k)==v for k,v in b.items()) and
            package.get("id")==report.get("softwarePackageId") and
            submission.get("id")==detail.get("id")==summary.get("id")==report.get("scanId") and
            submission.get("softwarePackageId")==detail.get("softwarePackageId")==report.get("softwarePackageId") and
            detail.get("status")==summary.get("status")=="Completed" and
            detail.get("scanType")==summary.get("scanType")=="ExtendedSoftwareScan" and
            detail.get("vulnerabilityScanEnabled") is True and detail.get("sbomScanEnabled") is True and
            summary.get("vulnerabilityCounts")==report.get("counts"),"SODIACS receipt identity/status mismatch")
    files=detail.get("files")
    require(isinstance(files,list) and len(files)==1,"Scan snapshot does not contain exactly one file")
    # Use the checksum returned by SODIACS in the completed scan snapshot,
    # not Git's commit SHA or a new archive. Cross-check against the upload receipt/index.
    scanned=files[0]
    digest=digest_value(scanned.get("checksum"))
    require(digest==digest_value(upload.get("checksum"))==digest_value(source.get("sha256"))==digest_value(package.get("sourceChecksum"))
            and upload.get("fileName")==scanned.get("fileName")==source.get("fileName")=="source-"+b["commit"]+".zip"
            and upload.get("fileSizeBytes")==scanned.get("fileSizeBytes")==source.get("sizeBytes")==package.get("sourceSizeBytes")
            and upload.get("checksumAlgorithm")=="SHA256" and upload.get("id")==source.get("fileId"),
            "Software checksum/size does not match SODIACS upload and scan receipts")
    return b,report,digest,reports,expected

def sign():
    # The live workflow is protected by the Jenkins approval and GitHub environment.
    # REVIEWER is an audit value, not an independent authorization control.
    require(env("PRISM_ENABLE_SIGNING")=="yes","Explicit PRiSM signing opt-in required")
    reviewer=env("REVIEWER")
    report_flag=env("SIGN_REPORT").lower()
    require(report_flag in {"true","false"},"SIGN_REPORT must be true or false")
    b,report,software_digest,reports,approved_digest=approved_inputs()
    settings=load_prism_settings()
    software_config=config_path(settings.get("software_config_path"))
    report_config=config_path(settings.get("report_config_path")) if report_flag=="true" else None
    client=Prism.from_environment(trace=prism_trace,settings=settings)
    items=[("software",report["source"]["fileName"],software_digest,software_config)]
    if report_config:
        items.extend(("report",name,reports[name][0],report_config) for name in sorted(reports))
    out=pathlib.Path("signing")
    out.mkdir(mode=0o700,exist_ok=False)
    receipts=[]
    # Persist each result independently. An incomplete run never writes the completion manifest.
    for kind,name,digest,config in items:
        signature=client.sign_hash(digest,config)
        sig_name=name+".sig"
        with (out/sig_name).open("xb") as stream:
            stream.write(signature)
        signature_digest,signature_size=digest_file(out/sig_name)
        receipt={"artifactType":kind,"fileName":name,"hashAlgorithm":"sha256","hash":digest,
                 "configPath":config,"signatureFile":sig_name,"responseSignatureEncoding":"hex","signatureFileEncoding":"binary",
                 "signatureSha256":signature_digest,"signatureSizeBytes":signature_size,
                 "verificationStatus":"UNVERIFIED"}
        dump(out/(name+".signing.json"),receipt)
        receipts.append(receipt)
        prism_trace({"event":"signature-received","artifact":name,"verificationStatus":"UNVERIFIED"})
    dump(out/"signatures.json",{**b,"softwarePackageId":report["softwarePackageId"],"scanId":report["scanId"],
         "approvedScanReportSha256":approved_digest,"reviewer":reviewer,
         "status":"SIGNED_UNVERIFIED","publicationStatus":"BLOCKED","signReports":report_flag=="true",
         "signatures":receipts})
    prism_trace({"event":"signatures-saved","count":len(receipts),"publicationStatus":"BLOCKED"})

def release():
    # Do not use an obsolete release command to sign or bypass publication gates.
    raise NotImplementedError("publication blocked: signature verification and SODIACS product-version write contracts required")

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("scan", "resume_scan", "sign", "release"):
        raise SystemExit("Usage: vendor_adapter.py scan|resume_scan|sign|release")
    try:
        globals()[sys.argv[1]]()
    except (APIError, NotImplementedError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
