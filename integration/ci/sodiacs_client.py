"""SODIACS WebAPI client based on the supplied vendor/customer specifications.

No vendor credentials or signed CDN URLs are printed. No redirects are followed
automatically. Use separate vendor and downloader keys scoped to their roles.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

PART_SIZE = 33_554_432
MAX_JSON = 20 * 1024 * 1024
MAX_REPORT = 512 * 1024 * 1024
BLOCK = 1024 * 1024
SHA256 = re.compile(r"[0-9a-fA-F]{64}")
TENANT = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.sodiacs(?:-staging)?\.com")
STATES = {"Submitted", "Pending", "Preparing", "InProgress", "Finalizing", "Completed", "Canceled", "Failed"}

class APIError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def require(condition, message):
    if not condition:
        raise APIError(message)

def segment(value):
    require(isinstance(value, str) and 0 < len(value) <= 256 and
            value not in {".", ".."} and not any(ord(c) < 32 for c in value),
            "Invalid resource identifier")
    return quote(value, safe="")

def filename(value):
    require(isinstance(value, str) and 0 < len(value) <= 255 and
            value not in {".", ".."} and not any(c in value for c in "/\\") and
            not any(ord(c) < 32 or ord(c) == 127 for c in value), "Unsafe file name")
    return value

def digest_file(path):
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as stream:
        while chunk := stream.read(BLOCK):
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total

def digest_value(value):
    require(isinstance(value, str) and SHA256.fullmatch(value), "Invalid SHA-256 checksum")
    return value.lower()

def positive_int(value, name):
    require(type(value) is int and value > 0, "Invalid " + name)
    return value

def key_from_file(path):
    p = pathlib.Path(path).expanduser()
    require(p.is_file() and not p.is_symlink() and not (p.stat().st_mode & 0o077),
            "API key file must be a private regular file (0600 or 0400)")
    return p.read_text(encoding="utf-8").strip()

def key_from_env_or_file(env_name, file_name):
    if os.environ.get(env_name):
        return os.environ[env_name]
    if os.environ.get(file_name):
        return key_from_file(os.environ[file_name])
    raise APIError(f"Set {env_name} or {file_name}")

SODIACS_CONFIG_FIELDS={"scan_api_base_url","publish_api_base_url","customer_api_base_url",
                       "api_key_header","vendor_api_key_file","customer_api_key_file"}
ROLE_SETTINGS={
    "scan":("scan_api_base_url","vendor_api_key_file","SODIACS_SCAN_BASE",
            ("SODIACS_VENDOR_API_KEY","SODIACS_VENDOR_API_KEY_FILE"),
            ("SODIACS_SCAN_TOKEN","SODIACS_SCAN_KEY_FILE")),
    "publish":("publish_api_base_url","vendor_api_key_file","SODIACS_PUBLISH_BASE",
               ("SODIACS_VENDOR_API_KEY","SODIACS_VENDOR_API_KEY_FILE"),None),
    "customer":("customer_api_base_url","customer_api_key_file","SODIACS_CUSTOMER_BASE",
                ("SODIACS_CUSTOMER_API_KEY","SODIACS_CUSTOMER_API_KEY_FILE"),
                ("SODIACS_CUSTOMER_KEY","SODIACS_CUSTOMER_KEY_FILE"))
}

def configured_key_path(folder,value):
    require(isinstance(value,str) and bool(value) and not any(ord(c)<32 for c in value),"Invalid API key file reference")
    ref=pathlib.Path(value)
    require(not ref.is_absolute() and len(ref.parts)>=2 and ref.parts[0]=="secrets"
            and ".." not in ref.parts,"API key files must be relative paths under secrets/")
    p=folder/ref
    secret_dir=folder/"secrets"
    require(not any(q.is_symlink() for q in [p,*p.parents] if q==secret_dir or secret_dir in q.parents),
            "API key path must not contain symlinks")
    require(p.resolve().is_relative_to(secret_dir.resolve()),"API key file outside secrets directory")
    return p

def sodiacs_connection(role, base_override=None):
    """Select a role-specific base and key. Never load the other role's key contents.

    An explicitly selected private JSON takes precedence over environment
    credentials. CLI base overrides are refused in JSON mode to avoid sending
    a configured key to an accidentally overridden host.
    """
    require(role in ROLE_SETTINGS,"Unknown SODIACS connection role")
    url_field,key_field,base_env,canonical,legacy=ROLE_SETTINGS[role]
    config=os.environ.get("SODIACS_CONFIG_FILE")
    if config:
        require(base_override is None,"Do not combine --base with SODIACS_CONFIG_FILE")
        path=pathlib.Path(config).expanduser()
        try:
            require(path.is_file() and not path.is_symlink() and not(path.stat().st_mode & 0o077),
                    "SODIACS config must be a private regular file (0600 or 0400)")
            require(path.stat().st_size<=262144,"SODIACS config file too large")
            data=json.loads(path.read_text(encoding="utf-8"))
            require(isinstance(data,dict),"Invalid SODIACS config")
            section=data.get("sodiacs",data)
            require(isinstance(section,dict) and set(section)==SODIACS_CONFIG_FIELDS,
                    "Update the SODIACS configuration to the API key schema")
            require(section["api_key_header"]=="X-API-KEY","SODIACS API key header must be X-API-KEY")
            # Validate both references without reading the other role's key file.
            vendor=configured_key_path(path.parent,section["vendor_api_key_file"])
            customer=configured_key_path(path.parent,section["customer_api_key_file"])
            require(vendor.resolve()!=customer.resolve(),"Vendor and customer must use separate API key files")
            base=section[url_field]
            require(isinstance(base,str) and bool(base),"Missing SODIACS API base URL")
            return base,key_from_file(vendor if key_field=="vendor_api_key_file" else customer)
        except (OSError,ValueError) as exc:
            raise APIError("Cannot read SODIACS configuration or selected private key file") from None
    base=base_override or os.environ.get(base_env)
    require(bool(base),f"Set {base_env} or SODIACS_CONFIG_FILE")
    if any(os.environ.get(name) for name in canonical):
        return base,key_from_env_or_file(*canonical)
    if legacy and any(os.environ.get(name) for name in legacy):
        return base,key_from_env_or_file(*legacy)
    raise APIError(f"Set {canonical[0]}, {canonical[1]} or SODIACS_CONFIG_FILE")

def json_body(response):
    data = response.read(MAX_JSON + 1)
    require(len(data) <= MAX_JSON, "JSON response too large")
    try:
        return json.loads(data)
    except (ValueError, UnicodeError):
        raise APIError("Invalid JSON response") from None

def https_url(url):
    try:
        p = urlsplit(url)
        require(p.scheme == "https" and p.hostname and not p.username and not p.password
                and p.port in (None, 443) and not p.fragment, "Expected HTTPS URL on port 443")
        return p
    except ValueError:
        raise APIError("Invalid HTTPS URL") from None

def atomic_download(response, target, *, expected_digest=None, expected_size=None, max_size=MAX_REPORT):
    """Write to a temporary sibling, validate, then install without replacing a file."""
    target = pathlib.Path(target)
    require(target.parent.is_dir(), "Download output directory does not exist")
    require(not target.exists() and not target.is_symlink(), "Output already exists")
    h = hashlib.sha256()
    total = 0
    fd, tmp = tempfile.mkstemp(prefix=".sodiacs-", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            while chunk := response.read(BLOCK):
                total += len(chunk)
                require(total <= max_size, "Download exceeds size limit")
                stream.write(chunk)
                h.update(chunk)
        require(total > 0 or expected_size == 0, "Empty download")
        if expected_size is not None:
            require(total == expected_size, "Downloaded size mismatch")
        digest = h.hexdigest()
        if expected_digest is not None:
            require(digest == expected_digest, "Downloaded SHA-256 mismatch")
        # Hard-link is atomic and refuses overwriting an existing path.
        try:
            os.link(tmp, target)
        except FileExistsError:
            raise APIError("Output already exists") from None
        return {"fileName": target.name, "fileSizeBytes": total, "checksum": digest, "checksumAlgorithm": "SHA256"}
    finally:
        pathlib.Path(tmp).unlink(missing_ok=True)

class Sodiacs:
    def __init__(self, base, key, *, opener=None, timeout=60, trace=None):
        p = https_url(base)
        require(TENANT.fullmatch(p.hostname) and p.path.rstrip("/") == "/WebAPI"
                and not p.query, "Base must be https://VENDOR.sodiacs[-staging].com/WebAPI")
        require(isinstance(key, str) and 0 < len(key) <= 4096 and
                all(33 <= ord(c) <= 126 for c in key) and "," not in key,
                "Invalid SODIACS API key")
        self.base = base.rstrip("/")
        self.key = key
        self.opener = opener or build_opener(NoRedirect())
        self.timeout = timeout
        self.trace = trace or (lambda event: None)

    def _open(self, method, url, *, route, body=None, headers=None, expected=(200,), api=True):
        p = https_url(url)
        if api:
            require(p.hostname == urlsplit(self.base).hostname and
                    p.path.startswith("/WebAPI/"), "API request outside configured tenant")
        hdr = {"Accept": "application/json"} if api else {}
        if api:
            hdr["X-API-KEY"] = self.key
        hdr.update(headers or {})
        req = Request(url, data=body, method=method, headers=hdr)
        started = time.monotonic()
        try:
            response = self.opener.open(req, timeout=self.timeout)
        except HTTPError as exc:
            response = exc
        except (URLError, TimeoutError, OSError):
            self.trace({"method": method, "path": route, "status": "transport-error"})
            raise APIError(f"{method} {route}: transport failure") from None
        status = response.getcode()
        self.trace({"method": method, "path": route, "status": status,
                    "durationMs": round((time.monotonic() - started) * 1000)})
        if status not in expected:
            response.close()
            # Never echo response bodies, auth headers, redirect URLs or tokens.
            raise APIError(f"{method} {route}: HTTP {status}", status)
        return response

    def request(self, method, route, *, payload=None, raw=None, query=None, expected=(200,)):
        require(route.startswith("/") and not route.startswith("//") and
                "?" not in route and "#" not in route, "Invalid API resource path")
        url = self.base + route + (("?" + urlencode(query)) if query else "")
        require(payload is None or raw is None, "Ambiguous request body")
        headers = {}
        body = raw
        if payload is not None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif raw is not None:
            headers["Content-Type"] = "application/octet-stream"
        if body is not None:
            headers["Content-Length"] = str(len(body))
        elif method == "POST":
            body = b""
            headers["Content-Length"] = "0"
        with self._open(method, url, route=route, body=body, headers=headers, expected=expected) as response:
            status = response.getcode()
            return status, (None if status == 204 else json_body(response))

    def create_package(self, name, description):
        _, package = self.request("POST", "/SoftwarePackages",
                                  payload={"name": name, "description": description, "visibility": "Private"},
                                  expected=(201,))
        require(isinstance(package, dict) and package.get("visibility") == "Private", "Package is not private")
        segment(package.get("id"))
        return package

    @staticmethod
    def package_path(package_id):
        return "/SoftwarePackages/" + segment(package_id)

    @staticmethod
    def check_file(meta, name, size, digest):
        require(isinstance(meta, dict) and meta.get("fileName") == name and
                meta.get("fileSizeBytes") == size and meta.get("checksumAlgorithm") == "SHA256"
                and digest_value(meta.get("checksum")) == digest, "File metadata does not match uploaded bytes")
        segment(meta.get("id"))
        return meta

    def upload(self, package_id, path):
        path = pathlib.Path(path)
        name = filename(path.name)
        digest, size = digest_file(path)
        require(size > 0, "SODIACS does not accept zero-byte uploads")
        route = self.package_path(package_id) + "/uploads"
        status, result = self.request("POST", route, expected=(200, 201),
            payload={"fileName": name, "fileSizeBytes": size, "checksum": digest, "checksumAlgorithm": "SHA256"})
        if status == 200:
            return self.check_file(result, name, size, digest)
        require(isinstance(result, dict), "Invalid upload session")
        upload_id = result.get("id")
        session = route + "/" + segment(upload_id)
        try:
            parts = (size + PART_SIZE - 1) // PART_SIZE
            require(result.get("softwarePackageId") == package_id and result.get("fileName") == name
                    and result.get("fileSizeBytes") == size and result.get("partSizeBytes") == PART_SIZE
                    and result.get("totalParts") == parts, "Upload session does not match declared file")
            uploaded_digest = hashlib.sha256()
            with path.open("rb") as stream:
                for n in range(1, parts + 1):
                    expected_size = min(PART_SIZE, size - (n - 1) * PART_SIZE)
                    chunk = stream.read(expected_size)
                    require(len(chunk) == expected_size, "Local file changed during upload")
                    uploaded_digest.update(chunk)
                    _, part = self.request("PUT", session + f"/parts/{n}", raw=chunk)
                    require(isinstance(part, dict) and part.get("partNumber") == n
                            and part.get("sizeBytes") == expected_size, "Part acknowledgement mismatch")
                require(not stream.read(1) and uploaded_digest.hexdigest() == digest, "Local file changed during upload")
            _, meta = self.request("POST", session + "/complete", expected=(201,))
            return self.check_file(meta, name, size, digest)
        except Exception:
            # Best-effort cleanup of this explicitly created upload session only,
            # not the package or attached files. Never retry an ambiguous POST.
            try:
                self.request("DELETE", session, expected=(204,))
            except APIError:
                pass
            raise

    def start_scan(self, package_id, scan_type="ExtendedSoftwareScan", *, vulnerability=True, sbom=True, security=False):
        require(scan_type in {"BasicSoftwareScan", "ExtendedSoftwareScan", "LicenseScan", "CryptographicAssetScan"},
                "Unsupported scan type")
        payload = {"scanType": scan_type}
        if scan_type in {"BasicSoftwareScan", "ExtendedSoftwareScan"}:
            require(all(type(v) is bool for v in (vulnerability, sbom, security)), "Invalid scan options")
            require(vulnerability or sbom or security, "Choose at least one scan feature")
            require(scan_type != "BasicSoftwareScan" or not security, "Security scan requires ExtendedSoftwareScan")
            payload["options"] = {"vulnerabilityScan": vulnerability, "sbomScan": sbom}
            if scan_type == "ExtendedSoftwareScan":
                payload["options"]["securityScan"] = security
        _, result = self.request("POST", self.package_path(package_id) + "/scans", payload=payload, expected=(202,))
        require(isinstance(result, dict) and result.get("scanType") == scan_type
                and result.get("softwarePackageId") == package_id, "Scan response mismatch")
        segment(result.get("id"))
        return result

    def wait_scan(self, package_id, scan_id, *, seconds=1200, interval=5, sleep=time.sleep):
        route = self.package_path(package_id) + "/scans/" + segment(scan_id)
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            _, detail = self.request("GET", route)
            require(isinstance(detail, dict) and detail.get("id") == scan_id
                    and detail.get("softwarePackageId") == package_id, "Scan identity mismatch")
            state = detail.get("status")
            if not isinstance(state, str) or state not in STATES:
                # Report a short enum-like value only, not arbitrary response data.
                label = repr(state) if isinstance(state, str) and re.fullmatch(
                    r"[A-Za-z][A-Za-z0-9 _-]{0,39}", state) else "<missing or invalid>"
                raise APIError("Unknown scan status: " + label)
            self.trace({"event": "scan-status", "scanId": scan_id, "status": state})
            if state == "Completed":
                return detail
            if state in {"Canceled", "Failed"}:
                raise APIError("SODIACS scan " + state)
            sleep(min(interval, max(0, deadline - time.monotonic())))
        raise APIError("Scan polling deadline exceeded")

    def scan_summary(self, package_id, scan_id):
        _, summary = self.request("GET", self.package_path(package_id) + "/scans/" + segment(scan_id) + "/summary")
        require(isinstance(summary, dict) and summary.get("id") == scan_id
                and summary.get("status") == "Completed", "Scan summary is not completed or has wrong ID")
        return summary

    def download_scan(self, package_id, scan_id, artifact, fmt, target):
        formats = {"vulns": {"json", "csv", "pdf"}, "sbom": {"json", "pdf"},
                   "vex": {"json", "pdf"}, "yara": {"json", "csv", "pdf"},
                   "license": {"json", "csv", "pdf"}, "cbom": {"json", "pdf"}}
        require(artifact in formats and fmt in formats[artifact], "Unsupported scan artifact/format")
        route = self.package_path(package_id) + "/scans/" + segment(scan_id) + "/download"
        url = self.base + route + "?" + urlencode({"artifact": artifact, "format": fmt})
        with self._open("GET", url, route=route, headers={"Accept": "*/*"}) as response:
            return atomic_download(response, target)

    def download_customer(self, version_id, file_id, directory, *, cdn_hosts, accept_terms=False, max_size=20*1024**3):
        require(accept_terms is True, "Download requires explicit acceptance of applicable license and export-control agreements")
        route = "/ProductVersions/" + segment(version_id) + "/files/" + segment(file_id)
        _, meta = self.request("GET", route)
        require(isinstance(meta, dict) and meta.get("id") == file_id and meta.get("checksumAlgorithm") == "SHA256",
                "File metadata identity or checksum algorithm mismatch")
        name = filename(meta.get("fileName"))
        size = meta.get("fileSizeBytes")
        require(type(size) is int and 0 <= size <= max_size, "Invalid or excessive file size")
        digest = digest_value(meta.get("checksum"))
        target = pathlib.Path(directory) / name
        require(target.parent.is_dir() and not target.exists() and not target.is_symlink(),
                "Output directory missing or destination exists")
        route += "/content"
        with self._open("GET", self.base + route, route=route,
                        expected=(301, 302, 303, 307, 308)) as response:
            location = response.headers.get("Location")
            require(isinstance(location, str), "Missing CDN redirect URL")
            p = https_url(location)
            require(p.hostname in {h.lower() for h in cdn_hosts}, "CDN redirect host is not explicitly allowlisted")
        # Never attach the API key to the CDN. Do not print the signed URL or follow more redirects.
        with self._open("GET", location, route="/<CDN file content>", api=False, headers={"Accept": "*/*"}) as response:
            return atomic_download(response, target, expected_digest=digest, expected_size=size, max_size=size)
