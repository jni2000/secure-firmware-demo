"""PRiSM signature-over-hash client; exact identity JSON names come from vendor YAML.

Assumes client-certificate HTTPS (confirm enrollment/transport with PRiSM).
Hex signatures are parsed and retained, NOT cryptographically verified here.
"""
from __future__ import annotations
import json
import os
import pathlib
import ssl
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, Request, build_opener
from sodiacs_client import APIError, NoRedirect, digest_value, require

MAX_RESPONSE = 4 * 1024 * 1024

def valid_string(value, max_length=1024):
    return isinstance(value, str) and 0 < len(value) <= max_length and bool(value.strip()) and not any(ord(c) < 32 or ord(c) == 127 for c in value)

def config_path(value):
    require(valid_string(value) and value.startswith("/") and len(value.split("/")) == 5
            and all(p.strip() and p not in (".", "..") for p in value.split("/")[1:]),
            "PRiSM ConfigPath must be /Platform/Project/Model/Config")
    return value

def identity_fields(value):
    require(isinstance(value, dict) and len(value) == 3, "Supply the three exact PRiSM identity JSON fields from the YAML")
    reserved = {"configpath", "hashalgo", "hash", "signature"}
    require(all(valid_string(k,128) and k.casefold() not in reserved and valid_string(v)
                for k,v in value.items()) and len({k.casefold() for k in value}) == 3,
            "Invalid or overlapping PRiSM identity fields")
    return dict(value)

def credential_file(path, *, private=False):
    require(valid_string(path,4096), "Missing PRiSM certificate/key path")
    p=pathlib.Path(path).expanduser()
    require(p.is_file() and not p.is_symlink(), "PRiSM credential file is missing or a symlink")
    if private:
        require(not (p.stat().st_mode & 0o077), "PRiSM private key file must be mode 0600 or 0400")
    return str(p)

def load_prism_settings():
    """Optional separate local JSON. Existing dashboard JSON remains simulation-only."""
    config_file=os.environ.get("PRISM_CONFIG_FILE")
    if not config_file:
        try:
            identity=json.loads(os.environ.get("PRISM_IDENTITY_JSON","null"))
        except ValueError:
            raise APIError("PRISM_IDENTITY_JSON must use the exact YAML fields") from None
        return {"api_base_url":os.environ.get("PRISM_BASE"),"identity":identity,
                "software_config_path":os.environ.get("PRISM_SOFTWARE_CONFIG_PATH"),
                "report_config_path":os.environ.get("PRISM_REPORT_CONFIG_PATH"),
                "signature_encoding":os.environ.get("PRISM_SIGNATURE_ENCODING"),
                "client_certificate_file":os.environ.get("PRISM_CLIENT_CERT_FILE"),
                "client_private_key_file":os.environ.get("PRISM_CLIENT_KEY_FILE"),
                "ca_file":os.environ.get("PRISM_CA_FILE")}
    path=pathlib.Path(config_file).expanduser()
    try:
        require(path.is_file() and not path.is_symlink() and not(path.stat().st_mode & 0o077),
                "PRiSM local config must be a private regular file (0600/0400)")
        require(path.stat().st_size<=65536,"PRiSM config file too large")
        settings=json.loads(path.read_text())
    except (OSError,ValueError):
        raise APIError("Cannot read PRiSM JSON config") from None
    expected={"api_base_url","identity","software_config_path","report_config_path","signature_encoding",
              "client_certificate_file","client_private_key_file","ca_file"}
    require(isinstance(settings,dict) and set(settings)==expected,"PRiSM config fields must match the example")
    for field in ("client_certificate_file","client_private_key_file","ca_file"):
        value=settings[field]
        if value:
            require(valid_string(value,4096),"Invalid credential file path")
            ref=pathlib.Path(value).expanduser()
            settings[field]=str(ref if ref.is_absolute() else path.parent/ref)
    return settings

class Prism:
    def __init__(self, base, identity, *, cert_file=None, key_file=None, ca_file=None,
                 key_password=None, encoding="hex", opener=None, trace=None):
        try:
            p = urlsplit(base)
            require(p.scheme == "https" and p.hostname and not p.username and not p.password
                    and not p.query and not p.fragment and (p.port is None or 0 < p.port < 65536)
                    and not p.path.rstrip("/").endswith("/v1"),
                    "Set PRISM_BASE to HTTPS base before /v1/signatureoverhash (no /v1 suffix)")
        except (ValueError, TypeError):
            raise APIError("Invalid PRiSM HTTPS base") from None
        self.url=base.rstrip("/")+"/v1/signatureoverhash"
        self.identity=identity_fields(identity)
        require(encoding=="hex", "Only confirmed hex signature encoding is supported")
        self.trace=trace or (lambda event: None)
        if opener is None:
            # Certificate CN/identity binding and the exact transport must be confirmed by vendor.
            cert=credential_file(cert_file)
            key=credential_file(key_file,private=True)
            ca=credential_file(ca_file) if ca_file else None
            try:
                ctx=ssl.create_default_context(cafile=ca)
                ctx.minimum_version=ssl.TLSVersion.TLSv1_2
                # An empty password avoids an interactive password prompt.
                ctx.load_cert_chain(cert,key,password=key_password or "")
            except (ssl.SSLError,OSError,ValueError):
                raise APIError("Unable to load PRiSM TLS certificate/key/CA; check enrollment and password") from None
            opener=build_opener(HTTPSHandler(context=ctx),NoRedirect())
        self.opener=opener

    @classmethod
    def from_environment(cls, trace=None, settings=None):
        settings=load_prism_settings() if settings is None else settings
        require(settings.get("signature_encoding")=="hex", "Confirm PRiSM signature encoding as hex")
        return cls(settings.get("api_base_url"),settings.get("identity"),
                   cert_file=settings.get("client_certificate_file"),
                   key_file=settings.get("client_private_key_file"),
                   ca_file=settings.get("ca_file"),
                   key_password=os.environ.get("PRISM_CLIENT_KEY_PASSWORD"),
                   trace=trace)

    def sign_hash(self, digest, path):
        digest=digest_value(digest)
        payload={**self.identity,"ConfigPath":config_path(path),"HashAlgo":"sha256","Hash":digest}
        body=json.dumps(payload,separators=(",",":")).encode("utf-8")
        req=Request(self.url,data=body,method="POST",headers={"Content-Type":"application/json","Accept":"application/json"})
        started=time.monotonic()
        try:
            response=self.opener.open(req,timeout=60)
        except HTTPError as exc:
            response=exc
        except (URLError,TimeoutError,OSError):
            self.trace({"method":"POST","path":"/v1/signatureoverhash","status":"transport-error"})
            raise APIError("PRiSM signing request transport failure; do not retry blindly") from None
        status=response.getcode()
        self.trace({"method":"POST","path":"/v1/signatureoverhash","status":status,
                    "durationMs":round((time.monotonic()-started)*1000)})
        with response:
            require(status==200, f"PRiSM signing HTTP {status}; no automatic retry")
            raw=response.read(MAX_RESPONSE+1)
        require(len(raw)<=MAX_RESPONSE,"PRiSM response too large")
        try:
            result=json.loads(raw)
        except (ValueError,UnicodeError):
            raise APIError("Invalid PRiSM JSON response") from None
        signature=result.get("Signature") if isinstance(result,dict) else None
        require(isinstance(signature,str) and len(signature)>0 and len(signature)%2==0
                and all(c in "0123456789abcdefABCDEF" for c in signature),
                "Missing or non-hex PRiSM Signature")
        return bytes.fromhex(signature)
