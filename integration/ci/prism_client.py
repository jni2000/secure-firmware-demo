"""PRiSM signature-over-hash client; exact identity JSON names come from vendor YAML.

Supports HTTPS mutual TLS with PKCS#12/PFX or existing PEM credentials.
Hex signatures are parsed and retained, NOT cryptographically verified here.
"""
from __future__ import annotations
import json
import os
import pathlib
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, Request, build_opener
from sodiacs_client import APIError, NoRedirect, digest_value, require
from prism_tls import pkcs12_context, pem_context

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

PRISM_FIELDS={"api_base_url","identity","software_config_path","report_config_path","signature_encoding",
              "auth_mode","client_pkcs12_file","client_pkcs12_password_file","root_ca_file","sub_ca_files",
              "client_certificate_file","client_private_key_file"}
LEGACY_PEM_FIELDS={"api_base_url","identity","software_config_path","report_config_path","signature_encoding",
                   "client_certificate_file","client_private_key_file","ca_file"}
PATH_FIELDS=("client_pkcs12_file","client_pkcs12_password_file","root_ca_file","client_certificate_file","client_private_key_file")

def normalize_prism_settings(settings):
    if isinstance(settings,dict) and set(settings)==LEGACY_PEM_FIELDS:
        settings=dict(settings)
        settings.update(auth_mode="pem",client_pkcs12_file="",client_pkcs12_password_file="",
                        root_ca_file=settings.pop("ca_file"),sub_ca_files=[])
    return settings

def load_prism_settings():
    """Use a private standalone or runtime JSON; retain old PEM environment settings."""
    config_file=os.environ.get("PRISM_CONFIG_FILE")
    if not config_file:
        try:
            identity=json.loads(os.environ.get("PRISM_IDENTITY_JSON","null"))
            subs=json.loads(os.environ.get("PRISM_SUB_CA_FILES_JSON","[]"))
        except ValueError:
            raise APIError("PRISM_IDENTITY_JSON or PRISM_SUB_CA_FILES_JSON is invalid") from None
        settings={"api_base_url":os.environ.get("PRISM_BASE"),"identity":identity,
                  "software_config_path":os.environ.get("PRISM_SOFTWARE_CONFIG_PATH"),
                  "report_config_path":os.environ.get("PRISM_REPORT_CONFIG_PATH"),
                  "signature_encoding":os.environ.get("PRISM_SIGNATURE_ENCODING"),
                  "auth_mode":os.environ.get("PRISM_AUTH_MODE") or "pem",
                  "client_pkcs12_file":os.environ.get("PRISM_CLIENT_PKCS12_FILE") or "",
                  "client_pkcs12_password_file":os.environ.get("PRISM_CLIENT_PKCS12_PASSWORD_FILE") or "",
                  "root_ca_file":os.environ.get("PRISM_ROOT_CA_FILE") or os.environ.get("PRISM_CA_FILE") or "",
                  "sub_ca_files":subs,
                  "client_certificate_file":os.environ.get("PRISM_CLIENT_CERT_FILE") or "",
                  "client_private_key_file":os.environ.get("PRISM_CLIENT_KEY_FILE") or ""}
    else:
        path=pathlib.Path(config_file).expanduser()
        try:
            require(path.is_file() and not path.is_symlink() and not(path.stat().st_mode & 0o077),
                    "PRiSM local config must be a private regular file (0600/0400)")
            require(path.stat().st_size<=262144,"PRiSM config file too large")
            raw=json.loads(path.read_text())
        except (OSError,ValueError):
            raise APIError("Cannot read PRiSM JSON config") from None
        require(isinstance(raw,dict),"Invalid PRiSM JSON config")
        settings=normalize_prism_settings(raw.get("prism",raw))
        require(isinstance(settings,dict) and set(settings)==PRISM_FIELDS,"PRiSM config fields must match the updated example")
        def resolve(value):
            require(valid_string(value,4096),"Invalid credential file path")
            ref=pathlib.Path(value).expanduser()
            return str(ref if ref.is_absolute() else path.parent/ref)
        for field in PATH_FIELDS:
            value=settings[field]
            require(isinstance(value,str),"Invalid credential file path")
            if value:
                settings[field]=resolve(value)
        subs=settings["sub_ca_files"]
        require(isinstance(subs,list) and len(subs)<=32,"Invalid PRiSM sub-CA list")
        settings["sub_ca_files"]=[resolve(value) for value in subs]
    require(settings["auth_mode"] in {"pem","pkcs12"},"PRiSM auth_mode must be pem or pkcs12")
    require(isinstance(settings["sub_ca_files"],list) and len(settings["sub_ca_files"])<=32 and
            all(valid_string(p,4096) for p in settings["sub_ca_files"]),"Invalid PRiSM sub-CA list")
    return settings

class Prism:
    def __init__(self, base, identity, *, cert_file=None, key_file=None, ca_file=None,
                 key_password=None, encoding="hex", opener=None, trace=None,
                 auth_mode="pem", pkcs12_file=None, pkcs12_password_file=None,
                 pkcs12_password=None, root_ca_file=None, sub_ca_files=()):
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
        require(auth_mode in {"pem","pkcs12"},"Invalid PRiSM authentication mode")
        if opener is None:
            if auth_mode=="pkcs12":
                require(not cert_file and not key_file and not ca_file,"Do not mix PEM and PKCS#12 credentials")
                ctx=pkcs12_context(pkcs12_file,password_file=pkcs12_password_file,password=pkcs12_password,
                                   root_ca_file=root_ca_file,sub_ca_files=sub_ca_files)
            else:
                require(not pkcs12_file and not pkcs12_password_file and not sub_ca_files,
                        "PEM mode uses its existing certificate chain PEM, not PKCS#12 or separate sub-CA files")
                ctx=pem_context(cert_file,key_file,root_ca_file or ca_file,key_password)
            opener=build_opener(HTTPSHandler(context=ctx),NoRedirect())
        self.opener=opener

    @classmethod
    def from_environment(cls, trace=None, settings=None):
        settings=load_prism_settings() if settings is None else settings
        require(settings.get("signature_encoding")=="hex", "Confirm PRiSM signature encoding as hex")
        return cls(settings.get("api_base_url"),settings.get("identity"),
                   cert_file=settings.get("client_certificate_file"),
                   key_file=settings.get("client_private_key_file"),
                   auth_mode=settings.get("auth_mode","pem"),
                   pkcs12_file=settings.get("client_pkcs12_file"),
                   pkcs12_password_file=settings.get("client_pkcs12_password_file"),
                   pkcs12_password=os.environ.get("PRISM_PKCS12_PASSWORD"),
                   root_ca_file=settings.get("root_ca_file") or settings.get("ca_file"),
                   sub_ca_files=settings.get("sub_ca_files",[]),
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
