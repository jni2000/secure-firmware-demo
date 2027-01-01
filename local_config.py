"""Strict local JSON configuration; only the Jenkins token is read by the demo."""
from __future__ import annotations
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
EXAMPLE = ROOT / "config.example.json"
SCHEMA = {
    "github": ("account","repository","branch","user","ssh_key_file","api_token_file","known_hosts_file"),
    "prism": ("api_base_url","identity","software_config_path","report_config_path","signature_encoding",
              "auth_mode","client_pkcs12_file","client_pkcs12_password_file","root_ca_file","sub_ca_files",
              "client_certificate_file","client_private_key_file"),
    "sodiacs": ("scan_api_base_url","publish_api_base_url","customer_api_base_url","api_key_header","vendor_api_key_file","customer_api_key_file"),
    "development": ("host_label","ip","ssh_port","ssh_user","ssh_key_file","known_hosts_file","ssh_auth"),
    "customer": ("host_label","ip","ssh_port","ssh_user","ssh_key_file","known_hosts_file","ssh_auth"),
    "terminal_gateway": ("enabled","browser_url","access_token_file"),
    "jenkins": ("enabled","api_url","browser_url","job","user","api_token_file","approver"),
    "release": ("reviewer_label","sign_scan_report"),
    "dashboard": ("allowed_hosts","allowed_origins")
}
SECRET_FIELDS={section: tuple(k for k in keys if k.endswith("_file")) for section,keys in SCHEMA.items()}

class ConfigError(ValueError): pass

LEGACY_SODIACS_FIELDS={"scan_api_base_url","publish_api_base_url","client_id","client_secret_file",
                       "scan_token_file","publish_token_file"}

def normalize_sodiacs(section):
    """Keep old simulation configs working; never implicitly reuse old credentials."""
    if isinstance(section,dict) and set(section)==LEGACY_SODIACS_FIELDS:
        return {"scan_api_base_url":section["scan_api_base_url"],
                "publish_api_base_url":section["publish_api_base_url"],
                "customer_api_base_url":section["scan_api_base_url"],
                "api_key_header":"X-API-KEY",
                "vendor_api_key_file":"secrets/sodiacs_vendor_api_key",
                "customer_api_key_file":"secrets/sodiacs_customer_api_key"}
    return section

LEGACY_PRISM_FIELDS={"api_base_url","client_id","client_secret_file","api_token_file"}

def normalize_prism(section):
    """Only migrate the old simulation-only OAuth placeholder; never copy credentials."""
    if isinstance(section,dict) and set(section)==LEGACY_PRISM_FIELDS:
        return {"api_base_url":section["api_base_url"],
                "identity":{"REPLACE_WITH_SYSTEM_ID_FIELD_FROM_YAML":"your-client-system-id",
                            "REPLACE_WITH_USER_ID_FIELD_FROM_YAML":"your-client-user-id",
                            "REPLACE_WITH_SITE_FIELD_FROM_YAML":"your-client-site"},
                "software_config_path":"/Platform/Project/Model/SoftwareConfig",
                "report_config_path":"/Platform/Project/Model/ReportConfig","signature_encoding":"hex",
                "auth_mode":"pkcs12","client_pkcs12_file":"secrets/prism-client.p12",
                "client_pkcs12_password_file":"secrets/prism-p12-password",
                "root_ca_file":"secrets/prism-root-ca.crt","sub_ca_files":["secrets/prism-sub-ca.crt"],
                "client_certificate_file":"","client_private_key_file":""}
    return section

def is_url(value, schemes):
    try:
        p=urlsplit(value)
        return (p.scheme in schemes and bool(p.hostname) and not p.username and not p.password
                and not p.query and not p.fragment and (p.port is None or 0 < p.port < 65536))
    except (ValueError, TypeError):
        return False

def text(value, field, allow_empty=False):
    if (not isinstance(value,str) or len(value)>1024 or any(ord(c)<32 for c in value)
        or (not allow_empty and not value.strip())):
        raise ConfigError(f"Invalid text field: {field}")

class Configuration:
    def __init__(self, path=None):
        self.path=Path(path or os.environ.get("FIRMWARE_CONFIG") or
                       (ROOT/"runtime/config.json" if (ROOT/"runtime/config.json").is_file() else EXAMPLE)).resolve()
        try:
            self.data=json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise ConfigError("Cannot read JSON configuration; run setup.sh and check runtime/config.json") from None
        d=self.data
        if not isinstance(d,dict) or set(d)!={"mode",*SCHEMA}:
            raise ConfigError("Config fields must match config.example.json")
        if d["mode"]!="simulation":
            raise ConfigError("Only simulation mode is supported; live vendor operations are not implemented")
        d["sodiacs"]=normalize_sodiacs(d["sodiacs"])
        d["prism"]=normalize_prism(d["prism"])
        # Existing manual-git configurations were key-only. Preserve their
        # behavior unless the operator explicitly selects password login.
        for role in ("development","customer"):
            if isinstance(d[role],dict):
                d[role].setdefault("ssh_auth","key")
        for section,fields in SCHEMA.items():
            if not isinstance(d[section],dict) or set(d[section])!=set(fields):
                raise ConfigError(f"Unexpected or missing fields in {section}; use the example")
            for key,value in d[section].items():
                field=f"{section}.{key}"
                if key in {"enabled","sign_scan_report"}:
                    if type(value) is not bool: raise ConfigError(f"Expected boolean: {field}")
                elif key=="ssh_port":
                    if type(value) is not int or not 1<=value<=65535: raise ConfigError(f"Invalid port: {field}")
                elif section=="prism" and key=="identity":
                    if not isinstance(value,dict) or len(value)!=3:
                        raise ConfigError("Expected three PRiSM identity fields")
                    for name,item in value.items():
                        text(name,field);text(item,field)
                    if len({name.casefold() for name in value})!=3 or any(name.casefold() in {"hash","hashalgo","configpath","signature"} for name in value):
                        raise ConfigError("Invalid PRiSM identity field name")
                elif section=="prism" and key=="sub_ca_files":
                    if not isinstance(value,list) or len(value)>32:
                        raise ConfigError("Expected PRiSM intermediate CA file list")
                    for item in value:
                        text(item,field)
                        self._secret_reference(section,key,item)
                elif key in {"allowed_hosts","allowed_origins"}:
                    if not isinstance(value,list) or not value: raise ConfigError(f"Expected nonempty list: {field}")
                    for item in value: text(item,field)
                else:
                    text(value,field,allow_empty=(key=="approver" or key.endswith("_file") or key in {"client_id","report_config_path"}))
                if key.endswith("_file") and value:
                    self.secret_path(section,key)
                if key.endswith("_url"):
                    schemes={"http","https"} if section in {"jenkins","terminal_gateway"} else {"https"}
                    if not is_url(value,schemes): raise ConfigError(f"Invalid URL: {field}; credentials/query/fragment prohibited")
        prism=d["prism"]
        if prism["auth_mode"] not in {"pkcs12","pem"} or prism["signature_encoding"]!="hex":
            raise ConfigError("PRiSM authentication must be pkcs12 or pem with hex signature encoding")
        if prism["auth_mode"]=="pkcs12":
            if not prism["client_pkcs12_file"] or not prism["root_ca_file"] or prism["client_certificate_file"] or prism["client_private_key_file"]:
                raise ConfigError("PRiSM PKCS#12 mode requires bundle/root paths, not PEM keys")
        elif not prism["client_certificate_file"] or not prism["client_private_key_file"] or prism["client_pkcs12_file"] or prism["client_pkcs12_password_file"] or prism["sub_ca_files"]:
            raise ConfigError("PRiSM PEM mode requires the existing certificate chain and key")
        sodiacs=d["sodiacs"]
        if sodiacs["api_key_header"]!="X-API-KEY":
            raise ConfigError("SODIACS API key header must be X-API-KEY")
        vendor=self.secret_path("sodiacs","vendor_api_key_file")
        customer=self.secret_path("sodiacs","customer_api_key_file")
        if vendor is None or customer is None or vendor.resolve()==customer.resolve():
            raise ConfigError("SODIACS vendor and customer require separate API key files")
        g=d["github"]
        if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}",g["account"]) or
            not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",g["repository"]) or
            g["repository"] in {".",".."}):
            raise ConfigError("GitHub account and repository must be separate valid names")
        branch=g["branch"]
        if (not re.fullmatch(r"[A-Za-z0-9_./-]{1,255}",branch) or branch.startswith("-")
            or ".." in branch or branch.endswith(".")
            or not all(part and not part.startswith(".") and not part.endswith(".lock")
                       for part in branch.split("/"))):
            raise ConfigError("Invalid Git branch name")
        if d["jenkins"]["job"] not in {"secure-firmware-manual-demo","secure-firmware-live-release"}:
            raise ConfigError("Select one of the two fixed demo Jenkins jobs")
        terminal_url=urlsplit(d["terminal_gateway"]["browser_url"])
        if terminal_url.scheme!="http" or terminal_url.hostname not in {"127.0.0.1","localhost"} or not terminal_url.port or terminal_url.path:
            raise ConfigError("Terminal gateway must be HTTP on 127.0.0.1 or localhost, with an explicit port")
        for role in ("development","customer"):
            if d[role]["ssh_auth"] not in {"password","key"}:
                raise ConfigError("SSH authentication must be password or key")
            if not re.fullmatch(r"[A-Za-z0-9_.-]+",d[role]["ssh_user"]) or d[role]["ssh_user"].startswith("-"):
                raise ConfigError("Invalid SSH user")
            if not re.fullmatch(r"[A-Za-z0-9.:-]+",d[role]["ip"]) or d[role]["ip"].startswith("-"):
                raise ConfigError("Invalid SSH host")
        if any(not re.fullmatch(r"[A-Za-z0-9.:-]+",h) for h in d["dashboard"]["allowed_hosts"]):
            raise ConfigError("Invalid dashboard host allowlist")
        for origin in d["dashboard"]["allowed_origins"]:
            if not is_url(origin,{"http","https"}) or urlsplit(origin).path:
                raise ConfigError("Dashboard allowed origins must contain only scheme, host and optional port")

    def secret_path(self, section, key):
        return self._secret_reference(section,key,self.data[section][key])

    def _secret_reference(self, section, key, reference):
        if not reference: return None
        ref=Path(reference)
        secret_dir=("jenkins-secrets" if section=="jenkins" else "terminal-secrets" if section in {"development","customer","terminal_gateway"} else "secrets")
        if ref.is_absolute() or not ref.parts or ref.parts[0]!=secret_dir or ".." in ref.parts:
            raise ConfigError(f"{section}.{key} must refer to a file under {secret_dir}/")
        parent=self.path.parent/secret_dir
        # Reject symlinks rather than silently reading another host file.
        if parent.is_symlink(): raise ConfigError("secrets directory must not be a symbolic link")
        p=self.path.parent/ref
        if any(x.is_symlink() for x in [p,*p.parents] if x==parent or parent in x.parents):
            raise ConfigError(f"Symlink not allowed for {section}.{key}")
        if not p.resolve().is_relative_to(parent.resolve()):
            raise ConfigError(f"Secret path outside secrets directory: {section}.{key}")
        return p

    def secret_present(self, section, key):
        p=self.secret_path(section,key)
        try:
            return bool(p and p.is_file() and not (p.stat().st_mode & 0o077) and p.stat().st_size>0
                        and os.access(p,os.R_OK))
        except OSError: return False

    def jenkins_token(self):
        if not self.secret_present("jenkins","api_token_file"):
            raise ConfigError("Jenkins API token file missing, unreadable or not mode 0600/0400")
        p=self.secret_path("jenkins","api_token_file")
        token=p.read_text(encoding="utf-8").strip()
        if not token or len(token)>4096 or any(ord(c)<33 or ord(c)>126 for c in token):
            raise ConfigError("Jenkins API token file is invalid")
        return token

    def public(self):
        d=self.data
        return {
            "mode":"simulation",
            "configuration_source": "example defaults" if self.path==EXAMPLE else "local JSON",
            "github": {k:d["github"][k] for k in ("account","repository","branch","user")},
            "prism": {"api_base_url":d["prism"]["api_base_url"],"auth_mode":d["prism"]["auth_mode"]},
            "sodiacs": {k:d["sodiacs"][k] for k in ("scan_api_base_url","publish_api_base_url","customer_api_base_url","api_key_header")},
            "development": {k:d["development"][k] for k in ("host_label","ip","ssh_port","ssh_user","ssh_auth")},
            "customer": {k:d["customer"][k] for k in ("host_label","ip","ssh_port","ssh_user","ssh_auth")},
            "terminal_gateway": {"enabled":d["terminal_gateway"]["enabled"],"browser_url":d["terminal_gateway"]["browser_url"]},
            "jenkins": {**{k:d["jenkins"][k] for k in ("enabled","browser_url","job","user","approver")},
                        "token_ready":self.secret_present("jenkins","api_token_file")},
            "release":d["release"],
            "credential_status": {section:{key.replace("_file",""):self.secret_present(section,key)
                                    for key in keys}
                                    for section,keys in SECRET_FIELDS.items() if keys},
        }

    def demo_defaults(self):
        d=self.data
        return {"repo":d["github"]["account"]+"/"+d["github"]["repository"],
                "branch":d["github"]["branch"],"host":d["development"]["host_label"],"ip":d["development"]["ip"],
                "scanBase":d["sodiacs"]["scan_api_base_url"],"signBase":d["prism"]["api_base_url"],
                "publishBase":d["sodiacs"]["publish_api_base_url"],"signReport":d["release"]["sign_scan_report"],
                "reviewer":d["release"]["reviewer_label"]}
