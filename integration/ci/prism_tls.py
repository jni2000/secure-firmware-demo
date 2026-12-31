"""Private PKCS#12/PFX TLS credential loading for PRiSM.

The service's client authentication is separate from verification of the
signatures PRiSM returns. No private key is exported unencrypted to disk.
"""
from __future__ import annotations
import os
import pathlib
import re
import secrets
import ssl
import tempfile

from sodiacs_client import APIError, require

MAX_CERT_FILE = 20 * 1024 * 1024

def credential_file(path, *, private=False):
    require(isinstance(path,str) and bool(path.strip()) and len(path)<=4096
            and not any(ord(c)<32 or ord(c)==127 for c in path), "Missing or invalid PRiSM credential path")
    p=pathlib.Path(path).expanduser()
    try:
        require(p.is_file() and not p.is_symlink(), "PRiSM credential file is missing or a symlink")
        info=p.stat()
        require(0<info.st_size<=MAX_CERT_FILE,"Invalid PRiSM credential file size")
        if private:
            require(not(info.st_mode & 0o077),"PRiSM private credential file must be mode 0600 or 0400")
    except OSError:
        raise APIError("Cannot access PRiSM credential file") from None
    return p

def p12_password(password_file=None, password=None):
    """Read one exact nonempty password, permitting a final LF/CRLF only."""
    if password_file:
        p=credential_file(password_file,private=True)
        try:
            with p.open("rb") as f:
                raw=f.read(4097)
        except OSError:
            raise APIError("Cannot read PRiSM PKCS#12 password file") from None
        if raw.endswith(b"\r\n"):
            raw=raw[:-2]
        elif raw.endswith(b"\n"):
            raw=raw[:-1]
    else:
        require(isinstance(password,str),"Set a PRiSM PKCS#12 password file or password secret")
        raw=password.encode("utf-8")
    require(0<len(raw)<=4096 and b"\x00" not in raw and b"\r" not in raw and b"\n" not in raw,
            "PRiSM PKCS#12 password must be a nonempty single line")
    return raw

def _write_private(path,data):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as stream:
        stream.write(data)

def _secure_context(cadata=None, cafile=None):
    ctx=ssl.create_default_context(cadata=cadata,cafile=cafile)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    # Explicit intermediates assist path building but must not be treated as
    # independent trust anchors. Only the configured root(s) anchor the path.
    partial=getattr(ssl,"VERIFY_X509_PARTIAL_CHAIN",0)
    if partial:
        ctx.verify_flags &= ~partial
    require(ctx.check_hostname and ctx.verify_mode==ssl.CERT_REQUIRED,"TLS verification must remain enabled")
    return ctx

def pkcs12_context(bundle_file, *, password_file=None, password=None, root_ca_file=None, sub_ca_files=()):
    try:
        from cryptography import x509
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.serialization import pkcs12
    except ImportError:
        raise APIError("PKCS#12 support requires python3-cryptography on the signing host") from None
    bundle=credential_file(bundle_file,private=True)
    root_path=credential_file(root_ca_file)
    require(isinstance(sub_ca_files,(list,tuple)) and len(sub_ca_files)<=32,"Invalid PRiSM sub-CA file list")
    subs=[credential_file(p) for p in sub_ca_files]
    secret=p12_password(password_file,password)
    def certs(path):
        raw=path.read_bytes()
        if b"-----BEGIN CERTIFICATE-----" in raw:
            blocks=re.findall(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",raw,re.DOTALL)
            require(bool(blocks),"No certificates in CA file")
            return [x509.load_pem_x509_certificate(block) for block in blocks]
        return [x509.load_der_x509_certificate(raw)]
    def is_ca(cert):
        try:
            if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                return False
            try:
                return cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
            except x509.ExtensionNotFound:
                return True
        except x509.ExtensionNotFound:
            return False
    def fingerprint(cert):
        return cert.fingerprint(hashes.SHA256())
    def unique(items):
        return list({fingerprint(c):c for c in items}.values())
    def pem(items):
        return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in items)
    try:
        roots=unique(certs(root_path))
        intermediates=unique([c for path in subs for c in certs(path)])
        require(bool(roots) and all(is_ca(c) and c.subject==c.issuer for c in roots),
                "Root CA file must contain root CA certificate(s)")
        require(all(is_ca(c) and c.subject!=c.issuer for c in intermediates),
                "Sub-CA file must contain intermediate CA certificate(s), not leaves or roots")
        key,leaf,extra=pkcs12.load_key_and_certificates(bundle.read_bytes(),secret)
        require(key is not None and leaf is not None,"PKCS#12 must contain the client certificate and private key")
        require(not is_ca(leaf),"PKCS#12 client certificate must not be a CA")
        # Use only explicit externally supplied roots/sub-CAs for server
        # verification. PKCS#12 additional certificates are client chain only.
        ctx=_secure_context(cadata=pem(roots+intermediates).decode("ascii"))
        root_fps={fingerprint(c) for c in roots}
        candidates=unique([c for c in (extra or [])+intermediates+roots if is_ca(c)])
        seen={fingerprint(leaf)}
        chain=[leaf]
        current=leaf
        for _ in range(len(candidates)+1):
            if current.issuer==current.subject or any(r.subject==current.issuer for r in roots):
                break
            issuers=[c for c in candidates if c.subject==current.issuer and fingerprint(c) not in seen]
            if not issuers:
                # Server may already hold the issuer; TLS must validate it.
                break
            if len(issuers)>1:
                try:
                    aki=current.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
                except x509.ExtensionNotFound:
                    aki=None
                if aki is not None:
                    matches=[]
                    for candidate in issuers:
                        try:
                            if candidate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest==aki:
                                matches.append(candidate)
                        except x509.ExtensionNotFound:
                            pass
                    if matches:
                        issuers=matches
            require(len(issuers)==1,"Ambiguous PRiSM client certificate chain")
            issuer=issuers[0]
            if issuer.subject==issuer.issuer or fingerprint(issuer) in root_fps:
                break # TLS peers already have trust anchors.
            seen.add(fingerprint(issuer))
            chain.append(issuer)
            current=issuer
        # Python SSLContext accepts PEM only. Serialize an independently
        # encrypted temporary key, load it into SSL, and immediately remove
        # both files. The original PKCS#12 stays untouched.
        ephemeral=secrets.token_urlsafe(32).encode("ascii")
        encrypted=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                    serialization.BestAvailableEncryption(ephemeral))
        with tempfile.TemporaryDirectory(prefix="prism-tls-") as folder:
            temp=pathlib.Path(folder)
            _write_private(temp/"chain.pem",pem(chain))
            _write_private(temp/"key.pem",encrypted)
            ctx.load_cert_chain(str(temp/"chain.pem"),str(temp/"key.pem"),password=ephemeral)
        return ctx
    except (ValueError,TypeError,UnsupportedAlgorithm,ssl.SSLError,OSError):
        raise APIError("Unable to load PRiSM PKCS#12/TLS chain; check bundle, password, root and sub-CA certificates") from None

def pem_context(cert_file,key_file,ca_file=None,key_password=None):
    """Backward-compatible PEM transport; existing cert file may include its chain."""
    cert=credential_file(cert_file)
    key=credential_file(key_file,private=True)
    ca=credential_file(ca_file) if ca_file else None
    try:
        ctx=_secure_context(cafile=str(ca) if ca else None)
        ctx.load_cert_chain(str(cert),str(key),password=key_password or "")
        return ctx
    except (ssl.SSLError,OSError,ValueError):
        raise APIError("Unable to load PRiSM PEM TLS certificate/key/CA; check enrollment and password") from None
