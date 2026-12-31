"""Offline PFX configuration, certificate-chain, and real mutual TLS checks."""
import json
import os
import pathlib
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import HTTPServer, BaseHTTPRequestHandler
from unittest.mock import patch

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/"integration/ci")]
from local_config import Configuration, ConfigError
from migrate_prism_config import migrate
from prism_client import Prism,load_prism_settings
from prism_tls import pkcs12_context
from sodiacs_client import APIError
from test_prism_contract import IDENTITY, SOFTWARE

try:
    from cryptography.hazmat.primitives.serialization import pkcs12
    HAVE_PKCS12=True
except ImportError:
    HAVE_PKCS12=False

class ConfigTests(unittest.TestCase):
    def test_runtime_config_and_lossless_migration(self):
        with tempfile.TemporaryDirectory(dir=ROOT/"tests") as folder:
            path=pathlib.Path(folder)/"config.json"
            data=json.loads((ROOT/"config.example.json").read_text())
            template=data["prism"]
            data["prism"]={"api_base_url":"https://prism.example.invalid/api/v1",
                           "client_id":"old-id","client_secret_file":"secrets/old-secret","api_token_file":"secrets/old-token"}
            original=json.dumps(data).encode()
            path.write_bytes(original); path.chmod(0o600)
            self.assertEqual(Configuration(path).data["prism"]["auth_mode"],"pkcs12")
            self.assertTrue(migrate(path));self.assertFalse(migrate(path))
            saved=json.loads(path.read_text())
            self.assertEqual({k:v for k,v in data.items() if k!="prism"},{k:v for k,v in saved.items() if k!="prism"})
            self.assertEqual(saved["prism"]["api_base_url"],data["prism"]["api_base_url"])
            self.assertEqual(saved["prism"]["client_pkcs12_file"],template["client_pkcs12_file"])
            backup=path.with_name("config.json.pre-prism-pkcs12")
            self.assertEqual(backup.read_bytes(),original);self.assertEqual(backup.stat().st_mode&0o777,0o600)
            with patch.dict(os.environ,{"PRISM_CONFIG_FILE":str(path)},clear=True):
                settings=load_prism_settings()
                self.assertEqual(settings["auth_mode"],"pkcs12")
                self.assertEqual(settings["client_pkcs12_file"],str(path.parent/template["client_pkcs12_file"]))
                self.assertEqual(settings["sub_ca_files"],[str(path.parent/template["sub_ca_files"][0])])
            public=Configuration(path).public()["prism"]
            self.assertEqual(set(public),{"api_base_url","auth_mode"})
            saved["prism"]["sub_ca_files"]=["../outside.crt"]
            path.write_text(json.dumps(saved))
            with self.assertRaises(ConfigError): Configuration(path)

    def test_legacy_pem_config_compatible(self):
        with tempfile.TemporaryDirectory(dir=ROOT/"tests") as folder:
            p=pathlib.Path(folder)/"old.json"
            p.write_text(json.dumps({"api_base_url":"https://prism.example.invalid","identity":IDENTITY,
                "software_config_path":SOFTWARE,"report_config_path":"/Platform/Project/Model/Report",
                "signature_encoding":"hex","client_certificate_file":"client.pem",
                "client_private_key_file":"client-key.pem","ca_file":"ca.pem"}))
            p.chmod(0o600)
            with patch.dict(os.environ,{"PRISM_CONFIG_FILE":str(p)},clear=True):
                s=load_prism_settings()
                self.assertEqual(s["auth_mode"],"pem")
                self.assertEqual(s["root_ca_file"],str(p.parent/"ca.pem"))
                self.assertEqual(s["client_private_key_file"],str(p.parent/"client-key.pem"))

@unittest.skipUnless(HAVE_PKCS12 and shutil.which("openssl"),"cryptography and openssl required for throwaway TLS fixtures")
class PKCS12Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(dir=ROOT/"tests");cls.addClassCleanup(cls.temp.cleanup)
        d=cls.d=pathlib.Path(cls.temp.name)
        def openssl(*args):
            subprocess.run(["openssl",*args],cwd=d,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Fixture Root",
                "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout","root.key","-out","root.pem")
        openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=Fixture Intermediate","-keyout","sub.key","-out","sub.csr")
        (d/"sub.ext").write_text("basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
        openssl("x509","-req","-in","sub.csr","-CA","root.pem","-CAkey","root.key","-CAcreateserial","-days","1","-extfile","sub.ext","-out","sub.pem")
        for label,cn in (("server","fixture-server.invalid"),("client","test-user")):
            openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+cn,"-keyout",label+".key","-out",label+".csr")
            (d/(label+".ext")).write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"+
                    ("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" if label=="server" else "extendedKeyUsage=clientAuth\n"))
            openssl("x509","-req","-in",label+".csr","-CA","sub.pem","-CAkey","sub.key","-CAcreateserial","-days","1","-extfile",label+".ext","-out",label+".pem")
        (d/"p12.password").write_text("fixture password with spaces\n");(d/"p12.password").chmod(0o600)
        # The PFX deliberately contains no intermediate. The separately supplied
        # sub-CA is required for the server to validate the client.
        openssl("pkcs12","-export","-inkey","client.key","-in","client.pem","-out","client.pfx","-passout","file:p12.password")
        openssl("pkcs12","-export","-inkey","client.key","-in","client.pem","-certfile","sub.pem","-out","client-with-chain.p12","-passout","file:p12.password")
        for name in ("client.pfx","client-with-chain.p12"):
            (d/name).chmod(0o600)
        openssl("x509","-in","root.pem","-outform","DER","-out","root.cer")
        openssl("x509","-in","sub.pem","-outform","DER","-out","sub.cer")
        openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Other Root",
                "-addext","basicConstraints=critical,CA:TRUE","-keyout","other.key","-out","other.pem")
        (d/"server-chain.pem").write_bytes((d/"server.pem").read_bytes()+(d/"sub.pem").read_bytes())
    def connect(self, *, bundle="client.pfx", password_file="p12.password", root="root.cer", subs=("sub.cer",), hostname="127.0.0.1", server_chain=False):
        d=self.d; seen=[]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def do_POST(self):
                seen.append((self.connection.getpeercert(),json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                body=b'{"Signature":"00a1ff"}'
                self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
        server=HTTPServer(("127.0.0.1",0),Handler)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # Server presents leaf only by default. The trusted explicit sub-CA
        # lets the client build the server chain to its configured root.
        ctx.load_cert_chain(d/("server-chain.pem" if server_chain else "server.pem"),d/"server.key")
        ctx.load_verify_locations(d/"root.pem");ctx.verify_mode=ssl.CERT_REQUIRED
        server.socket=ctx.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            c=Prism(f"https://{hostname}:{server.server_port}",IDENTITY,auth_mode="pkcs12",
                    pkcs12_file=str(d/bundle),pkcs12_password_file=str(d/password_file),
                    root_ca_file=str(d/root),sub_ca_files=[str(d/name) for name in subs])
            result=c.sign_hash("a"*64,SOFTWARE)
            return result,seen
        finally:
            server.shutdown();server.server_close();thread.join(timeout=2)

    def test_actual_mtls_der_root_and_subca_with_pfx(self):
        result,seen=self.connect()
        self.assertEqual(result,b"\x00\xa1\xff")
        self.assertIn("test-user",str(seen[0][0]["subject"]))
        self.assertEqual(seen[0][1]["Hash"],"a"*64)

    def test_p12_embedded_intermediate_and_explicit_pem_ca(self):
        result,seen=self.connect(bundle="client-with-chain.p12",root="root.pem",subs=("sub.pem",))
        self.assertEqual(result,b"\x00\xa1\xff")
        self.assertEqual(len(seen),1)

    def test_p12_embedded_intermediate_without_separate_subca(self):
        result,seen=self.connect(bundle="client-with-chain.p12",root="root.pem",subs=(),server_chain=True)
        self.assertEqual(result,b"\x00\xa1\xff")

    def test_password_wrong_permission_missing_root_and_wrong_ca_kind(self):
        d=self.d
        bad=d/"wrong.password";bad.write_text("not the password");bad.chmod(0o600)
        with self.assertRaisesRegex(APIError,"check bundle, password"):
            pkcs12_context(str(d/"client.pfx"),password_file=str(bad),root_ca_file=str(d/"root.pem"),sub_ca_files=[str(d/"sub.pem")])
        bad.chmod(0o644)
        with self.assertRaisesRegex(APIError,"mode 0600"):
            pkcs12_context(str(d/"client.pfx"),password_file=str(bad),root_ca_file=str(d/"root.pem"))
        with self.assertRaises(APIError):
            pkcs12_context(str(d/"client.pfx"),password_file=str(d/"p12.password"))
        with self.assertRaisesRegex(APIError,"Root CA file"):
            pkcs12_context(str(d/"client.pfx"),password_file=str(d/"p12.password"),root_ca_file=str(d/"sub.pem"))
        with self.assertRaisesRegex(APIError,"Sub-CA file"):
            pkcs12_context(str(d/"client.pfx"),password_file=str(d/"p12.password"),root_ca_file=str(d/"root.pem"),sub_ca_files=[str(d/"client.pem")])

    def test_untrusted_root_and_hostname_fail_closed(self):
        for kwargs in ({"root":"other.pem"},{"hostname":"localhost"}):
            with self.subTest(**kwargs), self.assertRaisesRegex(APIError,"transport failure"):
                self.connect(**kwargs)

    def test_missing_client_intermediate_fails_when_server_only_knows_root(self):
        # Send the server chain so client server-validation succeeds; the server
        # then rejects client authentication with the incomplete client chain.
        with self.assertRaisesRegex(APIError,"transport failure"):
            self.connect(subs=(),server_chain=True)

    def test_load_from_environment_and_local_json(self):
        d=self.d
        data=json.loads((ROOT/"integration/prism.config.example.json").read_text())
        data.update(api_base_url="https://prism.example.invalid",identity=IDENTITY,client_pkcs12_file="client.pfx",
                    client_pkcs12_password_file="p12.password",root_ca_file="root.cer",sub_ca_files=["sub.cer"])
        cfg=d/"prism.json";cfg.write_text(json.dumps(data));cfg.chmod(0o600)
        with patch.dict(os.environ,{"PRISM_CONFIG_FILE":str(cfg),"PRISM_PKCS12_PASSWORD":"ignored-wrong-password"},clear=True):
            self.assertIsInstance(Prism.from_environment(),Prism)
        with patch.dict(os.environ,{"PRISM_BASE":"https://prism.example.invalid","PRISM_AUTH_MODE":"pkcs12",
             "PRISM_SIGNATURE_ENCODING":"hex","PRISM_IDENTITY_JSON":json.dumps(IDENTITY),
             "PRISM_CLIENT_PKCS12_FILE":str(d/"client.pfx"),"PRISM_PKCS12_PASSWORD":"fixture password with spaces",
             "PRISM_ROOT_CA_FILE":str(d/"root.cer"),"PRISM_SUB_CA_FILES_JSON":json.dumps([str(d/"sub.cer")])},clear=True):
            self.assertIsInstance(Prism.from_environment(),Prism)

if __name__=="__main__": unittest.main(verbosity=2)
