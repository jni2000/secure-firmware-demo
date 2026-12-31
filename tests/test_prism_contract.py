"""Offline PRiSM contract tests: supplied endpoint and configurable fixture field names."""
import hashlib
import io
import json
import os
import pathlib
import subprocess
import ssl
import threading
import shutil
from http.server import BaseHTTPRequestHandler, HTTPServer
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"integration/ci"))
from prism_client import Prism, identity_fields, load_prism_settings
from sodiacs_client import APIError, Sodiacs, digest_file
import vendor_adapter
from test_sodiacs_contract import ContractServer, Response, BASE, KEY

# These names are test fixtures, not a claim about the vendor YAML.
IDENTITY={"TestSystem":"runner-01","TestUser":"test-user","TestSite":"test-site"}
SOFTWARE="/Platform/Project/Model/Software"
REPORT="/Platform/Project/Model/Report"
PRISM_BASE="https://prism.example.invalid"

class PrismServer:
    def __init__(self):
        self.calls=[]; self.status=200; self.value="00a1ff"; self.fail_at=None
    def open(self,req,timeout):
        assert req.full_url==PRISM_BASE+"/v1/signatureoverhash"
        assert req.get_method()=="POST"
        assert req.get_header("Content-type")=="application/json"
        assert not req.has_header("Authorization")
        body=json.loads(req.data)
        assert set(body)==set(IDENTITY)|{"ConfigPath","HashAlgo","Hash"}
        assert all(body[k]==v for k,v in IDENTITY.items())
        assert body["HashAlgo"]=="sha256" and len(body["Hash"])==64
        self.calls.append(body)
        status=self.status if self.fail_at in (None,len(self.calls)) else 200
        if status!=200:
            raise HTTPError(req.full_url,status,"error",{},io.BytesIO(b"private response must not be printed"))
        return Response(200,{"Signature":self.value})

class ClientTests(unittest.TestCase):
    def test_body_and_hex_signature(self):
        server=PrismServer(); events=[]
        c=Prism(PRISM_BASE,IDENTITY,opener=server,trace=events.append)
        digest="a"*64
        self.assertEqual(c.sign_hash(digest,SOFTWARE),b"\x00\xa1\xff")
        self.assertEqual(server.calls,[{**IDENTITY,"ConfigPath":SOFTWARE,"HashAlgo":"sha256","Hash":digest}])
        self.assertEqual(events[0]["status"],200)
        self.assertNotIn("test-user",str(events))
    def test_http_errors_and_invalid_response_do_not_retry(self):
        for status in (400,401,500,302):
            s=PrismServer(); s.status=status
            c=Prism(PRISM_BASE,IDENTITY,opener=s)
            with self.assertRaisesRegex(APIError,f"HTTP {status}"):
                c.sign_hash("a"*64,SOFTWARE)
            self.assertEqual(len(s.calls),1)
        for value in ("", "a", "not hex", None):
            s=PrismServer(); s.value=value
            with self.assertRaises(APIError): Prism(PRISM_BASE,IDENTITY,opener=s).sign_hash("a"*64,SOFTWARE)
    def test_reject_overlapping_fields_and_bad_input(self):
        with self.assertRaises(APIError): identity_fields({"Hash":"x","T":"y","U":"z"})
        with self.assertRaises(APIError): Prism("http://prism.example.invalid",IDENTITY,opener=PrismServer())
        with self.assertRaises(APIError): Prism(PRISM_BASE+"/v1",IDENTITY,opener=PrismServer())
        c=Prism(PRISM_BASE,IDENTITY,opener=PrismServer())
        with self.assertRaises(APIError): c.sign_hash("a"*40,SOFTWARE)
        with self.assertRaises(APIError): c.sign_hash("a"*64,"/invalid")
    def test_local_json_and_private_permissions(self):
        with tempfile.TemporaryDirectory(dir=ROOT/"tests") as folder:
            path=pathlib.Path(folder)/"config.json"
            d=json.loads((ROOT/"integration/prism.config.example.json").read_text())
            d["identity"]=IDENTITY
            path.write_text(json.dumps(d)); path.chmod(0o600)
            with patch.dict(os.environ,{"PRISM_CONFIG_FILE":str(path)}):
                result=load_prism_settings()
                self.assertEqual(result["identity"],IDENTITY)
                self.assertEqual(result["client_pkcs12_file"],str(path.parent/"client.p12"))
                self.assertEqual(result["root_ca_file"],str(path.parent/"root-ca.crt"))
                self.assertEqual(result["sub_ca_files"],[str(path.parent/"sub-ca.crt")])
                path.chmod(0o644)
                with self.assertRaises(APIError): load_prism_settings()

    @unittest.skipUnless(shutil.which("openssl"),"openssl needed for local TLS fixture")
    def test_real_mutual_tls_loopback(self):
        # Generate throwaway test certificates, never contact a real signing service.
        with tempfile.TemporaryDirectory(dir=ROOT/"tests") as folder:
            d=pathlib.Path(folder)
            def openssl(*args):
                subprocess.run(["openssl",*args],cwd=d,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=TestCA","-keyout","ca.key","-out","ca.pem")
            for label,cn in (("server","localhost"),("client","test-user")):
                openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+cn,"-keyout",label+".key","-out",label+".csr")
                ext=d/(label+".ext")
                ext.write_text("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" if label=="server" else "extendedKeyUsage=clientAuth\n")
                openssl("x509","-req","-in",label+".csr","-CA","ca.pem","-CAkey","ca.key",
                        "-CAcreateserial","-days","1","-extfile",ext.name,"-out",label+".pem")
            (d/"client.key").chmod(0o600)
            seen=[]
            class Handler(BaseHTTPRequestHandler):
                def log_message(self,*args): pass
                def do_POST(self):
                    seen.append((self.path,self.connection.getpeercert(),json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                    body=b'{"Signature":"00a1ff"}'
                    self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
            server=HTTPServer(("127.0.0.1",0),Handler)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(d/"server.pem",d/"server.key");ctx.load_verify_locations(d/"ca.pem");ctx.verify_mode=ssl.CERT_REQUIRED
            server.socket=ctx.wrap_socket(server.socket,server_side=True)
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                c=Prism(f"https://127.0.0.1:{server.server_port}",IDENTITY,cert_file=str(d/"client.pem"),key_file=str(d/"client.key"),ca_file=str(d/"ca.pem"))
                self.assertEqual(c.sign_hash("a"*64,SOFTWARE),b"\x00\xa1\xff")
                self.assertEqual(seen[0][0],"/v1/signatureoverhash")
                self.assertIn("test-user",str(seen[0][1]["subject"]))
                self.assertEqual(seen[0][2]["Hash"],"a"*64)
            finally:
                server.shutdown();server.server_close();thread.join(timeout=2)

    def test_missing_tls_files_fail_closed(self):
        with self.assertRaises(APIError):
            Prism(PRISM_BASE,IDENTITY)

class SigningTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=ROOT/"tests"); self.folder=pathlib.Path(self.temp.name)
        self.cwd=pathlib.Path.cwd(); os.chdir(self.folder)
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(os.chdir,self.cwd)
        command=lambda *args: subprocess.check_output(["git",*args],text=True,stderr=subprocess.DEVNULL)
        command("init"); command("config","user.name","Test"); command("config","user.email","test@example.invalid")
        pathlib.Path("code.txt").write_text("committed fixture")
        command("add","code.txt"); command("commit","-m","fixture")
        self.commit=command("rev-parse","HEAD").strip()
        self.env={"REPOSITORY":"owner/repo","BRANCH":"main","COMMIT":self.commit,
                  "SODIACS_SCAN_BASE":BASE,"SODIACS_SCAN_TOKEN":KEY,"SODIACS_ENABLE_UPLOAD":"yes",
                  "PRISM_ENABLE_SIGNING":"yes","PRISM_SOFTWARE_CONFIG_PATH":SOFTWARE,
                  "PRISM_REPORT_CONFIG_PATH":REPORT,"SIGN_REPORT":"true","REVIEWER":"test-reviewer"}
        self.sodiacs=ContractServer(); self.sodiacs.scan_states=["Completed"]
        with patch.dict(os.environ,self.env), patch.object(tempfile,"tempdir",str(self.folder)), patch.object(vendor_adapter,"Sodiacs",return_value=Sodiacs(BASE,KEY,opener=self.sodiacs)):
            vendor_adapter.scan()
        self.env["SCAN_REPORT_SHA256"]=digest_file("evidence/scan-report.json")[0]
        self.prism=PrismServer(); self.client=Prism(PRISM_BASE,IDENTITY,opener=self.prism)
    def run_sign(self,**overrides):
        with patch.dict(os.environ,{**self.env,**overrides}), patch.object(vendor_adapter.Prism,"from_environment",return_value=self.client):
            vendor_adapter.sign()
    def test_sign_sodiacs_checksum_and_all_four_reports(self):
        self.run_sign()
        self.assertEqual(len(self.prism.calls),5)
        self.assertEqual(self.prism.calls[0]["Hash"],self.sodiacs.upload["checksum"])
        self.assertNotEqual(self.prism.calls[0]["Hash"],self.commit)
        self.assertEqual(self.prism.calls[0]["ConfigPath"],SOFTWARE)
        for req,name in zip(self.prism.calls[1:],sorted(vendor_adapter.REPORT_FILES)):
            self.assertEqual(req["Hash"],digest_file("evidence/"+name)[0])
            self.assertEqual(req["ConfigPath"],REPORT)
        m=json.loads(pathlib.Path("signing/signatures.json").read_text())
        self.assertEqual(m["status"],"SIGNED_UNVERIFIED");self.assertEqual(m["publicationStatus"],"BLOCKED")
        self.assertEqual(m["approvedScanReportSha256"],self.env["SCAN_REPORT_SHA256"])
        self.assertEqual(m["commit"],self.commit)
        self.assertEqual(len(m["signatures"]),5)
        for receipt in m["signatures"]:
            path=pathlib.Path("signing")/receipt["signatureFile"]
            self.assertEqual(path.read_bytes(),b"\x00\xa1\xff")
            self.assertEqual(receipt["signatureSha256"],digest_file(path)[0])
        with self.assertRaises(NotImplementedError): vendor_adapter.release()
    def test_software_only_option(self):
        self.run_sign(SIGN_REPORT="false",PRISM_REPORT_CONFIG_PATH="")
        self.assertEqual(len(self.prism.calls),1)
        m=json.loads(pathlib.Path("signing/signatures.json").read_text())
        self.assertFalse(m["signReports"])
        self.assertEqual(len(m["signatures"]),1)
    def test_hash_change_and_opt_in_gate(self):
        for overrides in ({"PRISM_ENABLE_SIGNING":"no"},{"SCAN_REPORT_SHA256":"0"*64},{"REVIEWER":""},{"SIGN_REPORT":"maybe"}):
            with self.assertRaises(APIError): self.run_sign(**overrides)
        self.assertFalse(self.prism.calls)
        pathlib.Path("evidence/vulns.pdf").write_bytes(b"tampered")
        with self.assertRaisesRegex(APIError,"integrity mismatch"): self.run_sign()
        self.assertFalse(self.prism.calls)
    def test_tampered_sodiacs_receipt_blocks(self):
        p=pathlib.Path("evidence/scan-detail.json")
        d=json.loads(p.read_text()); d["files"][0]["checksum"]="f"*64; p.write_text(json.dumps(d))
        with self.assertRaisesRegex(APIError,"integrity mismatch"): self.run_sign()
        self.assertFalse(self.prism.calls)
    def test_signed_index_cannot_omit_report(self):
        p=pathlib.Path("evidence/scan-report.json")
        d=json.loads(p.read_text());d["artifacts"].pop();p.write_text(json.dumps(d))
        # Even an internally matching index digest must enumerate all artifacts.
        with self.assertRaisesRegex(APIError,"Incomplete evidence"): self.run_sign(SCAN_REPORT_SHA256=digest_file(p)[0])
        self.assertFalse(self.prism.calls)
    def test_failed_second_request_no_completion_manifest(self):
        self.prism.status=500;self.prism.fail_at=2
        with self.assertRaises(APIError): self.run_sign()
        self.assertEqual(len(self.prism.calls),2)
        self.assertFalse(pathlib.Path("signing/signatures.json").exists())
        self.assertEqual(len(list(pathlib.Path("signing").glob("*.sig"))),1)
    def test_no_signing_with_high_findings(self):
        p=pathlib.Path("evidence/scan-report.json")
        d=json.loads(p.read_text());d["counts"]["high"]=1;p.write_text(json.dumps(d))
        with self.assertRaisesRegex(APIError,"Scan policy"): self.run_sign(SCAN_REPORT_SHA256=digest_file(p)[0])
        self.assertFalse(self.prism.calls)

if __name__=="__main__": unittest.main(verbosity=2)
