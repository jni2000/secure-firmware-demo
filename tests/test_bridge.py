"""Test the real HTTP bridge against a local fake Jenkins protocol server; no real Jenkins needed."""
from __future__ import annotations
import base64
import http.client
import json
import pathlib
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs,urlsplit

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from local_config import Configuration,ConfigError
from jenkins_api import JenkinsBridge,BridgeError

TOKEN="test-secret-never-returned"
AUTH="Basic "+base64.b64encode(("demo-operator:"+TOKEN).encode()).decode()
SHA="a"*40
EXPECTED={"COMMIT_SHA":[SHA],"REPOSITORY":["jni2000/stm32-mw-mcuboot"],"BRANCH":["main"],"SIGN_REPORT":["true"],"APPROVER":["demo-operator"],"SCENARIO":["normal"]}

class FakeJenkins(BaseHTTPRequestHandler):
    phase="waiting"
    submitted=None
    def log_message(self,*args): pass
    def send(self,status,data,headers=None):
        raw=(data if isinstance(data,bytes) else json.dumps(data).encode())
        self.send_response(status)
        for k,v in (headers or {}).items(): self.send_header(k,v)
        self.send_header("Content-Length",str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def authorized(self):
        if self.headers.get("Authorization")!=AUTH:
            self.send(401,{"error":"auth"})
            return False
        return True
    def do_POST(self):
        if not self.authorized(): return
        if self.path!="/job/secure-firmware-manual-demo/buildWithParameters":
            self.send(404,{})
            return
        type(self).submitted=parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        self.send(201,b"",{"Location":"http://localhost:8080/queue/item/43/"})
    def do_GET(self):
        if not self.authorized(): return
        path=urlsplit(self.path).path
        if path=="/job/secure-firmware-manual-demo/api/json":
            self.send(200,{"name":"secure-firmware-manual-demo","buildable":True})
        elif path=="/queue/item/43/api/json":
            self.send(200,{"executable":{"number":7}})
        elif path=="/job/secure-firmware-manual-demo/7/api/json":
            self.send(200,{"building":self.phase=="waiting","result":"SUCCESS" if self.phase in ("success","wrong-sha") else "FAILURE" if self.phase=="failed" else None})
        elif path=="/job/secure-firmware-manual-demo/7/consoleText":
            self.send(200,(b"DEMO_STAGE|0|COMPLETE\nDEMO_STAGE|3|WAITING" if self.phase=="waiting" else
                           (b"DEMO_STAGE|3|COMPLETE\nDEMO_STAGE|6|COMPLETE\nDEMO_STAGE|7|COMPLETE\nDEMO_API|POST|/releases|201\nDASHBOARD_NOTICE|APPROVED_DEMO_RELEASE|"+(("b"*40 if self.phase=="wrong-sha" else SHA).encode()))))
        elif path=="/job/secure-firmware-live-release/lastBuild/api/json":
            self.send(200,{"number":9,"building":True,"result":None,"actions":[{"parameters":[
                {"name":"REPOSITORY","value":"jni2000/stm32-mw-mcuboot"},{"name":"BRANCH","value":"main"},
                {"name":"COMMIT_SHA","value":SHA},{"name":"GITHUB_RUN_ID","value":"123"},
                {"name":"PRIVATE_TOKEN","value":TOKEN}]}],
                "artifacts":[{"relativePath":"source/evidence/vulns.pdf"},{"relativePath":"secrets/private.key"}]})
        elif path=="/job/secure-firmware-live-release/9/consoleText":
            self.send(200,b'LIVE_STAGE|WAITING_APPROVAL\nSODIACS_EVENT|{"method":"GET","path":"/SoftwarePackages/1/scans/2","status":200}\nSODIACS_EVENT|{"method":"GET","path":"/hidden?token=secret","status":200}\n'+TOKEN.encode())
        else: self.send(404,{})

class BridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Keep test scratch next to the package; no credentials or files are sent externally.
        cls.temp=tempfile.TemporaryDirectory(dir=ROOT/"tests")
        cls.folder=pathlib.Path(cls.temp.name)
        cls.server=ThreadingHTTPServer(("127.0.0.1",0),FakeJenkins)
        threading.Thread(target=cls.server.serve_forever,daemon=True).start()
        cls.data=json.loads((ROOT/"config.example.json").read_text())
        cls.data["jenkins"]["api_url"]="http://127.0.0.1:"+str(cls.server.server_port)
        cls.path=cls.folder/"config.json"
        cls.path.write_text(json.dumps(cls.data))
        secret=cls.folder/"jenkins-secrets"
        secret.mkdir(mode=0o700)
        cls.token=secret/"api_token"
        cls.token.write_text(TOKEN)
        cls.token.chmod(0o600)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.temp.cleanup()

    def test_config_and_secret_redaction(self):
        c=Configuration(self.path)
        self.assertTrue(c.public()["jenkins"]["token_ready"])
        self.assertNotIn(TOKEN,json.dumps(c.public()))
        self.assertNotIn("client_id",json.dumps(c.public()))
        self.assertEqual(c.jenkins_token(),TOKEN)
        self.assertEqual(c.demo_defaults()["repo"],"jni2000/stm32-mw-mcuboot")

    def test_bad_secret_reference_and_live_mode_rejected(self):
        for field,value in (("api_token_file","../../private"),("api_token_file","secrets/api_token")):
            d=json.loads(json.dumps(self.data));d["jenkins"][field]=value
            path=self.folder/"bad.json";path.write_text(json.dumps(d))
            with self.assertRaises(ConfigError): Configuration(path)
        d=json.loads(json.dumps(self.data));d["mode"]="live"
        path.write_text(json.dumps(d))
        with self.assertRaises(ConfigError): Configuration(path)

    def test_bridge_build_and_approval(self):
        FakeJenkins.phase="waiting"
        b=JenkinsBridge(Configuration(self.path))
        self.assertTrue(b.check()["buildable"])
        with self.assertRaises(BridgeError): b.start("normal","invalid")
        result=b.start("normal",SHA)
        self.assertEqual(FakeJenkins.submitted,EXPECTED)
        self.assertEqual(result["status"],"QUEUED")
        with self.assertRaises(BridgeError): b.start("normal",SHA)
        r=b.status(result["id"])
        self.assertEqual(r["status"],"WAITING FOR APPROVAL")
        self.assertFalse(r["finished"])
        self.assertFalse(r["notification_ready"])
        self.assertEqual(r["stages"]["3"],"WAITING")
        self.assertNotIn(TOKEN,json.dumps(r))
        FakeJenkins.phase="success"
        r=b.status(result["id"])
        self.assertTrue(r["finished"])
        self.assertEqual(r["status"],"SUCCESS")
        self.assertEqual(r["stages"]["6"],"COMPLETE")
        self.assertTrue(r["notification_ready"])
        self.assertEqual(r["apis"][0]["path"],"/releases")
        FakeJenkins.phase="wrong-sha"
        self.assertFalse(b.status(result["id"])["notification_ready"])
        FakeJenkins.phase="failed"
        self.assertFalse(b.status(result["id"])["notification_ready"])

    def test_dashboard_http_api_origin_and_redaction(self):
        from serve import DemoHandler
        dashboard=ThreadingHTTPServer(("127.0.0.1",0),DemoHandler)
        c=Configuration(self.path)
        port=dashboard.server_port
        origin=f"http://127.0.0.1:{port}"
        c.data["dashboard"]["allowed_origins"]=[origin]
        dashboard.config=c
        dashboard.bridge=JenkinsBridge(c)
        threading.Thread(target=dashboard.serve_forever,daemon=True).start()
        FakeJenkins.phase="waiting"
        def req(method,path,origin_value=None,host=None):
            conn=http.client.HTTPConnection("127.0.0.1",port,timeout=3)
            headers={"Content-Type":"application/json"}
            if origin_value: headers["Origin"]=origin_value
            if host: headers["Host"]=host
            try:
                conn.request(method,path,body=json.dumps({"scenario":"normal","commit_sha":SHA}) if method=="POST" else None,headers=headers)
                response=conn.getresponse()
                return response.status,response.read()
            finally: conn.close()
        try:
            status,body=req("GET","/api/config")
            self.assertEqual(status,200)
            self.assertNotIn(TOKEN.encode(),body)
            self.assertEqual(req("GET","/api/config",host="evil.test")[0],403)
            status,body=req("GET","/api/listener/status")
            self.assertEqual(status,200)
            self.assertNotIn(TOKEN.encode(),body)
            self.assertEqual(req("GET","/api/listener/status",host="evil.test")[0],403)
            self.assertEqual(req("POST","/api/jenkins/start","http://evil.test")[0],403)
            status,body=req("POST","/api/jenkins/start",origin)
            self.assertEqual(status,201)
            run=json.loads(body)["id"]
            status,body=req("GET","/api/jenkins/status?id="+run)
            self.assertEqual(status,200)
            self.assertEqual(json.loads(body)["status"],"WAITING FOR APPROVAL")
            self.assertNotIn(TOKEN.encode(),body)
        finally:
            dashboard.shutdown()
            dashboard.server_close()

    def test_live_status_redaction(self):
        b=JenkinsBridge(Configuration(self.path))
        r=b.live_status()
        self.assertEqual(r["stage"],"WAITING_APPROVAL")
        self.assertEqual(r["commit"],SHA)
        self.assertEqual(r["github_run_id"],"123")
        self.assertEqual(r["artifacts"],["source/evidence/vulns.pdf"])
        self.assertEqual(len(r["events"]),1)
        self.assertNotIn(TOKEN,json.dumps(r))
        self.assertNotIn("token=secret",json.dumps(r))

    def test_bad_token_permissions(self):
        self.token.chmod(0o644)
        try:
            c=Configuration(self.path)
            self.assertFalse(c.public()["jenkins"]["token_ready"])
            with self.assertRaises(ConfigError): c.jenkins_token()
        finally: self.token.chmod(0o600)

if __name__=="__main__": unittest.main(verbosity=2)
