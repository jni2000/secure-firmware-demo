"""Offline SODIACS API-key configuration and migration regression tests."""
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/"integration/ci")]
from local_config import Configuration,ConfigError
from migrate_sodiacs_config import migrate
from sodiacs_client import APIError,Sodiacs,sodiacs_connection

VENDOR="test-vendor-key-not-real"
CUSTOMER="test-customer-key-not-real"
class Response(io.BytesIO):
    def getcode(self): return 200

class Recorder:
    def __init__(self): self.headers=[]
    def open(self,req,timeout):
        self.headers.append({k.lower():v for k,v in req.header_items()})
        return Response(b'{"ok":true}')

class KeyTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=ROOT/"tests")
        self.addCleanup(self.temp.cleanup)
        self.folder=pathlib.Path(self.temp.name)
        self.path=self.folder/"config.json"
        self.data=json.loads((ROOT/"config.example.json").read_text())
        self.section=self.data["sodiacs"]
        # Distinct approved test base URLs make routing errors visible.
        self.section.update(scan_api_base_url="https://vendor.sodiacs-staging.com/WebAPI",
                            publish_api_base_url="https://publisher.sodiacs-staging.com/WebAPI",
                            customer_api_base_url="https://customer.sodiacs-staging.com/WebAPI")
        self.write_config()
        for field,key in (("vendor_api_key_file",VENDOR),("customer_api_key_file",CUSTOMER)):
            p=self.folder/self.section[field];p.parent.mkdir(exist_ok=True,mode=0o700)
            p.write_text(key+"\n");p.chmod(0o600)
    def write_config(self):
        self.path.write_text(json.dumps(self.data));self.path.chmod(0o600)

    def test_json_routing_and_header(self):
        recorder=Recorder()
        with patch.dict(os.environ,{"SODIACS_CONFIG_FILE":str(self.path),
                                    "SODIACS_VENDOR_API_KEY":"wrong-env-key"},clear=True):
            for role,expected_key in (("scan",VENDOR),("publish",VENDOR),("customer",CUSTOMER)):
                base,key=sodiacs_connection(role)
                self.assertEqual(base,self.section[role+"_api_base_url"])
                self.assertEqual(key,expected_key)
                c=Sodiacs(base,key,opener=recorder)
                c.request("GET","/Products")
        for headers,expected_key in zip(recorder.headers,(VENDOR,VENDOR,CUSTOMER)):
            self.assertEqual(headers["x-api-key"],expected_key)
            self.assertEqual(sum(k=="x-api-key" for k in headers),1)
            self.assertNotIn("authorization",headers)

    def test_only_selected_file_is_read(self):
        (self.folder/self.section["customer_api_key_file"]).unlink()
        with patch.dict(os.environ,{"SODIACS_CONFIG_FILE":str(self.path)},clear=True):
            self.assertEqual(sodiacs_connection("scan")[1],VENDOR)
            self.assertEqual(sodiacs_connection("publish")[1],VENDOR)
            with self.assertRaises(APIError): sodiacs_connection("customer")
            with self.assertRaises(APIError): sodiacs_connection("customer",self.section["customer_api_base_url"])
        (self.folder/self.section["vendor_api_key_file"]).unlink()
        p=self.folder/self.section["customer_api_key_file"];p.write_text(CUSTOMER);p.chmod(0o600)
        with patch.dict(os.environ,{"SODIACS_CONFIG_FILE":str(self.path)},clear=True):
            self.assertEqual(sodiacs_connection("customer")[1],CUSTOMER)
            with self.assertRaises(APIError): sodiacs_connection("scan")

    def test_wrong_header_same_reference_or_loose_permission(self):
        old=self.section["customer_api_key_file"]
        for name,value in (("customer_api_key_file",self.section["vendor_api_key_file"]),("api_key_header","Authorization")):
            original=self.section[name];self.section[name]=value;self.write_config()
            with self.assertRaises(ConfigError): Configuration(self.path)
            with patch.dict(os.environ,{"SODIACS_CONFIG_FILE":str(self.path)},clear=True):
                with self.assertRaises(APIError): sodiacs_connection("customer")
            self.section[name]=original;self.write_config()
        (self.folder/old).chmod(0o644)
        with patch.dict(os.environ,{"SODIACS_CONFIG_FILE":str(self.path)},clear=True):
            with self.assertRaises(APIError): sodiacs_connection("customer")

    def test_env_and_legacy_fallback_never_share_customer_key(self):
        env={"SODIACS_SCAN_BASE":self.section["scan_api_base_url"],
             "SODIACS_PUBLISH_BASE":self.section["publish_api_base_url"],
             "SODIACS_CUSTOMER_BASE":self.section["customer_api_base_url"],
             "SODIACS_VENDOR_API_KEY":VENDOR,"SODIACS_CUSTOMER_API_KEY":CUSTOMER}
        with patch.dict(os.environ,env,clear=True):
            self.assertEqual(sodiacs_connection("scan")[1],VENDOR)
            self.assertEqual(sodiacs_connection("publish")[1],VENDOR)
            self.assertEqual(sodiacs_connection("customer")[1],CUSTOMER)
        env.pop("SODIACS_CUSTOMER_API_KEY")
        with patch.dict(os.environ,env,clear=True):
            with self.assertRaises(APIError): sodiacs_connection("customer")
        env.pop("SODIACS_VENDOR_API_KEY")
        env["SODIACS_SCAN_TOKEN"]=VENDOR;env["SODIACS_CUSTOMER_KEY"]=CUSTOMER
        with patch.dict(os.environ,env,clear=True):
            self.assertEqual(sodiacs_connection("scan")[1],VENDOR)
            self.assertEqual(sodiacs_connection("customer")[1],CUSTOMER)

    def test_migration_preserves_every_other_section_and_old_keys(self):
        old={"scan_api_base_url":self.section["scan_api_base_url"],
             "publish_api_base_url":self.section["publish_api_base_url"],
             "client_id":"old-id","client_secret_file":"secrets/old-secret",
             "scan_token_file":"secrets/old-scan","publish_token_file":"secrets/old-publish"}
        self.data["sodiacs"]=old;self.write_config()
        original=self.path.read_bytes();unchanged={k:v for k,v in self.data.items() if k!="sodiacs"}
        p=self.folder/"secrets/old-scan";p.write_text("old-key-not-real");p.chmod(0o600)
        cfg=Configuration(self.path)
        self.assertEqual(cfg.data["sodiacs"]["vendor_api_key_file"],"secrets/sodiacs_vendor_api_key")
        self.assertTrue(migrate(self.path))
        self.assertFalse(migrate(self.path))
        saved=json.loads(self.path.read_text())
        self.assertEqual({k:v for k,v in saved.items() if k!="sodiacs"},unchanged)
        self.assertEqual(saved["sodiacs"]["customer_api_base_url"],old["scan_api_base_url"])
        backup=self.path.with_name(self.path.name+".pre-sodiacs-keys")
        self.assertEqual(backup.read_bytes(),original);self.assertEqual(backup.stat().st_mode&0o777,0o600)
        self.assertEqual(p.read_text(),"old-key-not-real")
        self.assertNotIn(VENDOR,json.dumps(Configuration(self.path).public()))
        self.assertNotIn(CUSTOMER,json.dumps(Configuration(self.path).public()))

if __name__=="__main__": unittest.main(verbosity=2)
