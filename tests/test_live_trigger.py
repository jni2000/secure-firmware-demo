"""Offline trigger, deduplication, authorization and credential isolation tests."""
import json
import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch
import sys

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"integration/live"))
from common import *
from listen import poll_once, save
from prepare import configure, stage
import run_stage

REPOSITORY=LEGACY_REPOSITORY
BRANCH=LEGACY_BRANCH
COMMIT="a"*40
def run(rid=123,**changes):
    data={"id":rid,"head_sha":COMMIT,"head_branch":BRANCH,"event":"push",
          "status":"completed","conclusion":"success","path":WORKFLOW_PATH,
          "repository":{"full_name":REPOSITORY},"head_repository":{"full_name":REPOSITORY},
          "created_at":"2026-12-31T12:00:00Z"}
    data.update(changes);return data

class FakeGitHub:
    def __init__(self,*runs): self.items=runs
    def runs(self,since): return iter(self.items)

class FakeJenkins:
    def __init__(self,fail=False): self.calls=[];self.fail=fail
    def enqueue(self,rid,sha):
        self.calls.append((rid,sha))
        if self.fail: raise LiveError("HTTP transport failure")
        return 42

class LiveTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=ROOT/"tests")
        self.addCleanup(self.temp.cleanup)
        self.root=pathlib.Path(self.temp.name)
        self.state={"since":"2026-12-31T00:00:00Z","runs":{}}
        self.path=self.root/"state.json"

    def test_push_reruns_deduplicated_across_listener_restarts(self):
        j=FakeJenkins()
        poll_once(FakeGitHub(run(),run()),j,self.state,self.path)
        saved=read_config(self.path)
        poll_once(FakeGitHub(run(),run(124)),j,saved,self.path)
        self.assertEqual(j.calls,[(123,COMMIT),(124,COMMIT)])
        self.assertEqual(saved["runs"]["123"]["queue"],42)

    def test_attempt_recorded_before_non_idempotent_post_and_not_retried(self):
        j=FakeJenkins(fail=True)
        poll_once(FakeGitHub(run()),j,self.state,self.path)
        self.assertEqual(read_config(self.path)["runs"]["123"]["status"],"needs-reconciliation")
        poll_once(FakeGitHub(run()),j,read_config(self.path),self.path)
        self.assertEqual(len(j.calls),1)

    def test_wrong_push_rejected(self):
        for change in ({"head_branch":"other"},{"head_sha":"abc"},{"event":"pull_request"},
                       {"conclusion":"failure"},{"path":".github/workflows/other.yml"},
                       {"head_repository":{"full_name":"other/repo"}},{"repository":{"full_name":"other/repo"}}):
            with self.subTest(change=change),self.assertRaises(LiveError):
                validate_run(run(**change),LEGACY_TARGET)
        with self.assertRaises(LiveError): validate_run(run(),LEGACY_TARGET,expected_sha="b"*40)
        with self.assertRaises(LiveError): validate_run(run(),LEGACY_TARGET,expected_id=124)

    def test_ignore_preinit_runs(self):
        j=FakeJenkins()
        poll_once(FakeGitHub(run(created_at="2026-12-30T12:00:00Z")),j,self.state,self.path)
        self.assertEqual(j.calls,[])

    def test_jenkins_post_exact_path_and_no_remote_controller(self):
        class HTTP:
            def request(self,url,headers,*,method,data):
                self.url=url;self.headers=headers;self.method=method;self.data=data
                return 201,{"Location":"/queue/item/77/"},b""
        h=HTTP();j=Jenkins("http://127.0.0.1:8080","demo-operator","test-token",LEGACY_TARGET,http=h)
        self.assertEqual(j.enqueue(123,COMMIT),77)
        self.assertEqual(h.url,"http://127.0.0.1:8080/job/secure-firmware-live-release/buildWithParameters")
        self.assertIn(b"COMMIT_SHA="+COMMIT.encode(),h.data)
        with self.assertRaises(LiveError): Jenkins("http://external.example:8080","u","token",LEGACY_TARGET,http=h)

    def test_configuration_migration_and_scan_only_staging(self):
        p=self.root/"config.json"
        data=json.loads((ROOT/"config.example.json").read_text())
        data["github"].update(account="old",repository="old",branch="old",user="old")
        p.write_text(json.dumps(data));p.chmod(0o600)
        original=p.read_bytes()
        configure(p)
        modified=read_config(p)
        self.assertEqual(validate_target(modified)["user"],"old")
        self.assertEqual({k:v for k,v in modified.items() if k!="github"},{k:v for k,v in data.items() if k!="github"})
        self.assertEqual(p.read_bytes(),original)
        self.assertFalse(p.with_name("config.json.pre-live-push").exists())
        (self.root/"secrets").mkdir()
        for ref in (modified["github"]["api_token_file"],modified["sodiacs"]["vendor_api_key_file"],
                    modified["sodiacs"]["customer_api_key_file"],modified["github"]["ssh_key_file"]):
            key=self.root/ref;key.write_text("dummy-token");key.chmod(0o600)
        with self.assertRaises(LiveError): stage(p,False,False)
        old=os.umask(0o077)
        try: stage(p,True,False)
        finally: os.umask(old)
        staged=self.root/"live-credentials"
        self.assertEqual({x.name for x in (staged/"secrets").iterdir()},
                         {"github_actions_read_token","sodiacs_vendor_api_key"})
        self.assertEqual(read_config(staged/"config.json")["live"],{"upload":True,"signing":False})
        self.assertEqual(target_from_config(read_config(staged/"config.json")),Target("old/old","old"))

    def test_checkout_and_sign_bound_to_revision(self):
        source=self.root/"source"
        with patch.object(run_stage,"SOURCE",source),patch.object(run_stage,"git") as git:
            # the mocked GiT checkout init creates the workspace for the fixture
            def fake(*args,**kwargs):
                if args[0]=="init":source.mkdir()
                if args[0]=="rev-parse":return COMMIT+"\n"
                if args[0]=="ls-remote":return ("b"*40)+"\trefs/heads/main\n"
                return None
            git.side_effect=fake
            run_stage.checkout(COMMIT,LEGACY_TARGET,"test-token")
            self.assertTrue(any("fetch" in call.args and COMMIT in call.args for call in git.call_args_list))
            with self.assertRaises(LiveError):run_stage.branch_head(COMMIT,LEGACY_TARGET,"test-token")

if __name__=="__main__":
    unittest.main(verbosity=2)
