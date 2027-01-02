"""Offline regression tests for history browsing and explicit repository activation."""
import json
import os
import pathlib
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock,patch

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"integration/live"))
from common import (Target,profile_id,profile_catalog,atomic_control,read_config,
                    read_public_json,LiveError,Jenkins,LEGACY_TARGET)
from listen import ProfileController,save
from prepare_profiles import provision
import run_stage
from jenkins_api import JenkinsBridge,EvidenceError,target_info
from local_config import Configuration

A=LEGACY_TARGET
B=Target("example-org/other-firmware","release/v2")
C=Target("example-org/old-firmware","main")
SHA="a"*40

def entry(target,signing=False):
    return {"id":profile_id(target),**target.as_dict(),"signing":signing}

def metadata(number,target,building=False):
    return {"number":number,"building":building,"result":None if building else "FAILURE","timestamp":1700000000000,
            "actions":[{"parameters":[{"name":"REPOSITORY","value":target.repository},
                {"name":"BRANCH","value":target.branch},{"name":"COMMIT_SHA","value":SHA},
                {"name":"GITHUB_RUN_ID","value":"123"},{"name":"DO_NOT_EXPOSE","value":"private"}]}],
            "artifacts":[{"relativePath":"source/evidence/vulns.pdf"}]}

class ProfileTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir=ROOT/"tests");self.addCleanup(tmp.cleanup)
        self.root=pathlib.Path(tmp.name)
        old=os.umask(0o077);self.addCleanup(os.umask,old)
        (self.root/"secrets").mkdir();(self.root/"listener-state").mkdir()
        self.state_path=self.root/"listener-state/live-listener.json"
        self.state={"target":A.as_dict(),"since":"2026-12-31T00:00:00Z","runs":{
            "123":{"sha":SHA,"status":"queued","queue":42,"created_at":"2026-12-31T00:00:00Z"}}}
        save(self.state_path,self.state)
        (self.root/"secrets/github_api_token").write_text("dummy-read-token")
        (self.root/"secrets/sodiacs_vendor_api_key").write_text("dummy-vendor")
        self.config=self.root/"config.json"
        self.write_config(A)
        self.repo=self.root/"repositories"

    def write_config(self,target):
        cfg=json.loads((ROOT/"config.example.json").read_text())
        owner,repo=target.repository.split("/")
        cfg["github"].update(account=owner,repository=repo,branch=target.branch)
        self.config.write_text(json.dumps(cfg));self.config.chmod(0o600)

    def setup_profiles(self):
        with self.assertRaises(LiveError):provision(self.config,False,False)
        provision(self.config,True,False)
        self.write_config(B);provision(self.config,True,False)
        self.catalog=self.repo/"catalog/catalog.json"
        self.selection=self.repo/"selection/active.json"
        self.request=self.repo/"requests/request.json"

    def test_provision_separate_tokens_and_public_metadata(self):
        self.setup_profiles()
        self.assertEqual(set(profile_catalog(self.catalog)),{profile_id(A),profile_id(B)})
        self.assertEqual(read_public_json(self.selection)["active"],profile_id(A))
        self.assertEqual(read_config(self.state_path),self.state)
        for target in (A,B):
            lid=self.repo/"listener"/profile_id(target)
            jid=self.repo/"jenkins"/profile_id(target)
            self.assertEqual({p.name for p in (lid/"secrets").iterdir()},{"github_actions_read_token"})
            self.assertEqual({p.name for p in (jid/"secrets").iterdir()},{"github_actions_read_token","sodiacs_vendor_api_key"})
            self.assertEqual(lid.stat().st_mode&0o777,0o700)
            self.assertEqual(jid.stat().st_mode&0o777,0o700)
        self.assertNotIn("dummy",self.catalog.read_text()+self.selection.read_text())
        self.assertEqual(self.catalog.stat().st_mode&0o777,0o644)

    def test_profile_rotation_preserves_active_and_history(self):
        self.setup_profiles()
        (self.root/"secrets/github_api_token").write_text("rotated-token")
        with self.assertRaises(LiveError):provision(self.config,True,False)
        provision(self.config,True,False,replace=True)
        for service in ("jenkins","listener"):
            path=self.repo/service/profile_id(B)/"secrets/github_actions_read_token"
            self.assertEqual(path.read_text().strip(),"rotated-token")
        self.assertEqual(read_public_json(self.selection)["active"],profile_id(A))
        self.assertEqual(read_config(self.state_path),self.state)
        self.assertEqual(set(profile_catalog(self.catalog)),{profile_id(A),profile_id(B)})

    def test_activation_busy_refused_then_success_and_history_preserved(self):
        self.setup_profiles()
        controller=ProfileController(self.repo/"listener",self.catalog,self.selection,self.request)
        gh=Mock();gh.get.side_effect=lambda path,*args: {"name":B.branch} if path.startswith("/branches/") else {"workflows":[]}
        j=Mock();j.ensure_idle.side_effect=LiveError("busy")
        request={"id":"1"*32,"from":profile_id(A),"target":profile_id(B),"created":int(time.time())}
        atomic_control(self.request,request,0o600)
        with patch.object(controller,"github",return_value=gh):
            self.assertIsNone(controller.handle(self.state,self.state_path,j))
            self.assertEqual(read_public_json(self.selection)["activation"]["status"],"rejected")
            self.assertEqual(read_config(self.state_path),self.state)
            j.ensure_idle.side_effect=None
            self.assertIsNone(controller.handle(self.state,self.state_path,j)) # same request never retried
            request["id"]="2"*32
            atomic_control(self.request,request,0o600)
            with patch("listen.now",return_value="2027-01-01T13:00:00Z"):
                state,client,target=controller.handle(self.state,self.state_path,j)
        self.assertEqual(target,B)
        self.assertEqual(client,gh)
        self.assertEqual(state["since"],"2027-01-01T13:00:00Z")
        self.assertEqual(state["runs"],{})
        self.assertEqual(state["inactive_targets"][0]["runs"],self.state["runs"])
        self.assertEqual(read_public_json(self.selection)["active"],profile_id(B))
        self.assertEqual(read_public_json(self.selection)["activation"]["status"],"complete")
        self.assertEqual(read_config(self.state_path),state)

    def test_pin_build_profile_and_reject_old_new_build_after_switch(self):
        self.setup_profiles()
        env={"LIVE_PROFILE_ROOT":str(self.repo/"jenkins"),"LIVE_ACTIVE_FILE":str(self.selection),
             "REPOSITORY":A.repository,"BRANCH":A.branch,"COMMIT_SHA":SHA,"GITHUB_RUN_ID":"123"}
        oldcwd=pathlib.Path.cwd()
        workspace=self.root/"workspace";workspace.mkdir()
        os.chdir(workspace);self.addCleanup(os.chdir,oldcwd)
        with patch.dict(os.environ,env),patch.object(run_stage,"CONFIG",run_stage.CONFIG):
            pin,binding=run_stage.select_profile("preflight")
            atomic_control(pin,binding,0o600)
            original=run_stage.CONFIG
            atomic_control(self.selection,{"version":1,"active":profile_id(B),"activation":None})
            run_stage.select_profile("checkout")
            self.assertEqual(run_stage.CONFIG,original)
            pin.unlink()
            with self.assertRaisesRegex(LiveError,"not currently active"):run_stage.select_profile("preflight")
            os.environ.update(REPOSITORY=B.repository,BRANCH=B.branch)
            run_stage.select_profile("preflight")
            self.assertEqual(run_stage.CONFIG.parent.name,profile_id(B))

    def test_jenkins_idle_requires_empty_queue_and_no_running_build(self):
        http=Mock()
        j=Jenkins("http://jenkins:8080","demo","token",A,http=http,container=True)
        busy={"name":"secure-firmware-live-release","buildable":True,"inQueue":False,"builds":[{"number":5,"building":True}]}
        http.request.return_value=(200,{},json.dumps(busy).encode())
        with self.assertRaises(LiveError):j.ensure_idle()
        busy["builds"][0]["building"]=False
        http.request.side_effect=[(200,{},json.dumps(busy).encode()),(200,{},b'{"items":[{"id":9}]}')]
        with self.assertRaises(LiveError):j.ensure_idle()
        http.request.side_effect=[(200,{},json.dumps(busy).encode()),(200,{},b'{"items":[]}')]
        j.ensure_idle()

class HistoryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir=ROOT/"tests");self.addCleanup(tmp.cleanup)
        self.root=pathlib.Path(tmp.name)
        self.catalog=self.root/"catalog.json";self.selection=self.root/"active.json";self.request=self.root/"request.json"
        atomic_control(self.catalog,{"version":1,"profiles":[entry(A),entry(B)]})
        atomic_control(self.selection,{"version":1,"active":profile_id(A),"activation":None})
        self.env=patch.dict(os.environ,{"LIVE_PROFILE_CATALOG":str(self.catalog),"LIVE_ACTIVE_FILE":str(self.selection),
                                       "LIVE_ACTIVATION_REQUEST":str(self.request)})
        self.env.start();self.addCleanup(self.env.stop)
        cfg=Mock(data={"github":{"account":"jni2000","repository":"stm32-mw-mcuboot","branch":"main"},
                       "jenkins":{"api_url":"http://jenkins:8080","browser_url":"http://127.0.0.1:8080"}})
        self.bridge=JenkinsBridge(cfg)
        self.builds=[metadata(9,B),metadata(8,A),metadata(7,C),metadata(6,B)]
        self.bridge._json=Mock(side_effect=self.fake_metadata)
        self.bridge._request=Mock(return_value=(200,{},b"LIVE_STAGE|SCAN_COMPLETE\n"))

    def fake_metadata(self,path):
        if "/lastBuild/" in path:return self.builds[0]
        if path.startswith("/job/secure-firmware-live-release/api/json"):return {"builds":self.builds}
        for b in self.builds:
            if f"/{b['number']}/api/json" in path:return b
        raise AssertionError(path)

    def test_history_lists_nonprovisioned_builds_and_only_retained_metadata(self):
        result=self.bridge.repositories()
        targets={t["id"]:t for t in result["targets"]}
        self.assertEqual(result["active"]["id"],profile_id(A))
        self.assertFalse(targets[profile_id(C)]["provisioned"])
        self.assertEqual([b["number"] for b in targets[profile_id(B)]["builds"]],[9,6])
        self.assertNotIn("DO_NOT_EXPOSE",json.dumps(result))
        self.bridge._request.assert_not_called()

    def test_live_follows_active_previous_build_and_history_is_exact(self):
        r=self.bridge.live_status()
        self.assertEqual(r["build"],8)
        self.assertEqual(r["target_id"],profile_id(A))
        r=self.bridge.live_status("6",profile_id(B))
        self.assertEqual(r["build"],6);self.assertEqual(r["repository"],B.repository)
        self.assertEqual(read_public_json(self.selection)["active"],profile_id(A))
        with self.assertRaises(EvidenceError):self.bridge.live_status("6",profile_id(A))
        self.bridge._request.return_value=(200,{},b"%PDF-1.7\n")
        self.assertEqual(self.bridge.live_evidence("6","source/evidence/vulns.pdf",profile_id(B))[2],b"%PDF-1.7\n")
        with self.assertRaises(EvidenceError):self.bridge.live_evidence("6","source/evidence/vulns.pdf",profile_id(A))

    def test_activation_request_only_for_provisioned_target_and_does_not_set_active(self):
        with self.assertRaises(EvidenceError):self.bridge.request_activation(profile_id(C),profile_id(A))
        result=self.bridge.request_activation(profile_id(B),profile_id(A))
        self.assertEqual(result["status"],"pending")
        self.assertEqual(read_public_json(self.selection)["active"],profile_id(A))
        self.assertEqual(read_public_json(self.request)["target"],profile_id(B))
        self.assertEqual(self.bridge.repositories()["activation"]["status"],"pending")
        with self.assertRaises(EvidenceError):self.bridge.request_activation(profile_id(B),profile_id(A))

if __name__=="__main__":unittest.main()
