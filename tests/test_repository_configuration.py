"""Offline tests for configurable GitHub targets, private clone and history isolation."""
import base64
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"integration/live"))
from common import (GitHub,Jenkins,LiveError,Target,LEGACY_TARGET,WORKFLOW_PATH,
                    target_from_config,validate_run,read_config)
from listen import poll_once, ListenerStatus
from prepare_listener import prepare
import run_stage
from jenkins_api import JenkinsBridge,EvidenceError
from local_config import Configuration,ConfigError
from serve import listener_status

TARGET=Target("ExampleOrg/Private-Code","release/v2.1")
SHA="a"*40

def github(target=TARGET):
    owner,repo=target.repository.split("/")
    return {"account":owner,"repository":repo,"branch":target.branch,"user":"operator",
            "api_token_file":"secrets/github"}

def run(target=TARGET,rid=123):
    return {"id":rid,"head_sha":SHA,"head_branch":target.branch,"event":"push",
            "status":"completed","conclusion":"success","path":WORKFLOW_PATH,
            "repository":{"full_name":target.repository},
            "head_repository":{"full_name":target.repository},"created_at":"2027-01-01T12:00:00Z"}

class TargetTests(unittest.TestCase):
    def test_target_and_branch_validation(self):
        self.assertEqual(TARGET.clone_url,"https://github.com/exampleorg/private-code.git")
        self.assertEqual(target_from_config({"github":github()}),TARGET)
        for repo in ("https://evil.example/r","a/../b","org/..","a/b?x=1","a/@b","a/b\\c"):
            with self.subTest(repo=repo),self.assertRaises(LiveError): Target(repo,"main")
        for branch in ("-main","refs//heads","a/../b","a/.hidden","a.lock","a@{b","a/","main\n"):
            with self.subTest(branch=branch),self.assertRaises(LiveError): Target("org/repo",branch)

    def test_master_config_accepts_new_target_and_rejects_invalid_branch(self):
        data=json.loads((ROOT/"config.example.json").read_text())
        data["github"].update(github())
        with tempfile.TemporaryDirectory(dir=ROOT/"tests") as directory:
            p=pathlib.Path(directory)/"config.json"
            p.write_text(json.dumps(data))
            config=Configuration(p)
            self.assertEqual(config.demo_defaults()["repo"],TARGET.repository)
            self.assertEqual(config.demo_defaults()["branch"],TARGET.branch)
            data["github"]["branch"]="release//invalid"
            p.write_text(json.dumps(data))
            with self.assertRaises(ConfigError): Configuration(p)

    def test_github_query_and_jenkins_parameters_are_configured(self):
        http=Mock()
        http.request.return_value=(200,{},json.dumps({"total_count":1,"workflow_runs":[run()]}).encode())
        gh=GitHub("dummy-read-token",TARGET,http=http)
        self.assertEqual(list(gh.runs("2027-01-01T00:00:00Z")),[run()])
        url=urlsplit(http.request.call_args.args[0])
        self.assertEqual(url.netloc,"api.github.com")
        self.assertEqual(url.path,"/repos/exampleorg/private-code/actions/workflows/secure-firmware-push.yml/runs")
        self.assertEqual(parse_qs(url.query)["branch"],["release/v2.1"])
        self.assertEqual(validate_run(run(),TARGET),SHA)
        for other in (LEGACY_TARGET,Target(TARGET.repository,"main")):
            with self.assertRaises(LiveError): validate_run(run(other),TARGET)
        foreign=run();foreign["head_repository"]={"full_name":"fork/private-code"}
        with self.assertRaises(LiveError): validate_run(foreign,TARGET)
        http.request.return_value=(201,{"Location":"/queue/item/42/"},b"")
        j=Jenkins("http://jenkins:8080","operator","jenkins-token",TARGET,http=http,container=True)
        self.assertEqual(j.enqueue(123,SHA),42)
        params=parse_qs(http.request.call_args.kwargs["data"].decode())
        self.assertEqual(params,{"REPOSITORY":[TARGET.repository],"BRANCH":[TARGET.branch],
                                 "COMMIT_SHA":[SHA],"GITHUB_RUN_ID":["123"]})

    def test_private_git_token_only_in_network_subprocess_environment(self):
        with patch.object(run_stage.subprocess,"run") as proc:
            run_stage.git("fetch",TARGET.clone_url,SHA,auth="dummy-private-token")
            args=proc.call_args.args[0]
            self.assertNotIn("dummy-private-token"," ".join(args))
            self.assertIn("http.followRedirects=false",args)
            env=proc.call_args.kwargs["env"]
            self.assertEqual(env["GIT_CONFIG_KEY_0"],"http.https://github.com/.extraHeader")
            self.assertEqual(env["GIT_CONFIG_VALUE_0"],"Authorization: Basic "+
                             base64.b64encode(b"x-access-token:dummy-private-token").decode())
            run_stage.git("rev-parse","HEAD")
            self.assertNotIn("GIT_CONFIG_VALUE_0",proc.call_args.kwargs["env"])
            self.assertNotIn("GIT_CONFIG_VALUE_0",run_stage.GIT_ENV)

    def test_preflight_rejects_mismatched_parameters_before_network(self):
        cfg={"github":github()}
        env={"REPOSITORY":LEGACY_TARGET.repository,"BRANCH":TARGET.branch,
             "COMMIT_SHA":SHA,"GITHUB_RUN_ID":"123"}
        with patch.object(run_stage,"read_config",return_value=cfg),patch.dict(os.environ,env),             patch.object(run_stage,"GitHub") as client:
            with self.assertRaisesRegex(LiveError,"Invalid pipeline parameters"):run_stage.context()
            client.assert_not_called()

    def test_dashboard_rejects_build_for_different_target(self):
        config=Mock(data={"github":github(),"jenkins":{"api_url":"http://jenkins:8080",
                            "browser_url":"http://127.0.0.1:8080"}})
        bridge=JenkinsBridge(config)
        data={"number":7,"building":False,"actions":[{"parameters":[
            {"name":"REPOSITORY","value":LEGACY_TARGET.repository},
            {"name":"BRANCH","value":LEGACY_TARGET.branch}]}],
            "artifacts":[{"relativePath":"source/evidence/vulns.pdf"}]}
        with patch.object(bridge,"_json",return_value=data),patch.object(bridge,"_request") as read:
            with self.assertRaises(EvidenceError) as exc:bridge.live_status()
            self.assertEqual(exc.exception.status,409)
            with self.assertRaises(EvidenceError):bridge.live_evidence("7","source/evidence/vulns.pdf")
            read.assert_not_called()

class SwitchingTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(dir=ROOT/"tests")
        self.addCleanup(temp.cleanup)
        self.root=pathlib.Path(temp.name)
        old=os.umask(0o077);self.addCleanup(os.umask,old)
        (self.root/"secrets").mkdir()
        (self.root/"jenkins-secrets").mkdir()
        (self.root/"secrets/github").write_text("dummy-pat")
        (self.root/"jenkins-secrets/token").write_text("dummy-jenkins")
        self.config=self.root/"config.json"
        self.state=self.root/"listener-state/live-listener.json"

    def configure(self,target):
        self.config.write_text(json.dumps({"github":github(target),"jenkins":{
            "enabled":True,"api_url":"http://jenkins:8080","browser_url":"http://127.0.0.1:8080",
            "user":"operator","api_token_file":"jenkins-secrets/token"}}))

    @patch("prepare_listener.now",return_value="2027-01-01T00:00:00Z")
    def test_switch_back_keeps_ledgers_and_never_replays_inactive_pushes(self,clock):
        self.configure(LEGACY_TARGET);prepare(self.config,initialize=True)
        original=read_config(self.state)
        j=Mock();j.enqueue.return_value=42
        gh=Mock();gh.runs.return_value=iter([run(LEGACY_TARGET)])
        poll_once(gh,j,original,self.state)
        self.configure(TARGET)
        with self.assertRaisesRegex(LiveError,"--switch-target"):prepare(self.config)
        clock.return_value="2027-01-01T13:00:00Z"
        prepare(self.config,switch_target=True)
        switched=read_config(self.state)
        self.assertEqual(switched["target"],TARGET.as_dict())
        self.assertEqual(switched["runs"],{})
        self.assertEqual(switched["inactive_targets"][0]["runs"]["123"]["queue"],42)
        self.assertEqual(target_from_config(read_config(self.root/"listener-credentials/config.json")),TARGET)
        gh.runs.return_value=iter([run()])
        poll_once(gh,j,switched,self.state)
        self.assertEqual(j.enqueue.call_count,1) # pre-switch run not submitted
        self.configure(LEGACY_TARGET)
        clock.return_value="2027-01-01T14:00:00Z"
        prepare(self.config,switch_target=True)
        returned=read_config(self.state)
        self.assertIn("123",returned["runs"])
        self.assertEqual(returned["since"],"2027-01-01T14:00:00Z")
        self.assertEqual(returned["inactive_targets"][0]["target"],TARGET.as_dict())
        gh.runs.return_value=iter([run(LEGACY_TARGET)])
        poll_once(gh,j,returned,self.state)
        self.assertEqual(j.enqueue.call_count,1)
        # Token restage on the same target never resets the ledger or cutoff.
        before=self.state.read_bytes();prepare(self.config)
        self.assertEqual(self.state.read_bytes(),before)

    def test_status_snapshot_never_associates_old_target_with_new_config(self):
        self.configure(TARGET);prepare(self.config,initialize=True)
        current=read_config(self.state)
        snap=ListenerStatus(self.root/"listener-status",60,current)
        self.assertEqual(listener_status(snap.path,target=(TARGET.repository,TARGET.branch))["repository"],TARGET.repository)
        wrong=listener_status(snap.path,target=(LEGACY_TARGET.repository,LEGACY_TARGET.branch))
        self.assertEqual(wrong["phase"],"target_mismatch")
        self.assertEqual(wrong["events"],[])

if __name__=="__main__": unittest.main()
