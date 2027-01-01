"""Offline tests for migration, credential isolation and container polling."""
import fcntl
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import Mock

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"integration/live"))
from common import LEGACY_BRANCH as BRANCH, JOB, LEGACY_REPOSITORY as REPOSITORY, LEGACY_TARGET, Target, Jenkins, LiveError, read_config
from listen import poll_cycle, save, state_directory
from prepare_listener import prepare

class ListenerTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir=ROOT/"tests")
        self.addCleanup(tmp.cleanup)
        self.root=pathlib.Path(tmp.name)
        old=os.umask(0o077)
        self.addCleanup(os.umask,old)
        self.config=self.root/"config.json"
        (self.root/"secrets").mkdir()
        (self.root/"jenkins-secrets").mkdir()
        self.config.write_text(json.dumps({
            "github":{"account":"jni2000","repository":"stm32-mw-mcuboot","branch":"main",
                      "user":"jni2000","api_token_file":"secrets/github",
                      "ssh_key_file":"secrets/github_ssh_key"},
            "jenkins":{"enabled":True,"api_url":"http://jenkins:8080","browser_url":"http://127.0.0.1:8080",
                       "user":"sodiacs","api_token_file":"jenkins-secrets/token"},
            "sodiacs":{"vendor_api_key_file":"secrets/vendor"},
            "prism":{"client_pkcs12_file":"secrets/prism.p12"},
        }))
        for name in ("secrets/github","jenkins-secrets/token","secrets/vendor","secrets/prism.p12",
                     "secrets/github_ssh_key"):
            (self.root/name).write_text("dummy-"+name.split("/")[-1]+"\n")
        self.legacy=self.root/"live-listener.json"
        self.state_dir=self.root/"listener-state"
        self.state=self.state_dir/"live-listener.json"
        self.credentials=self.root/"listener-credentials"
        self.record={"since":"2026-12-31T18:04:34Z","runs":{}}
        for i,status in enumerate(("queued","needs-reconciliation","submitting"),123):
            self.record["runs"][str(i)]={"sha":"a"*40,"status":status,"created_at":"2026-12-31T19:00:00Z"}
        save(self.legacy,self.record)

    def test_migrate_records_and_only_two_credentials(self):
        before=read_config(self.legacy)
        orig_config=self.config.read_bytes()
        prepare(self.config)
        self.assertFalse(self.legacy.exists())
        self.assertEqual(read_config(self.state),{**before,"target":LEGACY_TARGET.as_dict()})
        self.assertEqual(self.config.read_bytes(),orig_config)
        self.assertEqual(state_directory(self.config),self.state_dir)
        self.assertEqual({str(p.relative_to(self.credentials)) for p in self.credentials.rglob("*") if p.is_file()},
                         {"config.json","secrets/github_actions_read_token","jenkins-secrets/api_token"})
        self.assertEqual(set(read_config(self.credentials/"config.json")),{"github","jenkins"})
        for p in self.credentials.rglob("*"):
            self.assertEqual(p.stat().st_mode & 0o077,0)
        self.assertEqual((self.credentials/"jenkins-secrets/api_token").read_text(),"dummy-token\n")

    def test_restage_after_token_rotation_preserves_state(self):
        prepare(self.config)
        (self.root/"jenkins-secrets/token").write_text("new-token\n")
        before=self.state.read_bytes()
        prepare(self.config)
        self.assertEqual(self.state.read_bytes(),before)
        self.assertEqual((self.credentials/"jenkins-secrets/api_token").read_text(),"new-token\n")

    def test_legacy_listener_running_blocks_migration(self):
        with self.legacy.with_suffix(".lock").open("a") as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaisesRegex(LiveError,"Listener is running"):
                prepare(self.config)
        self.assertTrue(self.legacy.exists())
        self.assertFalse(self.credentials.exists())

    def test_container_listener_running_blocks_rotation(self):
        prepare(self.config)
        with self.state.with_suffix(".lock").open("a") as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaisesRegex(LiveError,"Listener is running"):
                prepare(self.config)
        self.assertEqual(read_config(self.state),{**self.record,"target":LEGACY_TARGET.as_dict()})

    def test_existing_state_cannot_be_reset_or_conflicting_copy(self):
        with self.assertRaisesRegex(LiveError,"already initialized"):
            prepare(self.config,initialize=True)
        prepare(self.config)
        save(self.legacy,self.record)
        with self.assertRaisesRegex(LiveError,"Both old and new"):
            prepare(self.config)
        with self.assertRaisesRegex(LiveError,"Both legacy and migrated"):
            state_directory(self.config)

    def test_new_site_requires_explicit_init(self):
        self.legacy.unlink()
        with self.assertRaisesRegex(LiveError,"Existing listener state not found"):
            prepare(self.config)
        prepare(self.config,initialize=True)
        self.assertEqual(read_config(self.state)["runs"],{})
        with self.assertRaisesRegex(LiveError,"already initialized"):
            prepare(self.config,initialize=True)

    def test_container_url_pinned_and_host_loopback_unchanged(self):
        Jenkins("http://jenkins:8080","sodiacs","token",LEGACY_TARGET,container=True)
        Jenkins("http://127.0.0.1:8080","sodiacs","token",LEGACY_TARGET)
        for target in ("http://jenkins:8080.evil.example","https://jenkins:8080",
                       "http://external.example:8080","http://127.0.0.1:8080"):
            with self.assertRaises(LiveError):
                Jenkins(target,"sodiacs","token",LEGACY_TARGET,container=True)
        with self.assertRaises(LiveError):
            Jenkins("http://jenkins:8080","sodiacs","token",LEGACY_TARGET)

    def test_container_readiness_and_submission(self):
        http=Mock()
        http.request.side_effect=[
            LiveError("HTTP transport failure"),
            (200,{},b'{"name":"secure-firmware-live-release","buildable":true}'),
            (201,{"Location":"http://jenkins:8080/queue/item/42/"},b""),
            (200,{},b'{"name":"secure-firmware-live-release","buildable":true}'),
        ]
        j=Jenkins("http://jenkins:8080","sodiacs","token",LEGACY_TARGET,http=http,container=True)
        gh=Mock()
        gh.runs.side_effect=lambda _:iter([{
            "id":126,"head_sha":"a"*40,"head_branch":BRANCH,"event":"push",
            "status":"completed","conclusion":"success","path":".github/workflows/secure-firmware-push.yml",
            "repository":{"full_name":REPOSITORY},"head_repository":{"full_name":REPOSITORY},
            "created_at":"2026-12-31T19:00:00Z"}])
        prepare(self.config)
        state=read_config(self.state)
        self.assertFalse(poll_cycle(gh,j,state,self.state,check_ready=True))
        gh.runs.assert_not_called()
        self.assertEqual(read_config(self.state),{**self.record,"target":LEGACY_TARGET.as_dict()})
        self.assertTrue(poll_cycle(gh,j,state,self.state,check_ready=True))
        self.assertEqual(read_config(self.state)["runs"]["126"]["queue"],42)
        self.assertTrue(poll_cycle(gh,j,read_config(self.state),self.state,check_ready=True))
        methods=[c.kwargs["method"] for c in http.request.call_args_list]
        self.assertEqual(methods,["GET","GET","POST","GET"])
        self.assertEqual(http.request.call_args_list[2].args[0],
                         "http://jenkins:8080/job/"+JOB+"/buildWithParameters")

if __name__=="__main__": unittest.main()
