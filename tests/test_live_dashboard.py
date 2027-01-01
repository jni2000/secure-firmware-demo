"""Regression checks for the status-only link and the actual Jenkins view."""
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/"integration/live")]
from serve import listener_status
from listen import ListenerStatus,poll_cycle,save
from common import LEGACY_REPOSITORY as REPOSITORY,LEGACY_BRANCH as BRANCH,LiveError
from jenkins_api import JenkinsBridge
from local_config import Configuration,ConfigError

class DashboardTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir=ROOT/"tests")
        self.addCleanup(tmp.cleanup)
        self.root=pathlib.Path(tmp.name)
        old=os.umask(0o077)
        self.addCleanup(os.umask,old)

    def test_snapshot_is_separate_from_dedup_state(self):
        state={"since":"2026-12-31T00:00:00Z","runs":{}}
        ledger=self.root/"live-listener.json"
        save(ledger,state)
        status_dir=self.root/"listener-status"
        status_dir.mkdir()
        status=ListenerStatus(status_dir,15,state)
        gh=Mock()
        gh.runs.return_value=iter([{"id":123,"head_sha":"a"*40,"head_branch":BRANCH,"event":"push",
            "status":"completed","conclusion":"success","path":".github/workflows/secure-firmware-push.yml",
            "repository":{"full_name":REPOSITORY},"head_repository":{"full_name":REPOSITORY},
            "created_at":"2026-12-31T12:00:00Z"}])
        j=Mock()
        j.ensure_ready.side_effect=LiveError("HTTP 503")
        self.assertFalse(poll_cycle(gh,j,state,ledger,check_ready=True,status=status))
        gh.runs.assert_not_called()
        self.assertEqual(listener_status(status.path)["phase"],"waiting_jenkins")
        j.ensure_ready.side_effect=None;j.enqueue.return_value=42
        self.assertTrue(poll_cycle(gh,j,state,ledger,check_ready=True,status=status))
        snap=listener_status(status.path)
        self.assertEqual(snap["phase"],"listening")
        self.assertEqual(snap["recorded_runs"],1)
        self.assertEqual(snap["events"][-1]["queue"],42)
        self.assertEqual(json.loads(ledger.read_text())["runs"]["123"]["queue"],42)
        self.assertNotIn("runs",snap)
        self.assertNotIn("since",snap)

    def test_status_only_reader_strips_untrusted_fields_and_stale_connections(self):
        path=self.root/"status.json"
        path.write_text(json.dumps({"version":1,"phase":"listening","github":"ready","jenkins":"ready",
            "interval_seconds":15,"updated_at":1000,"token":"private-token","events":[
            {"kind":"queued","at":1000,"run_id":"123","sha":"a"*40,"queue":42,"token":"private-token"},
            {"kind":"private-token","at":1000},{"kind":"poll_error","at":1001,"sha":"private-token","error":"private-token"}]}))
        r=listener_status(path,now=1010)
        self.assertEqual(r["phase"],"listening")
        self.assertEqual(len(r["events"]),2)
        self.assertNotIn("private-token",json.dumps(r))
        stale=listener_status(path,now=2000)
        self.assertEqual(stale["phase"],"stale")
        self.assertEqual(stale["jenkins"],"unknown")
        self.assertEqual(stale["github"],"unknown")
        self.assertEqual(listener_status(self.root/"missing")["phase"],"unavailable")

    def test_console_accepts_only_trusted_markers_and_no_fake_publication(self):
        config=Mock()
        config.data={"jenkins":{"api_url":"http://jenkins:8080","browser_url":"http://127.0.0.1:8080"},"github":{"account":"jni2000","repository":"stm32-mw-mcuboot","branch":"main"}}
        bridge=JenkinsBridge(config)
        data={"number":4,"building":False,"result":"FAILURE","actions":[{"parameters":[
              {"name":"REPOSITORY","value":REPOSITORY},{"name":"BRANCH","value":BRANCH},{"name":"COMMIT_SHA","value":"a"*40},{"name":"GITHUB_RUN_ID","value":"123"}]}],
              "artifacts":[{"relativePath":"source/evidence/vulns.pdf"},{"relativePath":"private/p12"}]}
        raw=b"""19:14:44 LIVE_STAGE|PUSH_VALIDATED
19:14:45 LIVE_STAGE|CHECKOUT_COMPLETE
19:14:46 LIVE_STAGE|SCANNING
19:14:46 SODIACS_EVENT|{"event":"scan-resumed","packageId":"884346","scanId":"417738"}
19:14:47 SODIACS_EVENT|{"method":"GET","path":"/SoftwarePackages/884346/scans/417738/download","status":200,"durationMs":163}
19:14:47 SODIACS_EVENT|{"event":"scan-status","status":"Completed"}
19:14:48 LIVE_STAGE|SCAN_COMPLETE
19:14:48 Live stage failed: Signing not opted in; scan evidence retained
HEAD is now at aaaaaaa commit message LIVE_STAGE|APPROVED
secret=PRIVATE_TOKEN
SODIACS_EVENT|{"method":"GET","path":"/secret/PRIVATE_TOKEN","status":200}
DEMO_STAGE|7|COMPLETE
DASHBOARD_NOTICE|APPROVED_DEMO_RELEASE|fake
"""
        with patch.object(bridge,"_json",return_value=data),patch.object(bridge,"_request",return_value=(200,{},raw)):
            r=bridge.live_status()
        self.assertEqual(r["stage"],"SCAN_COMPLETE")
        self.assertEqual(r["stage_history"],["PUSH_VALIDATED","CHECKOUT_COMPLETE","SCANNING","SCAN_COMPLETE"])
        self.assertEqual(r["stop_reason"],"Scan-only mode — signing not enabled")
        self.assertEqual(r["events"][0]["duration_ms"],163)
        self.assertEqual(r["event_count"],2)
        self.assertIn("Resumed existing scan",r["console"])
        self.assertIn("Finished: FAILURE",r["console"])
        self.assertFalse(r["notification_ready"])
        self.assertNotIn("PRIVATE_TOKEN",json.dumps(r))
        self.assertNotIn("private/p12",json.dumps(r))

    def test_real_jenkins_bracketed_iso_timestamps_and_complete_api_history(self):
        config=Mock()
        config.data={"jenkins":{"api_url":"http://jenkins:8080","browser_url":"http://127.0.0.1:8080"},"github":{"account":"jni2000","repository":"stm32-mw-mcuboot","branch":"main"}}
        bridge=JenkinsBridge(config)
        data={"number":5,"building":False,"result":"FAILURE","actions":[{"parameters":[
              {"name":"REPOSITORY","value":REPOSITORY},{"name":"BRANCH","value":BRANCH},{"name":"COMMIT_SHA","value":"e0e9be15a9b032d98f97ce119a362e15686ed781"},
              {"name":"GITHUB_RUN_ID","value":"53046461376"}]}],
              "artifacts":[{"relativePath":"source/evidence/vulns.pdf"}]}
        lines=[
            "[2026-12-31T22:12:14.647Z] LIVE_STAGE|VALIDATING_PUSH",
            "[2026-12-31T22:12:15.280Z] LIVE_STAGE|PUSH_VALIDATED",
            "[2026-12-31T22:12:15.498Z] LIVE_STAGE|CHECKOUT",
            "[2026-12-31T22:12:16.660Z] LIVE_STAGE|CHECKOUT_COMPLETE",
            "[2026-12-31T22:12:16.866Z] LIVE_STAGE|SCANNING",
            '[2026-12-31T22:12:17.711Z] SODIACS_EVENT|{"method":"POST","path":"/SoftwarePackages","status":201,"durationMs":711}',
        ]
        lines += ['[2026-12-31T22:13:00.123Z] SODIACS_EVENT|{"method":"GET","path":"/SoftwarePackages/884346/scans/417738","status":200}']*115
        lines += [
            '[2026-12-31T22:16:48.001Z] SODIACS_EVENT|{"event":"scan-status","status":"Completed"}',
            "[2026-12-31T22:16:48.542Z] LIVE_STAGE|SCAN_COMPLETE",
            "[2026-12-31T22:16:49.000Z] Live stage failed: Signing not opted in; scan evidence retained",
            "[2026-12-31T22:16:49.100Z] HEAD is now at aaaaaaa commit message LIVE_STAGE|APPROVED",
            '[2026-12-31T22:16:49.200Z] SODIACS_EVENT|{"method":"GET","path":"/secret/PRIVATE_TOKEN","status":200}',
        ]
        raw="\n".join(lines).encode()
        with patch.object(bridge,"_json",return_value=data),patch.object(bridge,"_request",return_value=(200,{},raw)):
            r=bridge.live_status()
        self.assertEqual(r["build"],5)
        self.assertEqual(r["stage"],"SCAN_COMPLETE")
        self.assertEqual(r["stage_history"],["VALIDATING_PUSH","PUSH_VALIDATED","CHECKOUT","CHECKOUT_COMPLETE","SCANNING","SCAN_COMPLETE"])
        self.assertEqual(r["event_count"],117)
        self.assertEqual(len(r["events"]),117)
        self.assertEqual(r["events"][0]["method"],"POST")
        self.assertEqual(r["events"][0]["time"],"22:12:17.711Z")
        self.assertEqual(r["events"][-1]["status"],"Completed")
        self.assertEqual(r["stop_reason"],"Scan-only mode — signing not enabled")
        self.assertIn("[2026-12-31T22:12:14.647Z]  [Jenkins] Validating GitHub push",r["console"])
        self.assertIn("[SODIACS] POST /SoftwarePackages → 201",r["console"])
        self.assertNotIn("PRIVATE_TOKEN",json.dumps(r))
        self.assertFalse(r["notification_ready"])

    def test_both_configured_job_names_are_allowed_but_not_arbitrary(self):
        d=json.loads((ROOT/"config.example.json").read_text())
        path=self.root/"config.json"
        d["jenkins"]["job"]="secure-firmware-live-release"
        path.write_text(json.dumps(d))
        config=Configuration(path)
        # Even with the live job selected in the input config the POST bridge
        # can only address the fixed simulation job.
        self.assertEqual(JenkinsBridge(config).job,"/job/secure-firmware-manual-demo")
        d["jenkins"]["job"]="arbitrary-job"
        path.write_text(json.dumps(d))
        with self.assertRaises(ConfigError):Configuration(path)

if __name__=="__main__":unittest.main()
