"""Offline regression tests for Submitted polling and read-only scan recovery."""
import contextlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"integration/ci"),str(ROOT/"integration/live")]
from sodiacs_client import APIError, Sodiacs, digest_file
import vendor_adapter as adapter
import run_stage
from common import LiveError, JOB, LEGACY_REPOSITORY as REPOSITORY, LEGACY_BRANCH as BRANCH, LEGACY_TARGET, Target

class PollTests(unittest.TestCase):
    def test_submitted_to_completed(self):
        client=Sodiacs("https://demo.sodiacs.com/WebAPI","test-key")
        states=["Submitted","Pending","Preparing","InProgress","Finalizing","Completed"]
        with patch.object(client,"request",side_effect=[
            (200,{"id":"417738","softwarePackageId":"884346","status":state}) for state in states
        ]) as request:
            result=client.wait_scan("884346","417738",sleep=lambda _:None)
        self.assertEqual(result["status"],"Completed")
        self.assertEqual(request.call_count,len(states))
        self.assertTrue(all(c.args[0]=="GET" for c in request.call_args_list))
    def test_unknown_and_terminal_states_fail(self):
        client=Sodiacs("https://demo.sodiacs.com/WebAPI","test-key")
        for state,message in [("NewState","Unknown scan status: 'NewState'"),
                              ({"unexpected":"private"},"Unknown scan status: <missing or invalid>"),
                              ("Failed","SODIACS scan Failed"),("Canceled","SODIACS scan Canceled")]:
            with self.subTest(state=state),patch.object(client,"request",return_value=(
                200,{"id":"417738","softwarePackageId":"884346","status":state}
            )),self.assertRaises(APIError) as exc:
                client.wait_scan("884346","417738",sleep=lambda _:None)
            self.assertEqual(str(exc.exception),message)

class ResumeTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(dir=ROOT/"tests")
        self.addCleanup(temp.cleanup)
        self.root=pathlib.Path(temp.name)
        # Keep default tempfiles in this fixture even in restricted sandboxes.
        tempdir=patch.object(tempfile,"tempdir",str(self.root))
        tempdir.start()
        self.addCleanup(tempdir.stop)
        self.source=self.root/"source"
        self.source.mkdir()
        self.old=pathlib.Path.cwd()
        os.chdir(self.source)
        self.addCleanup(os.chdir,self.old)
        def git(*args):
            return subprocess.check_output(["git",*args],text=True,stderr=subprocess.DEVNULL)
        git("init","-q")
        pathlib.Path("test.txt").write_text("firmware source\n")
        git("add","test.txt")
        git("-c","user.name=Test","-c","user.email=test@example.invalid","commit","-qm","test")
        self.sha=git("rev-parse","HEAD").strip()
        self.b={"repository":REPOSITORY,"branch":BRANCH,"commit":self.sha}
        self.name="source-"+self.sha+".zip"
        snapshot=self.root/self.name
        git("archive","--format=zip","-o",str(snapshot),self.sha)
        self.digest,self.size=digest_file(snapshot)
        self.package={"id":"884346",**self.b,"sourceChecksum":self.digest,"sourceSizeBytes":self.size}
        self.upload={"id":"file-1","checksum":self.digest,"checksumAlgorithm":"SHA256",
                     "fileName":self.name,"fileSizeBytes":self.size}
        self.submission={"id":"417738","softwarePackageId":"884346","scanType":"ExtendedSoftwareScan",
                         "status":"Submitted","vulnerabilityScanEnabled":True,"sbomScanEnabled":True,
                         "securityScanEnabled":False}
        self.receipts=dict(zip(adapter.RESUME_RECEIPTS,(self.package,self.upload,self.submission)))
        self.cred=patch.dict(os.environ,{"REPOSITORY":REPOSITORY,"BRANCH":BRANCH,"COMMIT":self.sha,
                                        "JOB_NAME":JOB,"JENKINS_HOME":str(self.root),"BUILD_NUMBER":"4"})
        self.cred.start()
        self.addCleanup(self.cred.stop)
        self.builds=self.root/"jobs"/JOB/"builds"
        self.builds.mkdir(parents=True)
        self.archive=self.builds/"3/archive/source/evidence"
        self.archive.mkdir(parents=True)
        for name,data in self.receipts.items():
            (self.archive/name).write_text(json.dumps(data))
        self.write_metadata()

    def test_recovery_restores_exact_original_receipts(self):
        with patch.object(run_stage,"SOURCE",self.source):
            self.assertTrue(run_stage.restore_recovery(self.sha,LEGACY_TARGET))
        for name in self.receipts:
            self.assertEqual((self.source/"evidence"/name).read_bytes(),(self.archive/name).read_bytes())

    def test_resume_downloads_and_preserves_hash_without_upload(self):
        with patch.object(run_stage,"SOURCE",self.source):
            run_stage.restore_recovery(self.sha,LEGACY_TARGET)
        detail={**self.submission,"status":"Completed","files":[self.upload]}
        counts={k:0 for k in ("critical","high","medium","low","unknown","total")}
        summary={**self.submission,"status":"Completed","vulnerabilityCounts":counts}
        def download(package,scan,artifact,fmt,target):
            target.write_bytes((artifact+fmt).encode())
            sha,size=digest_file(target)
            return {"fileName":target.name,"fileSizeBytes":size,"checksum":sha}
        with contextlib.ExitStack() as m:
            m.enter_context(patch.object(adapter,"sodiacs_connection",return_value=("https://demo.sodiacs.com/WebAPI","test-key")))
            forbidden=[m.enter_context(patch.object(Sodiacs,method,side_effect=AssertionError("Unexpected write")))
                       for method in ("create_package","upload","start_scan")]
            poll=m.enter_context(patch.object(Sodiacs,"wait_scan",return_value=detail))
            m.enter_context(patch.object(Sodiacs,"scan_summary",return_value=summary))
            dl=m.enter_context(patch.object(Sodiacs,"download_scan",side_effect=download))
            adapter.resume_scan()
            poll.assert_called_once_with("884346","417738",seconds=1200)
            self.assertEqual(dl.call_count,4)
            for item in forbidden:item.assert_not_called()
        report=json.loads(pathlib.Path("evidence/scan-report.json").read_text())
        self.assertEqual(report["source"]["sha256"],self.digest)
        self.assertEqual(report["scanId"],"417738")
        self.assertEqual(len(report["artifacts"]),4)

    def test_wrong_digest_is_rejected_before_any_network_call(self):
        self.package["sourceChecksum"]="1"*64
        self.upload["checksum"]="1"*64
        for name,data in self.receipts.items():(self.archive/name).write_text(json.dumps(data))
        with patch.object(run_stage,"SOURCE",self.source):
            run_stage.restore_recovery(self.sha,LEGACY_TARGET)
        with patch.object(adapter,"sodiacs_connection") as connection,self.assertRaisesRegex(APIError,"ZIP differs"):
            adapter.resume_scan()
        connection.assert_not_called()

    def test_missing_receipt_or_completed_index_cannot_fall_back_to_upload(self):
        (self.archive/"scan-submission.json").unlink()
        with self.assertRaises(LiveError):run_stage.find_recovery(self.sha,LEGACY_TARGET,before="4")
        (self.archive/"scan-submission.json").write_text(json.dumps(self.submission))
        (self.archive/"scan-report.json").write_text("{}")
        self.previous_log(b"LIVE_STAGE|SCAN_COMPLETE\nLIVE_STAGE|APPROVED\nLIVE_STAGE|SIGNING\nFinished: FAILURE\n")
        with self.assertRaisesRegex(LiveError,"Completed scan evidence"):run_stage.find_recovery(self.sha,LEGACY_TARGET,before="4")

    def write_metadata(self,target=LEGACY_TARGET):
        params={"COMMIT_SHA":self.sha,"REPOSITORY":target.repository,"BRANCH":target.branch}
        self_xml="<flow-build>"+"".join(
            "<hudson.model.StringParameterValue><name>"+k+"</name><value>"+v+
            "</value></hudson.model.StringParameterValue>" for k,v in params.items())+"</flow-build>"
        (self.builds/"3/build.xml").write_text(self_xml)

    def previous_log(self,raw):
        self.write_metadata()
        (self.builds/"3/log").write_bytes(raw)

    def test_completed_scan_only_build_can_resume_for_first_signing(self):
        (self.archive/"scan-report.json").write_text("{}")
        self.previous_log(b"LIVE_STAGE|SCAN_COMPLETE\nLive stage failed: Signing not opted in; scan evidence retained\nFinished: FAILURE\n")
        with patch.object(run_stage,"SOURCE",self.source):
            with self.assertRaisesRegex(LiveError,"Enable live PRiSM signing"):
                run_stage.restore_recovery(self.sha,LEGACY_TARGET)
            self.assertFalse((self.source/"evidence").exists())
            self.assertTrue(run_stage.restore_recovery(self.sha,LEGACY_TARGET,signing_enabled=True))
        self.assertEqual({p.name for p in (self.source/"evidence").iterdir()},set(adapter.RESUME_RECEIPTS))

    def test_completed_scan_recovery_refuses_ambiguous_prior_signing(self):
        (self.archive/"scan-report.json").write_text("{}")
        for marker in (b"LIVE_STAGE|WAITING_APPROVAL",b"LIVE_STAGE|APPROVED",b"LIVE_STAGE|SIGNING",b"PRISM_EVENT|"):
            with self.subTest(marker=marker):
                self.previous_log(b"LIVE_STAGE|SCAN_COMPLETE\nLive stage failed: Signing not opted in; scan evidence retained\n"+marker+b"\nFinished: FAILURE\n")
                with self.assertRaisesRegex(LiveError,"Completed scan evidence"):
                    run_stage.find_recovery(self.sha,LEGACY_TARGET,before="4")
        self.previous_log(b"LIVE_STAGE|SCAN_COMPLETE\nLive stage failed: Signing not opted in; scan evidence retained\nFinished: FAILURE\n")
        (self.archive.parent/"signing").mkdir()
        with self.assertRaisesRegex(LiveError,"Previous signing evidence"):
            run_stage.find_recovery(self.sha,LEGACY_TARGET,before="4")

    def test_new_commit_no_recovery_and_prior_missing_archive_blocks(self):
        self.write_metadata()
        self.assertIsNone(run_stage.find_recovery("b"*40,LEGACY_TARGET,before="4"))
        (self.archive/"package.json").unlink()
        with self.assertRaisesRegex(LiveError,"no package receipt"):run_stage.find_recovery(self.sha,LEGACY_TARGET,before="4")

    def test_identical_sha_in_other_repository_or_branch_does_not_resume(self):
        for other in (Target("other/fork",BRANCH),Target(REPOSITORY,"release/v2")):
            with self.subTest(target=other):
                self.assertIsNone(run_stage.find_recovery(self.sha,other,before="4"))
        # A package receipt from another repo cannot override the trusted
        # Jenkins build parameters, even if the source SHA matches.
        self.package["repository"]="other/fork"
        (self.archive/"package.json").write_text(json.dumps(self.package))
        with self.assertRaisesRegex(LiveError,"wrong repository/branch/commit"):
            run_stage.find_recovery(self.sha,LEGACY_TARGET,before="4")

    def test_recovery_status_is_read_only(self):
        with patch.object(run_stage,"SOURCE",self.source):
            run_stage.recovery_status(self.sha,LEGACY_TARGET)
        self.assertFalse((self.source/"evidence").exists())

if __name__=="__main__":
    unittest.main()
