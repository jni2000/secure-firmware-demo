"""The archive reader is limited to named evidence for an actual live build."""
import io
import unittest
from unittest.mock import Mock
from urllib.parse import urlencode
from jenkins_api import (JenkinsBridge, BridgeError, EvidenceError,
    LIVE_JOB, LIVE_EVIDENCE_PATHS, EVIDENCE_PDF_LIMIT, EVIDENCE_JSON_LIMIT)
from serve import DemoHandler

JSON_PATH = "source/evidence/vulns.json"
PDF_PATH = "source/evidence/vulns.pdf"

class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.bridge = object.__new__(JenkinsBridge)
        self.bridge.config = Mock(data={"github":{"account":"DemoOrg","repository":"other","branch":"release/v2"}})
        self.binding = [{"parameters":[{"name":"REPOSITORY","value":"demoorg/other"},
                                        {"name":"BRANCH","value":"release/v2"}]}]
        self.bridge._json = Mock(return_value={"number": 9, "actions":self.binding, "artifacts": [
            {"relativePath": JSON_PATH}, {"relativePath": PDF_PATH},
            {"relativePath": "source/secret.json"}]})
        self.bridge._request = Mock(return_value=(200, {}, b'{"test":true}'))

    def test_json_and_pdf(self):
        self.assertEqual(self.bridge.live_evidence("9", JSON_PATH),
                         ("vulns.json", "application/json", b'{"test":true}'))
        self.bridge._json.assert_called_once_with(LIVE_JOB+"/9/api/json?tree=number,actions[parameters[name,value]],artifacts[relativePath]")
        self.bridge._request.assert_called_once_with(LIVE_JOB+"/9/artifact/"+JSON_PATH,
                        limit=EVIDENCE_JSON_LIMIT, accept="application/json")
        self.bridge._request.return_value = (200, {}, b"%PDF-1.7\n")
        self.assertEqual(self.bridge.live_evidence("9", PDF_PATH),
                         ("vulns.pdf", "application/pdf", b"%PDF-1.7\n"))
        self.bridge._request.assert_called_with(LIVE_JOB+"/9/artifact/"+PDF_PATH,
                        limit=EVIDENCE_PDF_LIMIT, accept="application/pdf")

    def test_invalid_build_and_path(self):
        for build in ("0", "01", "-1", "lastBuild", "9/../../", "2147483648", "9?x=3", 9):
            with self.subTest(build=build), self.assertRaises(EvidenceError):
                self.bridge.live_evidence(build, JSON_PATH)
        for path in ("source/secret.json", "../vulns.json", "https://example.com/vulns.json",
                     "source/evidence/../vulns.json", JSON_PATH+"?x=1"):
            with self.subTest(path=path), self.assertRaises(EvidenceError):
                self.bridge.live_evidence("9", path)
        self.bridge._json.assert_not_called()
        self.bridge._request.assert_not_called()

    def test_exact_build_and_membership(self):
        for data in ({"number": 10, "artifacts":[{"relativePath": JSON_PATH}]},
                     {"number":9, "actions":self.binding, "artifacts":[]}, {"number":9,"actions":self.binding,"artifacts":None}):
            self.bridge._json.return_value=data
            with self.assertRaises(EvidenceError) as raised:
                self.bridge.live_evidence("9",JSON_PATH)
            self.assertEqual(raised.exception.status,404)
        self.bridge._request.assert_not_called()

    def test_reject_bad_content(self):
        for path,raw in ((JSON_PATH,b"<html>Login</html>"),
                         (JSON_PATH,b"\xff"),(PDF_PATH,b"<html>Login</html>"),
                         (PDF_PATH,b"")):
            with self.subTest(path=path,raw=raw):
                self.bridge._request.return_value=(200,{},raw)
                with self.assertRaises(EvidenceError) as raised:
                    self.bridge.live_evidence("9",path)
                self.assertEqual(raised.exception.status,502)

    def test_size_limit(self):
        self.bridge._request.side_effect=BridgeError("Jenkins response exceeded size limit")
        with self.assertRaises(EvidenceError) as raised:
            self.bridge.live_evidence("9",JSON_PATH)
        self.assertEqual(raised.exception.status,413)

    def test_handler_rejects_cross_site_and_duplicate_parameters(self):
        h=object.__new__(DemoHandler)
        h.headers={"Sec-Fetch-Site":"cross-site"}
        h._json=Mock()
        h.server=Mock(bridge=self.bridge)
        query=urlencode({"build":"9","path":JSON_PATH})
        h._live_evidence(query)
        self.assertEqual(h._json.call_args.args[1],403)
        h.headers={"Sec-Fetch-Site":"same-origin"}
        h._live_evidence(query+"&build=10")
        self.assertEqual(h._json.call_args.args[1],400)
        self.bridge._json.assert_not_called()

    def test_handler_returns_validated_bytes_as_attachment(self):
        h=object.__new__(DemoHandler)
        h.headers={"Sec-Fetch-Site":"same-origin"}
        h.server=Mock(bridge=self.bridge)
        h.send_response=Mock();h.send_header=Mock();h.end_headers=Mock()
        h.wfile=io.BytesIO()
        h._live_evidence(urlencode({"build":"9","path":JSON_PATH}))
        h.send_response.assert_called_once_with(200)
        h.send_header.assert_any_call("Content-Type","application/json; charset=utf-8")
        h.send_header.assert_any_call("Content-Disposition",'attachment; filename="vulns.json"')
        self.assertEqual(h.wfile.getvalue(),b'{"test":true}')

if __name__=="__main__":
    unittest.main()
