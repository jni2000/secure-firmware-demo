"""Smoke-test the local HTTP server via loopback. No external calls."""
import http.client
import json
import pathlib
import socket
import subprocess
import sys
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

class LocalServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            cls.port = probe.getsockname()[1]
        cls.process = subprocess.Popen(
            [sys.executable, str(ROOT / "serve.py"), "--port", str(cls.port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=ROOT)
        for _ in range(60):
            if cls.process.poll() is not None:
                raise RuntimeError("Local demo server exited")
            try:
                if cls.get("/healthz")[0] == 200:
                    return
            except OSError:
                time.sleep(0.05)
        cls.tearDownClass()
        raise RuntimeError("Local demo server did not start")

    @classmethod
    def tearDownClass(cls):
        cls.process.terminate()
        try:
            cls.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            cls.process.kill()
            cls.process.wait()

    @classmethod
    def get(cls, path, method="GET"):
        conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=3)
        try:
            conn.request(method, path)
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            conn.close()

    def test_health(self):
        status, headers, body = self.get("/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["mode"], "simulation")
        self.assertIn("connect-src 'self'", headers["Content-Security-Policy"])

    def test_dashboard_assets(self):
        status, _, body = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn(b"Firmware Release Control", body)
        self.assertIn(b"Developer terminal",body)
        self.assertIn(b"Software customer terminal",body)
        self.assertIn(b"notificationIndicator",body)
        self.assertNotIn(b"Run demo pipeline",body)
        self.assertNotIn(b"app.js",body)
        for asset in ("/manual.js", "/manual.css", "/style.css", "/integration/Jenkinsfile",
                      "/integration/secure-release.yml", "/integration-kit.zip"):
            self.assertEqual(self.get(asset)[0], 200, asset)

    def test_only_web_files(self):
        self.assertEqual(self.get("/serve.py")[0], 404)
        self.assertEqual(self.get("/integration/")[0], 404)
        self.assertEqual(self.get("/../serve.py")[0], 404)

    def test_health_head(self):
        status, _, body = self.get("/healthz", "HEAD")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")

if __name__ == "__main__":
    unittest.main(verbosity=2)
