"""Loopback WebSocket/PTY tests with a fixed test process, not a real SSH target."""
import asyncio,json,pathlib,sys,tempfile,unittest
from unittest.mock import patch
from aiohttp import ClientSession,WSMsgType,WSServerHandshakeError
from aiohttp.test_utils import TestServer
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/"terminal"))
from local_config import Configuration,ConfigError
from gateway import make_app,ssh_command,get_token

TEST_TOKEN="local-test-unlock-token-not-a-real-secret"

class GatewayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=ROOT/"tests")
        self.folder=pathlib.Path(self.temp.name)
        d=json.loads((ROOT/"config.example.json").read_text())
        self.path=self.folder/"config.json";self.path.write_text(json.dumps(d))
        secret=self.folder/"terminal-secrets";secret.mkdir(mode=0o700)
        files={"access_token":TEST_TOKEN,"developer_key":"not a real key","developer_known_hosts":"not a real known hosts entry",
               "customer_key":"not a real key","customer_known_hosts":"not a real known hosts entry"}
        for n,contents in files.items():
            p=secret/n;p.write_text(contents);p.chmod(0o600)
        self.cfg=Configuration(self.path)
        self.server=TestServer(make_app(self.cfg))
        await self.server.start_server()
        self.origin=str(self.server.make_url("")).rstrip("/")
        self.cfg.data["terminal_gateway"]["browser_url"]=self.origin
        self.client=ClientSession()
    async def asyncTearDown(self):
        await self.client.close();await self.server.close();self.temp.cleanup()

    async def test_fixed_profiles_and_host_key_validation(self):
        dev=ssh_command(self.cfg,"developer")
        cust=ssh_command(self.cfg,"customer")
        self.assertIn("StrictHostKeyChecking=yes",dev)
        self.assertIn("BatchMode=yes",dev)
        self.assertIn("ForwardAgent=no",dev)
        self.assertTrue(dev[-1].startswith("developer@"))
        self.assertTrue(cust[-1].startswith("customer@"))
        self.assertNotIn(TEST_TOKEN,str(dev))
        with self.assertRaises(ConfigError): ssh_command(self.cfg,"arbitrary")
        (self.folder/"terminal-secrets/customer_key").chmod(0o644)
        with self.assertRaises(ConfigError): ssh_command(self.cfg,"customer")

    async def test_websocket_unlock_and_origin(self):
        url=self.server.make_url("/ws/developer")
        with self.assertRaises(WSServerHandshakeError):
            await self.client.ws_connect(url,headers={"Origin":"http://evil.example"})
        ws=await self.client.ws_connect(url,headers={"Origin":self.origin})
        await ws.send_json({"token":"wrong","cols":80,"rows":24})
        result=await ws.receive_json(timeout=3)
        self.assertEqual(result["status"],"error")
        await ws.close()

    async def test_real_pty_input_output_behind_authorized_test_session(self):
        # The mocked argv is test-only; production always uses ssh_command's fixed profile.
        with patch("gateway.ssh_command",return_value=["/bin/sh","-c","printf 'PTY_READY\\n'; read x; printf 'INPUT:%s\\n' \"$x\""]):
            ws=await self.client.ws_connect(self.server.make_url("/ws/customer"),headers={"Origin":self.origin})
            await ws.send_json({"token":TEST_TOKEN,"cols":80,"rows":24})
            self.assertEqual((await ws.receive_json(timeout=4))["status"],"connecting")
            chunks=b""
            for _ in range(8):
                msg=await ws.receive(timeout=4)
                if msg.type==WSMsgType.BINARY: chunks+=msg.data
                if b"PTY_READY" in chunks: break
            self.assertIn(b"PTY_READY",chunks)
            await ws.send_bytes(b"manual test\n")
            for _ in range(12):
                msg=await ws.receive(timeout=4)
                if msg.type==WSMsgType.BINARY: chunks+=msg.data
                if b"INPUT:manual test" in chunks: break
            self.assertIn(b"INPUT:manual test",chunks)
            await ws.close()
if __name__=="__main__": unittest.main(verbosity=2)
