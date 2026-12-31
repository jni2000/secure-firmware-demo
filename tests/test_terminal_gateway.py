"""Loopback WebSocket/PTY tests with a fixed test process, not a real SSH target."""
import asyncio,json,os,pathlib,sys,tempfile,unittest,subprocess
from unittest.mock import patch
from aiohttp import ClientSession,WSMsgType,WSServerHandshakeError
from aiohttp.test_utils import TestServer
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/"terminal"))
from local_config import Configuration,ConfigError
from gateway import make_app,ssh_command,get_token,AUTH_FAILURES,local_click_allowed
from migrate_ssh_password import migrate

TEST_TOKEN="local-test-unlock-token-not-a-real-secret"

class GatewayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        AUTH_FAILURES.clear()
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

    async def test_password_profiles_and_host_key_validation(self):
        for section,role in (("development","developer"),("customer","customer")):
            argv=ssh_command(self.cfg,role)
            self.assertIn("StrictHostKeyChecking=yes",argv)
            self.assertIn("BatchMode=no",argv)
            self.assertIn("PasswordAuthentication=yes",argv)
            self.assertIn("PubkeyAuthentication=no",argv)
            self.assertIn("ForwardAgent=no",argv)
            self.assertIn("EscapeChar=none",argv)
            self.assertNotIn("-i",argv)
            self.assertTrue(argv[-1].startswith(role+"@"))
            self.assertNotIn(TEST_TOKEN,str(argv))
            # Ask actual OpenSSH to parse the generated options, without connecting.
            result=subprocess.run([argv[0],"-G",*argv[1:]],capture_output=True,text=True,check=True)
            self.assertIn("passwordauthentication yes",result.stdout)
            self.assertRegex(result.stdout,r"(?m)^pubkeyauthentication (no|false)$")
            self.assertIn("batchmode no",result.stdout)
            self.assertIn("kbdinteractiveauthentication yes",result.stdout)
        with self.assertRaises(ConfigError): ssh_command(self.cfg,"arbitrary")
        (self.folder/"terminal-secrets/customer_known_hosts").chmod(0o644)
        with self.assertRaises(ConfigError): ssh_command(self.cfg,"customer")

    async def test_old_key_config_and_password_migration(self):
        old=json.loads(self.path.read_text())
        for section,role in (("development","developer"),("customer","customer")):
            old[section].pop("ssh_auth")
            old[section]["ssh_key_file"]="terminal-secrets/"+role+"_key"
        old["github"]["repository"]="actual-software"
        original=json.dumps(old).encode()
        self.path.write_bytes(original)
        legacy=Configuration(self.path)
        self.assertEqual(legacy.data["development"]["ssh_auth"],"key")
        self.assertIn("BatchMode=yes",ssh_command(legacy,"developer"))
        self.assertIn("PasswordAuthentication=no",ssh_command(legacy,"developer"))
        (self.folder/"terminal-secrets/customer_key").chmod(0o644)
        with self.assertRaises(ConfigError): ssh_command(legacy,"customer")
        migrate(self.path,developer_user="ubuntu-dev")
        migrated=Configuration(self.path)
        self.assertEqual(migrated.data["development"]["ssh_user"],"ubuntu-dev")
        self.assertEqual(migrated.data["customer"]["ssh_user"],old["customer"]["ssh_user"])
        for role in ("development","customer"):
            self.assertEqual(migrated.data[role]["ssh_auth"],"password")
            self.assertEqual(migrated.data[role]["ssh_key_file"],"")
            self.assertEqual(migrated.data[role]["ip"],old[role]["ip"])
        for section in ("github","prism","sodiacs","jenkins","terminal_gateway"):
            self.assertEqual(migrated.data[section],old[section])
        backup=self.path.with_name(self.path.name+".pre-password")
        self.assertEqual(backup.read_bytes(),original)
        self.assertEqual(backup.stat().st_mode & 0o777,0o600)
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
        migrate(self.path)
        self.assertEqual(backup.read_bytes(),original)
        self.assertIn("BatchMode=no",ssh_command(migrated,"customer"))
        bad=migrated.data
        bad["development"]["ssh_auth"]="arbitrary"
        self.path.write_text(json.dumps(bad))
        with self.assertRaises(ConfigError): Configuration(self.path)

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
    async def test_local_click_disabled_by_default_manual_still_works(self):
        with patch.dict(os.environ,{"TERMINAL_LOCAL_CLICK_UNLOCK":"0"}):
            async with self.client.get(self.server.make_url("/unlock-options")) as response:
                self.assertEqual(await response.json(),{"local_click_unlock":False})
            with patch("gateway.ssh_command") as spawn:
                ws=await self.client.ws_connect(self.server.make_url("/ws/developer"),headers={"Origin":self.origin})
                await ws.send_json({"local_unlock":True,"cols":80,"rows":24})
                self.assertEqual((await ws.receive_json(timeout=3))["status"],"error")
                spawn.assert_not_called()
                await ws.close()
            with patch("gateway.ssh_command",return_value=["/bin/sh","-c","sleep 1"]):
                ws=await self.client.ws_connect(self.server.make_url("/ws/developer"),headers={"Origin":self.origin})
                await ws.send_json({"token":TEST_TOKEN,"cols":80,"rows":24})
                self.assertEqual((await ws.receive_json(timeout=3))["status"],"connecting")
                await ws.close()

    async def test_local_click_two_roles_and_no_token_exposure(self):
        with patch.dict(os.environ,{"TERMINAL_LOCAL_CLICK_UNLOCK":"1"}):
            async with self.client.get(self.server.make_url("/unlock-options")) as response:
                raw=await response.text()
                self.assertEqual(json.loads(raw),{"local_click_unlock":True})
                self.assertNotIn(TEST_TOKEN,raw)
                self.assertEqual(response.headers.get("Cache-Control"),"no-store")
            with patch("gateway.ssh_command",return_value=["/bin/sh","-c","sleep 2"]) as spawn:
                for role in ("developer","customer"):
                    ws=await self.client.ws_connect(self.server.make_url("/ws/"+role),headers={"Origin":self.origin})
                    await ws.send_json({"local_unlock":True,"cols":80,"rows":24})
                    message=await ws.receive_json(timeout=3)
                    self.assertEqual(message["status"],"connecting")
                    self.assertNotIn(TEST_TOKEN,json.dumps(message))
                    self.assertEqual(spawn.call_args.args[1],role)
                    await ws.close()

    async def test_local_click_rejects_cross_origin_and_forwarded_requests(self):
        with patch.dict(os.environ,{"TERMINAL_LOCAL_CLICK_UNLOCK":"1"}):
            for headers in ({"Origin":"http://evil.example"},
                            {"Origin":self.origin,"Host":"bad.example"}):
                with self.assertRaises(WSServerHandshakeError):
                    await self.client.ws_connect(self.server.make_url("/ws/developer"),headers=headers)
            with patch("gateway.ssh_command") as spawn:
                ws=await self.client.ws_connect(self.server.make_url("/ws/developer"),
                    headers={"Origin":self.origin,"X-Forwarded-For":"127.0.0.1"})
                await ws.send_json({"local_unlock":True,"cols":80,"rows":24})
                self.assertEqual((await ws.receive_json(timeout=3))["status"],"error")
                spawn.assert_not_called()
                await ws.close()

    async def test_local_click_disallowed_if_dashboard_accepts_remote_origin(self):
        self.cfg.data["dashboard"]["allowed_origins"].append("http://192.168.0.10:8088")
        with patch.dict(os.environ,{"TERMINAL_LOCAL_CLICK_UNLOCK":"1"}):
            async with self.client.get(self.server.make_url("/unlock-options")) as response:
                self.assertEqual(await response.json(),{"local_click_unlock":False})
            with patch("gateway.ssh_command") as spawn:
                ws=await self.client.ws_connect(self.server.make_url("/ws/customer"),headers={"Origin":self.origin})
                await ws.send_json({"local_unlock":True,"cols":80,"rows":24})
                self.assertEqual((await ws.receive_json(timeout=3))["status"],"error")
                spawn.assert_not_called()
                await ws.close()

    async def test_local_click_requires_private_valid_token_file(self):
        token_file=self.folder/"terminal-secrets/access_token"
        with patch.dict(os.environ,{"TERMINAL_LOCAL_CLICK_UNLOCK":"1"}),patch("gateway.ssh_command") as spawn:
            for mode,body in ((0o644,TEST_TOKEN),(0o600,"bad")):
                token_file.write_text(body)
                token_file.chmod(mode)
                ws=await self.client.ws_connect(self.server.make_url("/ws/developer"),headers={"Origin":self.origin})
                await ws.send_json({"local_unlock":True,"cols":80,"rows":24})
                self.assertEqual((await ws.receive_json(timeout=3))["status"],"error")
                spawn.assert_not_called()
                await ws.close()
            token_file.unlink()
            ws=await self.client.ws_connect(self.server.make_url("/ws/developer"),headers={"Origin":self.origin})
            await ws.send_json({"local_unlock":True,"cols":80,"rows":24})
            self.assertEqual((await ws.receive_json(timeout=3))["status"],"error")
            spawn.assert_not_called()
            await ws.close()

    async def test_only_real_loopback_peer_permitted(self):
        from unittest.mock import Mock
        request=Mock()
        request.app={__import__("gateway").CONFIG_KEY:self.cfg}
        request.headers={}
        with patch.dict(os.environ,{"TERMINAL_LOCAL_CLICK_UNLOCK":"1"}):
            for peer,expected in [(("127.0.0.1",1234),True),(("192.168.0.5",1234),False),(None,False)]:
                request.transport.get_extra_info.return_value=peer
                self.assertEqual(local_click_allowed(request),expected)

    async def test_interactive_password_prompt_no_echo(self):
        # Test Python's no-echo PTY prompt, not authentication against a live sshd.
        password=b"test-only-password"
        with patch("gateway.ssh_command",return_value=[sys.executable,"-c",
                "import getpass; p=getpass.getpass('Password: '); print('AUTH_OK' if p=='test-only-password' else 'AUTH_FAILED')"]):
            ws=await self.client.ws_connect(self.server.make_url("/ws/developer"),headers={"Origin":self.origin})
            await ws.send_json({"token":TEST_TOKEN,"cols":80,"rows":24})
            self.assertEqual((await ws.receive_json(timeout=4))["status"],"connecting")
            chunks=b""
            while b"Password: " not in chunks:
                msg=await ws.receive(timeout=4)
                self.assertEqual(msg.type,WSMsgType.BINARY)
                chunks+=msg.data
            await ws.send_bytes(password+b"\n")
            while b"AUTH_OK" not in chunks:
                msg=await ws.receive(timeout=4)
                self.assertEqual(msg.type,WSMsgType.BINARY)
                chunks+=msg.data
            self.assertNotIn(password,chunks)
            await ws.close()

if __name__=="__main__": unittest.main(verbosity=2)
