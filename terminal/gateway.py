#!/usr/bin/env python3
"""Local-only, explicitly unlocked SSH/PTY gateway for two fixed host profiles.

No arbitrary host, port, user, command, private key or shell argument may be supplied
by the web client. Terminal input is forwarded to the already-authorized remote
SSH session. No terminal contents, unlock tokens or key contents are logged. An explicit
local-only demo option permits one-click unlock without sending the token to the browser.
"""
from __future__ import annotations
import asyncio
import errno
import fcntl
import hmac
import json
import os
import pathlib
import pty
import signal
import struct
import sys
import termios
import time
from urllib.parse import urlsplit

from aiohttp import web, WSMsgType
from local_config import Configuration, ConfigError

WEB=pathlib.Path(__file__).resolve().parent/"web"
ROLES={"developer":"development","customer":"customer"}
MAX_SESSIONS=2
SESSIONS: set[str]=set()
SESSION_LIMIT_SECONDS=3600
AUTH_FAILURES: list[float]=[]
CONFIG_KEY=web.AppKey("config",Configuration)

def size(value, default, minimum, maximum):
    return max(minimum,min(maximum,value)) if type(value) is int else default

def ssh_command(config,role):
    """Construct fixed SSH argv after checking configured identities and host keys."""
    if role not in ROLES: raise ConfigError("Unknown terminal role")
    section=ROLES[role]
    profile=config.data[section]
    if not config.secret_present(section,"known_hosts_file"):
        raise ConfigError(f"{role}: known_hosts_file missing, unreadable or permissions must be 0600/0400")
    known=str(config.secret_path(section,"known_hosts_file"))
    argv=["/usr/bin/ssh","-F","/dev/null","-tt",
          "-o","StrictHostKeyChecking=yes","-o",f"UserKnownHostsFile={known}",
          "-o","GlobalKnownHostsFile=/dev/null","-o","IdentitiesOnly=yes",
          "-o","ForwardAgent=no","-o","ForwardX11=no","-o","ClearAllForwardings=yes",
          "-o","PermitLocalCommand=no","-o","EscapeChar=none",
          "-o","ServerAliveInterval=30","-o","ServerAliveCountMax=3","-o","ConnectTimeout=10"]
    if profile["ssh_auth"]=="password":
        # OpenSSH prompts through its controlling PTY; no password is
        # collected by a web form or stored in config, argv, or environment.
        argv += ["-o","BatchMode=no","-o","PubkeyAuthentication=no",
                 "-o","PasswordAuthentication=yes","-o","KbdInteractiveAuthentication=yes",
                 "-o","PreferredAuthentications=keyboard-interactive,password",
                 "-o","NumberOfPasswordPrompts=3"]
    elif profile["ssh_auth"]=="key":
        if not config.secret_present(section,"ssh_key_file"):
            raise ConfigError(f"{role}: ssh_key_file missing, unreadable or permissions must be 0600/0400")
        key=str(config.secret_path(section,"ssh_key_file"))
        argv += ["-o","BatchMode=yes","-o","PasswordAuthentication=no",
                 "-o","KbdInteractiveAuthentication=no","-i",key]
    else:
        raise ConfigError("Invalid SSH authentication mode")
    return argv+["-p",str(profile["ssh_port"]),"--",profile["ssh_user"]+"@"+profile["ip"]]

def get_token(config):
    if not config.secret_present("terminal_gateway","access_token_file"):
        raise ConfigError("Terminal unlock token missing or permissions must be 0600/0400")
    token=config.secret_path("terminal_gateway","access_token_file").read_text(encoding="utf-8").strip()
    if not 24<=len(token)<=256 or any(ord(c)<33 or ord(c)>126 for c in token):
        raise ConfigError("Invalid terminal unlock token; run setup.sh")
    return token

class Pty:
    def __init__(self,argv,cols,rows):
        # Linux pty.fork provides a true controlling terminal. The child execs
        # the fixed OpenSSH executable immediately, never a shell command.
        self.pid,self.fd=pty.fork()
        if self.pid==0:
            try:
                env={"PATH":"/usr/bin:/bin","TERM":"xterm-256color","LANG":"C.UTF-8","HOME":"/tmp"}
                os.execve(argv[0],argv,env)
            except BaseException:
                os.write(2,b"Unable to start SSH client.\r\n")
                os._exit(127)
        os.set_blocking(self.fd,False)
        self.resize(cols,rows)
        self.closed=False

    def resize(self,cols,rows):
        if type(cols) is not int or type(rows) is not int: return
        fcntl.ioctl(self.fd,termios.TIOCSWINSZ,struct.pack("HHHH",size(rows,24,5,150),size(cols,80,20,400),0,0))

    async def read(self):
        loop=asyncio.get_running_loop()
        while True:
            try:
                return os.read(self.fd,16384)
            except BlockingIOError:
                ready=loop.create_future()
                def wake():
                    if not ready.done(): ready.set_result(None)
                loop.add_reader(self.fd,wake)
                try: await ready
                finally: loop.remove_reader(self.fd)
            except OSError as exc:
                if exc.errno in (errno.EIO,errno.EBADF): return b""
                raise

    async def write(self,data):
        view=memoryview(data)
        while view:
            try:
                n=os.write(self.fd,view)
                view=view[n:]
            except BlockingIOError:
                await asyncio.sleep(0.01)

    async def close(self):
        if self.closed: return
        self.closed=True
        try: os.close(self.fd)
        except OSError: pass
        # Clean up the client and any associated process group; SSH closing does
        # not forcibly terminate independent jobs the user started on the host.
        for sig in (signal.SIGHUP,signal.SIGTERM,signal.SIGKILL):
            try:
                pid,_=os.waitpid(self.pid,os.WNOHANG)
                if pid: return
                os.killpg(self.pid,sig)
            except (ProcessLookupError,ChildProcessError): break
            for _ in range(10):
                try:
                    if os.waitpid(self.pid,os.WNOHANG)[0]: return
                except ChildProcessError: return
                await asyncio.sleep(.05)
        try: os.waitpid(self.pid,os.WNOHANG)
        except ChildProcessError: pass

def gateway_origin(config):
    parsed=urlsplit(config.data["terminal_gateway"]["browser_url"])
    return parsed.scheme+"://"+parsed.netloc

def local_click_allowed(request):
    """Opt-in only; validate the actual TCP peer, not a forwarded IP header.

    This deliberately trusts all local clients in a single-user lab. Never
    enable it when forwarding or reverse-proxying the gateway to other users.
    """
    if os.environ.get("TERMINAL_LOCAL_CLICK_UNLOCK")!="1":
        return False
    config=request.app[CONFIG_KEY]
    # Avoid granting click-unlock in a dashboard frame configured for a LAN or
    # remote browser origin. The gateway itself already binds IPv4 loopback.
    loopback={"127.0.0.1","localhost"}
    if urlsplit(gateway_origin(config)).hostname not in loopback:
        return False
    if any(urlsplit(origin).hostname not in loopback for origin in config.data["dashboard"]["allowed_origins"]):
        return False
    if any(name.lower()=="forwarded" or name.lower().startswith("x-forwarded-") for name in request.headers):
        return False
    peer=request.transport.get_extra_info("peername") if request.transport else None
    return isinstance(peer,tuple) and bool(peer) and peer[0]=="127.0.0.1"

async def unlock_options(request):
    # Capability only: never return the private token or a derived credential.
    return web.json_response({"local_click_unlock":local_click_allowed(request)})

@web.middleware
async def headers(request,handler):
    config=request.app[CONFIG_KEY]
    expected=urlsplit(gateway_origin(config)).netloc
    # Fixed loopback listener plus exact Host/Origin guards prevent DNS rebinding.
    if request.headers.get("Host")!=expected:
        return web.Response(status=403,text="Terminal host not allowed")
    if not config.data["terminal_gateway"]["enabled"]:
        return web.Response(status=503,text="Terminal gateway disabled in config")
    resp=await handler(request)
    if not resp.prepared:
        origins=" ".join(config.data["dashboard"]["allowed_origins"])
        ws=gateway_origin(config).replace("http:","ws:",1)
        resp.headers["Content-Security-Policy"]=f"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' {ws}; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors {origins}"
        resp.headers["Cache-Control"]="no-store"
        resp.headers["Referrer-Policy"]="no-referrer"
        resp.headers["X-Content-Type-Options"]="nosniff"
    return resp

async def terminal_page(request):
    if request.match_info["role"] not in ROLES: raise web.HTTPNotFound()
    return web.FileResponse(WEB/"index.html")

async def terminal_ws(request):
    config=request.app[CONFIG_KEY]
    role=request.match_info["role"]
    if role not in ROLES: raise web.HTTPNotFound()
    if request.headers.get("Origin")!=gateway_origin(config): raise web.HTTPForbidden()
    now=time.monotonic()
    AUTH_FAILURES[:]=[x for x in AUTH_FAILURES if now-x<60]
    if len(AUTH_FAILURES)>=5: raise web.HTTPTooManyRequests(text="Too many unlock attempts; wait one minute")
    ws=web.WebSocketResponse(heartbeat=20,max_msg_size=65536,compress=False)
    await ws.prepare(request)
    proc=None
    acquired=False
    try:
        try:
            msg=await asyncio.wait_for(ws.receive(),15)
            if msg.type!=WSMsgType.TEXT: raise ValueError("Expected unlock request")
            hello=json.loads(msg.data)
            if not isinstance(hello,dict):
                raise ValueError("Invalid unlock")
            if set(hello)=={"token","cols","rows"} and isinstance(hello["token"],str):
                if not hmac.compare_digest(hello["token"].encode(),get_token(config).encode()):
                    AUTH_FAILURES.append(time.monotonic())
                    await ws.send_json({"status":"error","message":"Incorrect unlock token"})
                    return ws
            elif set(hello)=={"local_unlock","cols","rows"} and hello["local_unlock"] is True:
                if not local_click_allowed(request):
                    AUTH_FAILURES.append(time.monotonic())
                    await ws.send_json({"status":"error","message":"Local click unlock disabled; use the manual token"})
                    return ws
                # The gateway alone reads and validates the configured token file.
                # The explicit local-only opt-in substitutes for typing the token;
                # no token or derivative is returned to the client.
                get_token(config)
            else:
                raise ValueError("Invalid unlock")
        except (asyncio.TimeoutError,ValueError,ConfigError,UnicodeError,OSError):
            AUTH_FAILURES.append(time.monotonic())
            await ws.send_json({"status":"error","message":"Unlock failed; check the local token file"})
            return ws
        if role in SESSIONS or len(SESSIONS)>=MAX_SESSIONS:
            await ws.send_json({"status":"error","message":"A session for this role is already active"})
            return ws
        try: argv=ssh_command(config,role)
        except ConfigError as exc:
            await ws.send_json({"status":"error","message":str(exc)})
            return ws
        SESSIONS.add(role); acquired=True
        proc=Pty(argv,size(hello["cols"],80,20,400),size(hello["rows"],24,5,150))
        # "connecting" means an SSH client has launched, not that authentication succeeded.
        await ws.send_json({"status":"connecting","message":"SSH client launched. Enter your SSH password if prompted. Confirm the remote shell before continuing."})
        async def output():
            while True:
                chunk=await proc.read()
                if not chunk: return
                await ws.send_bytes(chunk)
        async def input_data():
            async for event in ws:
                if event.type==WSMsgType.BINARY:
                    await asyncio.wait_for(proc.write(event.data),5)
                elif event.type==WSMsgType.TEXT:
                    try:
                        cmd=json.loads(event.data)
                        if not isinstance(cmd,dict): continue
                        if cmd.get("type")=="resize": proc.resize(cmd.get("cols"),cmd.get("rows"))
                        elif cmd.get("type")=="disconnect": return
                    except (ValueError,OSError): pass
                elif event.type in (WSMsgType.CLOSE,WSMsgType.ERROR): return
        tasks={asyncio.create_task(output()),asyncio.create_task(input_data())}
        try: await asyncio.wait(tasks,timeout=SESSION_LIMIT_SECONDS,return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks: task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
    except (ConnectionError,asyncio.CancelledError,OSError):
        pass
    finally:
        if proc: await proc.close()
        if acquired: SESSIONS.discard(role)
        if not ws.closed:
            try:
                await ws.send_json({"status":"closed","message":"Session closed. Reconnect if needed."})
                await ws.close()
            except ConnectionError: pass
    return ws

def make_app(config):
    app=web.Application(middlewares=[headers],client_max_size=65536)
    app[CONFIG_KEY]=config
    app.router.add_get("/terminal/{role}",terminal_page)
    app.router.add_get("/unlock-options",unlock_options)
    app.router.add_get("/ws/{role}",terminal_ws)
    app.router.add_static("/assets/",WEB,show_index=False,follow_symlinks=False)
    return app

def main():
    try: c=Configuration()
    except ConfigError as exc: raise SystemExit(str(exc))
    url=urlsplit(gateway_origin(c))
    # Always bind IPv4 loopback; never trust arbitrary listen addresses.
    web.run_app(make_app(c),host="127.0.0.1",port=url.port,access_log=None,print=lambda x:print("Terminal gateway: "+x,flush=True))
if __name__=="__main__": main()
