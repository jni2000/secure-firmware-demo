#!/usr/bin/env python3
"""Serve the local Secure Firmware Release Control demo (Python 3.9+; no dependencies).

This single-user demonstration server can connect to a configured Jenkins controller.
GitHub, vendor APIs and SSH are simulated. Bind to loopback by default; use an
SSH port forward or authenticated trusted HTTPS reverse proxy for remote access.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import time
import ssl
import sys
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

WEB = Path(__file__).resolve().parent / "web"
VERSION = "2.2.0-live-dashboard"
from local_config import Configuration, ConfigError
from jenkins_api import JenkinsBridge, BridgeError, EvidenceError
from urllib.parse import parse_qs

def listener_status(path=None, now=None, target=None):
    """Read a bounded, allowlisted snapshot, never the listener credential/state files."""
    path=Path(path or os.environ.get("FIRMWARE_LISTENER_STATUS",
                  str(WEB.parent/"runtime/listener-status/status.json")))
    unavailable={"phase":"unavailable","github":"unknown","jenkins":"unknown","events":[],
                 "interval_seconds":None,"updated_at":None,"last_poll_at":None,
                 "recorded_runs":None,"skipped_runs":None}
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size>65536:
            return unavailable
        with path.open("rb") as f: raw=f.read(65537)
        if len(raw)>65536: return unavailable
        data=json.loads(raw)
        if not isinstance(data,dict) or data.get("version")!=1: return unavailable
    except (OSError,ValueError): return unavailable
    if target is not None:
        repository,branch=target
        if data.get("repository")!=repository or data.get("branch")!=branch:
            return {**unavailable,"phase":"target_mismatch"}
    def choice(value,options,default):
        return value if isinstance(value,str) and value in options else default
    def integer(value,lo=0,hi=2**63-1):
        return value if type(value) is int and lo<=value<=hi else None
    current=int(time.time()) if now is None else now
    result=dict(unavailable)
    if target is not None: result.update(repository=repository,branch=branch)
    result["interval_seconds"]=integer(data.get("interval_seconds"),15,3600)
    result["updated_at"]=integer(data.get("updated_at"),1,current+15)
    result["last_poll_at"]=integer(data.get("last_poll_at"),1,current+15)
    result["recorded_runs"]=integer(data.get("recorded_runs"))
    result["skipped_runs"]=integer(data.get("skipped_runs"))
    result["phase"]=choice(data.get("phase"),{"starting","checking_jenkins","polling","submitting","listening","waiting_jenkins","error","stopped"},"unavailable")
    for name in ("github","jenkins"):
        result[name]=choice(data.get(name),{"unknown","checking","ready","unavailable"},"unknown")
    events=data.get("events")
    if isinstance(events,list):
        for event in events[-40:]:
            if not isinstance(event,dict): continue
            kind=choice(event.get("kind"),{"started","jenkins_ready","jenkins_unavailable","run_detected","queued","needs_reconciliation","poll_error","stopped"},None)
            stamp=integer(event.get("at"),1,current+15)
            if not kind or stamp is None: continue
            item={"kind":kind,"at":stamp}
            for field,pattern in (("run_id",r"[1-9][0-9]{0,18}"),("sha",r"[0-9a-f]{40}")):
                value=event.get(field)
                if isinstance(value,str) and re.fullmatch(pattern,value): item[field]=value
            for field,lo,hi in (("queue",1,2**63-1),("http_status",100,599)):
                value=integer(event.get(field),lo,hi)
                if value is not None: item[field]=value
            result["events"].append(item)
    age=current-(result["updated_at"] or 0)
    if result["phase"] in {"stopped","unavailable"}:
        result["github"]=result["jenkins"]="unknown"
    elif result["interval_seconds"] is None or result["updated_at"] is None or age>max(90,3*result["interval_seconds"]+30):
        result["phase"]="stale"
        result["github"]=result["jenkins"]="unknown"
    return result

class DemoHandler(SimpleHTTPRequestHandler):
    server_version = "FirmwareDemo/" + VERSION
    sys_version = ""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(WEB), **kwargs)

    def end_headers(self):
        # All assets are local. Inline styles are required by the dashboard,
        # but inline scripts and external connections are blocked. Frames are limited
        # to the terminal gateway and local PDF preview blobs.
        terminal_origin = self.server.config.data["terminal_gateway"]["browser_url"]
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; "
                         "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; frame-src 'self' blob: " + terminal_origin)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def list_directory(self, path):
        self.send_error(HTTPStatus.NOT_FOUND, "Directory listing disabled")
        return None

    def _health(self, head_only=False):
        payload = json.dumps({"status": "ok", "mode": "simulation", "version": VERSION}).encode()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if not head_only:
            self.wfile.write(payload)

    def _json(self, data, status=200):
        payload = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _allowed_host(self):
        try:
            h = urlsplit("//" + self.headers.get("Host", "")).hostname
            return h is not None and h in self.server.config.data["dashboard"]["allowed_hosts"]
        except ValueError:
            return False

    def _error(self, exc):
        if isinstance(exc,EvidenceError):
            self._json({"error":str(exc)},exc.status)
        elif isinstance(exc, (ConfigError, BridgeError)):
            self._json({"error": str(exc)}, 502)
        else:
            # Never forward secrets, request headers, response bodies, or raw exception details.
            self._json({"error": "Local controller operation failed; check configuration and logs"}, 502)

    def _live_evidence(self, query):
        # Local same-origin read only. Cross-site or cross-origin browser
        # requests are rejected; no CORS headers or credential exposure.
        if self.headers.get("Sec-Fetch-Site") not in (None,"same-origin","none"):
            self._json({"error":"Local origin required"},403)
            return
        try:
            params=parse_qs(query,keep_blank_values=True,max_num_fields=4)
            if set(params) not in ({"build","path"},{"build","path","target"}) or any(len(v)!=1 for v in params.values()):
                raise ValueError()
        except ValueError:
            self._json({"error":"Specify one live build and one evidence file"},400)
            return
        try:
            args=(params["build"][0],params["path"][0])
            name,mime,raw=self.server.bridge.live_evidence(*args,params["target"][0]) if "target" in params else self.server.bridge.live_evidence(*args)
        except Exception as exc:
            self._error(exc)
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type",mime+("; charset=utf-8" if mime=="application/json" else ""))
        # Direct navigation downloads rather than embedding arbitrary upstream
        # content. The modal fetches these validated bytes and previews them.
        self.send_header("Content-Disposition",f'attachment; filename="{name}"')
        self.send_header("Content-Length",str(len(raw)))
        self.end_headers()
        try: self.wfile.write(raw)
        except (BrokenPipeError,ConnectionResetError): pass

    def do_GET(self):
        if not self._allowed_host():
            self.send_error(HTTPStatus.FORBIDDEN, "Host not allowed")
            return
        p = urlsplit(self.path)
        if p.path == "/healthz":
            self._health()
        elif p.path == "/api/config":
            self._json({**self.server.config.public(),"demo_defaults":self.server.config.demo_defaults()})
        elif p.path == "/api/jenkins/check":
            try: self._json(self.server.bridge.check())
            except Exception as exc: self._error(exc)
        elif p.path == "/api/repositories":
            try: self._json(self.server.bridge.repositories())
            except Exception as exc: self._error(exc)
        elif p.path == "/api/listener/status":
            try: self._json(listener_status(target=self.server.bridge._live_target()))
            except Exception as exc: self._error(exc)
        elif p.path == "/api/jenkins/live-status":
            try:
                params=parse_qs(p.query,keep_blank_values=True,max_num_fields=2)
                if set(params) not in (set(),{"target"},{"target","build"}) or any(len(v)!=1 for v in params.values()):
                    raise EvidenceError("Invalid repository or build selection")
                self._json(self.server.bridge.live_status(build=params.get("build",[None])[0],target_id=params.get("target",[None])[0]))
            except ValueError: self._json({"error":"Invalid repository or build selection"},400)
            except Exception as exc: self._error(exc)
        elif p.path == "/api/jenkins/live-evidence":
            self._live_evidence(p.query)
        elif p.path == "/api/jenkins/status":
            try: self._json(self.server.bridge.status(parse_qs(p.query).get("id",[""])[0]))
            except Exception as exc: self._error(exc)
        elif p.path.startswith("/api/"):
            self._json({"error":"Unknown API endpoint"},404)
        else:
            super().do_GET()

    def do_HEAD(self):
        if not self._allowed_host():
            self.send_error(HTTPStatus.FORBIDDEN, "Host not allowed")
            return
        if urlsplit(self.path).path == "/healthz":
            self._health(head_only=True)
        else:
            super().do_HEAD()

    def do_POST(self):
        if not self._allowed_host() or self.headers.get("Origin") not in self.server.config.data["dashboard"]["allowed_origins"]:
            self._json({"error":"Local origin required"},403)
            return
        route=urlsplit(self.path).path
        if route not in ("/api/jenkins/start","/api/repositories/activate"):
            self._json({"error":"Unknown API endpoint"},404)
            return
        if self.headers.get_content_type() != "application/json":
            self._json({"error":"JSON required"},415)
            return
        try:
            size=int(self.headers.get("Content-Length",0))
            if not 0 < size <= 4096: raise ValueError()
            data=json.loads(self.rfile.read(size))
            expected={"scenario","commit_sha"} if route=="/api/jenkins/start" else {"target","from"}
            if not isinstance(data,dict) or set(data)!=expected: raise ValueError()
        except (ValueError, TypeError):
            self._json({"error":"Invalid request"},400)
            return
        try:
            if route=="/api/repositories/activate":
                if self.headers.get("Sec-Fetch-Site") not in (None,"same-origin"):
                    self._json({"error":"Local origin required"},403)
                else:
                    self._json(self.server.bridge.request_activation(data["target"],data["from"]),202)
            else: self._json(self.server.bridge.start(data["scenario"],data["commit_sha"]),201)
        except Exception as exc: self._error(exc)

    def log_message(self, fmt, *args):
        # Do not emit terminal commands, credentials or mock API bodies.
        print(f"[{self.log_date_time_string()}] {self.client_address[0]} {fmt % args}", file=sys.stderr)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", default=8088, type=int, help="TCP port (default: 8088)")
    parser.add_argument("--config", type=Path, help="Path to local JSON configuration")
    parser.add_argument("--cert", type=Path, help="PEM TLS certificate chain")
    parser.add_argument("--key", type=Path, help="PEM TLS private key")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    if bool(args.cert) != bool(args.key):
        parser.error("--cert and --key must be provided together")
    if not (WEB / "index.html").is_file():
        parser.error("web/index.html is missing; extract the full archive")
    try:
        loopback = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        loopback = args.host == "localhost"
    if not loopback and not args.cert:
        print("WARNING: non-loopback HTTP listener. Access it only via a trusted HTTPS proxy or "
              "a localhost port mapping/tunnel. No authentication is provided.", file=sys.stderr)
    try:
        config=Configuration(args.config)
    except ConfigError as exc:
        parser.error(str(exc))
    try:
        server = ThreadingHTTPServer((args.host, args.port), DemoHandler)
    except OSError as exc:
        parser.exit(1, f"Could not bind {args.host}:{args.port}: {exc}\n")
    server.config=config
    server.bridge=JenkinsBridge(config)
    if args.cert:
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(args.cert, args.key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        except (OSError, ssl.SSLError) as exc:
            server.server_close()
            parser.exit(1, f"Could not enable HTTPS: {exc}\n")
    protocol = "https" if args.cert else "http"
    print(f"Firmware Release Control ({VERSION}) — LIVE MONITOR + SIMULATION", flush=True)
    print(f"Listening on {protocol}://{args.host}:{args.port}", flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__ == "__main__":
    main()
