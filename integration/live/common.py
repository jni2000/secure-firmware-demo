"""Trusted local helpers. No network destination is taken from GitHub run data."""
import base64
import json
import os
import pathlib
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler, HTTPSHandler, ProxyHandler

REPOSITORY = "jni2000/stm32-mw-mcuboot"
BRANCH = "main"
WORKFLOW = "secure-firmware-push.yml"
WORKFLOW_PATH = ".github/workflows/" + WORKFLOW
JOB = "secure-firmware-live-release"
SHA = re.compile(r"[0-9a-f]{40}")

class LiveError(RuntimeError):
    pass

def require(condition, message):
    if not condition:
        raise LiveError(message)

def private_file(path):
    p = pathlib.Path(path)
    require(p.is_file() and not p.is_symlink() and not (p.stat().st_mode & 0o077),
            "Private file missing, symlinked or not mode 0600/0400")
    return p

def read_config(path):
    try:
        p = private_file(path)
        require(p.stat().st_size <= 262144, "Configuration too large")
        data = json.loads(p.read_text())
        require(isinstance(data, dict), "Configuration must be an object")
        return data
    except (OSError, ValueError):
        raise LiveError("Cannot read private configuration") from None

def secret_path(config_path, reference, directory="secrets"):
    require(isinstance(reference, str) and bool(reference), "Missing secret reference")
    ref = pathlib.Path(reference)
    require(not ref.is_absolute() and len(ref.parts) >= 2 and ref.parts[0] == directory
            and ".." not in ref.parts, "Invalid secret reference")
    root = pathlib.Path(config_path).resolve().parent
    p = root / ref
    require(not any(x.is_symlink() for x in [p, *p.parents] if x == root/directory or root/directory in x.parents),
            "Credential reference may not contain symlinks")
    return p

def token(path):
    p = private_file(path)
    require(0 < p.stat().st_size <= 4096, "Invalid token size")
    value = p.read_text().strip()
    require(bool(value) and all(33 <= ord(c) <= 126 for c in value), "Invalid token")
    return value

def validate_target(data):
    g = data["github"]
    require(g["account"] + "/" + g["repository"] == REPOSITORY and g["branch"] == BRANCH,
            "Configuration must select jni2000/stm32-mw-mcuboot main")
    return g

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise LiveError("Unexpected HTTP redirect")

class Http:
    def __init__(self, local=False):
        self.opener = build_opener(ProxyHandler({}) if local else ProxyHandler(),
                                   HTTPSHandler(context=ssl.create_default_context()), NoRedirect())
    def request(self, url, headers, *, method="GET", data=None):
        try:
            req=Request(url, headers=headers, method=method, data=data)
            with self.opener.open(req, timeout=20) as resp:
                body=resp.read(4*1024*1024+1)
                require(len(body)<=4*1024*1024, "Oversized HTTP response")
                return resp.status, resp.headers, body
        except HTTPError as exc:
            raise LiveError(f"HTTP {exc.code}") from None
        except (URLError, TimeoutError, OSError):
            raise LiveError("HTTP transport failure") from None

class GitHub:
    def __init__(self, access_token, http=None):
        self.http = http or Http()
        self.headers = {"Accept":"application/vnd.github+json","User-Agent":"secure-firmware-local-listener",
                        "Authorization":"Bearer "+access_token,"X-GitHub-Api-Version":"2022-11-28"}
    def get(self, path, query=None):
        url="https://api.github.com/repos/"+REPOSITORY+path
        if query:
            url+="?"+urlencode(query)
        _,_,body=self.http.request(url,self.headers)
        try:
            return json.loads(body)
        except ValueError:
            raise LiveError("Invalid GitHub JSON") from None
    def run(self, run_id):
        require(isinstance(run_id,int) and run_id>0,"Invalid run ID")
        return self.get("/actions/runs/"+str(run_id))
    def runs(self, since):
        path="/actions/workflows/"+quote(WORKFLOW,safe="")+"/runs"
        for page in range(1,11):
            data=self.get(path,{"event":"push","branch":BRANCH,"status":"success",
                                "created":">="+since,"per_page":100,"page":page})
            runs=data.get("workflow_runs")
            require(isinstance(runs,list) and data.get("total_count",1001)<=1000,
                    "Too many or invalid GitHub workflow results; inspect listener state")
            yield from runs
            if len(runs)<100:
                return

def validate_run(run, expected_sha=None, expected_id=None):
    require(isinstance(run,dict) and type(run.get("id")) is int and run["id"]>0,
            "Invalid workflow run")
    sha=run.get("head_sha")
    require(isinstance(sha,str) and SHA.fullmatch(sha) and
            run.get("event")=="push" and run.get("head_branch")==BRANCH and
            run.get("status")=="completed" and run.get("conclusion")=="success" and
            run.get("path","").split("@",1)[0]==WORKFLOW_PATH and
            (run.get("repository") or {}).get("full_name")==REPOSITORY and
            (run.get("head_repository") or {}).get("full_name")==REPOSITORY,
            "Unexpected repository, branch, event, workflow, revision or conclusion")
    require(expected_sha is None or expected_sha==sha,"Workflow SHA does not match")
    require(expected_id is None or expected_id==run["id"],"Workflow run ID does not match")
    return sha

def local_jenkins_url(value):
    p=urlsplit(value)
    require(p.scheme in {"http","https"} and p.hostname in {"127.0.0.1","localhost"} and
            not p.username and not p.password and not p.query and not p.fragment and not p.path.rstrip("/"),
            "Listener requires the loopback Jenkins browser_url (not Docker service hostname)")
    return value.rstrip("/")

DOCKER_JENKINS_URL = "http://jenkins:8080"

class Jenkins:
    def __init__(self, base, user, access_token, http=None, *, container=False):
        if container:
            require(isinstance(base,str) and base.rstrip("/") == DOCKER_JENKINS_URL,
                    "Container listener requires the internal Jenkins service at http://jenkins:8080")
            self.base=DOCKER_JENKINS_URL
        else:
            self.base=local_jenkins_url(base)
        self.http=http or Http(local=True)
        self.headers={"Authorization":"Basic "+base64.b64encode((user+":"+access_token).encode()).decode(),
                      "Content-Type":"application/x-www-form-urlencoded"}
    def ensure_ready(self):
        # A read-only check before considering new runs. A controller starting
        # up or a missing/unbuildable job must not consume a workflow run.
        status,_,raw=self.http.request(self.base+"/job/"+JOB+"/api/json?tree=name,buildable",
                                       self.headers,method="GET",data=None)
        try:
            data=json.loads(raw)
        except ValueError:
            raise LiveError("Invalid Jenkins readiness response") from None
        require(status==200 and isinstance(data,dict) and data.get("name")==JOB and
                data.get("buildable") is True,"Jenkins live job not ready")

    def enqueue(self, run_id, sha):
        body=urlencode({"REPOSITORY":REPOSITORY,"BRANCH":BRANCH,"COMMIT_SHA":sha,
                        "GITHUB_RUN_ID":run_id}).encode()
        status,headers,_=self.http.request(self.base+"/job/"+JOB+"/buildWithParameters",
                           self.headers,method="POST",data=body)
        match=re.search(r"/queue/item/(\d+)/?$",urlsplit(headers.get("Location","")).path)
        require(status in (200,201,202) and match,"Jenkins accepted request without a usable queue ID")
        return int(match.group(1))
