"""Narrow server-side Jenkins bridge: only the fixed synthetic job can be started."""
from __future__ import annotations
import base64
import json
import re
import threading
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request

class BridgeError(RuntimeError): pass

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise BridgeError("Jenkins returned a redirect; check API URL, permissions and token")

class JenkinsBridge:
    def __init__(self, config):
        self.config=config
        self.settings=config.data["jenkins"]
        self.base=self.settings["api_url"].rstrip("/")
        self.job="/job/secure-firmware-manual-demo"
        self.opener=build_opener(ProxyHandler({}),NoRedirect())
        self.lock=threading.RLock()
        self.runs={}
        self.active=None

    def _request(self,path,method="GET",data=None,limit=1_048_576):
        if not self.settings["enabled"]:
            raise BridgeError("Local Jenkins connection is disabled")
        token=self.config.jenkins_token()
        auth=base64.b64encode((self.settings["user"]+":"+token).encode()).decode()
        body=urlencode(data).encode() if data is not None else None
        req=Request(self.base+path,data=body,method=method,headers={
            "Authorization":"Basic "+auth,"Accept":"application/json, text/plain",
            "Content-Type":"application/x-www-form-urlencoded"})
        try:
            with self.opener.open(req,timeout=8) as resp:
                content=resp.read(limit+1)
                if len(content)>limit: raise BridgeError("Jenkins response exceeded size limit")
                return resp.status, resp.headers, content
        except HTTPError as exc:
            raise BridgeError(f"Jenkins HTTP {exc.code}; check controller setup, job permissions and API token") from None
        except (URLError,TimeoutError):
            raise BridgeError("Could not reach the configured Jenkins controller") from None

    def _json(self,path):
        _,_,body=self._request(path)
        try: return json.loads(body)
        except ValueError: raise BridgeError("Jenkins response was not JSON; check the controller URL") from None

    def check(self):
        info=self._json(self.job+"/api/json?tree=name,buildable")
        return {"connected":True,"job":info.get("name","secure-firmware-manual-demo"),"buildable":bool(info.get("buildable"))}

    def live_status(self):
        """Read only the fixed live job. Never return raw logs or parameters."""
        job="/job/secure-firmware-live-release"
        data=self._json(job+"/lastBuild/api/json?tree=number,building,result,actions[parameters[name,value]],artifacts[relativePath]")
        number=data.get("number")
        if type(number) is not int or number<=0:
            raise BridgeError("No live build yet")
        params={}
        for action in data.get("actions",[]):
            for item in action.get("parameters",[]):
                if item.get("name") in {"COMMIT_SHA","GITHUB_RUN_ID"}:
                    params[item["name"]]=str(item.get("value",""))
        sha=params.get("COMMIT_SHA","")
        rid=params.get("GITHUB_RUN_ID","")
        sha=sha if re.fullmatch(r"[0-9a-f]{40}",sha) else ""
        rid=rid if re.fullmatch(r"[1-9][0-9]{0,18}",rid) else ""
        _,_,raw=self._request(job+"/"+str(number)+"/consoleText",limit=2_097_152)
        stages={"VALIDATING_PUSH","PUSH_VALIDATED","CHECKOUT","CHECKOUT_COMPLETE",
                "SCANNING","SCAN_COMPLETE","WAITING_APPROVAL","APPROVED","SIGNING",
                "SIGNED_UNVERIFIED","PUBLICATION_BLOCKED"}
        stage="QUEUED"
        events=[]
        for line in raw.decode("utf-8",errors="replace").splitlines():
            match=re.search(r"(?:^|\s)LIVE_STAGE\|([A-Z_]+)$",line.strip())
            if match and match.group(1) in stages: stage=match.group(1)
            match=re.search(r"(?:^|\s)(SODIACS|PRISM)_EVENT\|(\{.*\})$",line.strip())
            if not match: continue
            try: event=json.loads(match.group(2))
            except ValueError: continue
            if not isinstance(event,dict): continue
            method=event.get("method")
            route=event.get("path")
            status=event.get("status")
            if method in {"GET","POST","PUT","DELETE","PATCH","HEAD"} and isinstance(route,str) and re.fullmatch(r"/[A-Za-z0-9_./%-]{1,300}",route) and (type(status) is int or status=="transport-error"):
                events.append({"api":match.group(1),"method":method,"path":route,"status":status})
            elif event.get("event")=="scan-status" and status in {"Pending","Queued","Created","InProgress","Running","Completed","Failed","Cancelled","Canceled","Processing","Submitted","Preparing","Finalizing"}:
                events.append({"api":"SODIACS","method":"POLL","path":"Scan status","status":status})
        names={"scan-report.json","vulns.json","vulns.pdf","sbom.json","vex.json","scan-detail.json","scan-summary.json","upload-file.json"}
        artifacts=[]
        for artifact in data.get("artifacts",[]):
            path=artifact.get("relativePath","")
            if path.startswith("source/evidence/") and path.split("/")[-1] in names and path.count("/")==2:
                artifacts.append(path)
            elif path=="source/signing/signatures.json":
                artifacts.append(path)
        # Browser URL, not container-internal host; no access tokens or raw logs.
        url=self.settings["browser_url"].rstrip("/")+job+"/"+str(number)+"/"
        result=data.get("result")
        if result not in {"SUCCESS","FAILURE","ABORTED","UNSTABLE","NOT_BUILT",None}: result=None
        return {"build":number,"building":data.get("building") is True,"result":result,"stage":stage,
                "commit":sha,"github_run_id":rid,"build_url":url,"artifacts":artifacts,"events":events[-25:]}

    def start(self,scenario,commit_sha):
        if not isinstance(commit_sha,str) or not re.fullmatch(r'[0-9a-f]{40}',commit_sha):
            raise BridgeError('Enter the full 40-character manually pushed commit SHA')
        if scenario not in ("normal","high","api-error"):
            raise BridgeError("Unsupported demo scenario")
        with self.lock:
            if self.active and self.runs[self.active]["finished"] is False:
                raise BridgeError("A local demo build is already being monitored")
            d=self.config.data
            result,headers,_=self._request(self.job+"/buildWithParameters","POST",{
                "REPOSITORY":d["github"]["account"]+"/"+d["github"]["repository"],"BRANCH":d["github"]["branch"],
                "SIGN_REPORT":str(d["release"]["sign_scan_report"]).lower(),
                "APPROVER":self.settings["approver"],"SCENARIO":scenario,"COMMIT_SHA":commit_sha})
            location=headers.get("Location","")
            queue=re.search(r"/queue/item/(\d+)/?$",urlsplit(location).path)
            if result not in (200,201,202) or not queue:
                raise BridgeError("Build may have been queued, but Jenkins did not return a usable queue item; inspect Jenkins before retrying")
            run=uuid.uuid4().hex
            self.runs[run]={"id":run,"queue":int(queue.group(1)),"build":None,"finished":False,
                            "status":"QUEUED","scenario":scenario,"commit_sha":commit_sha,"started":time.time()}
            self.active=run
            if len(self.runs)>20:
                for rid in list(self.runs)[:-20]: self.runs.pop(rid,None)
            return {"id":run,"status":"QUEUED","finished":False}

    def status(self,run):
        with self.lock:
            if run not in self.runs: raise BridgeError("Unknown local Jenkins run; inspect the Jenkins job")
            record=self.runs[run]
            if record["build"] is None and not record["finished"]:
                q=self._json(f"/queue/item/{record['queue']}/api/json")
                if q.get("cancelled"):
                    record.update(status="CANCELLED",finished=True)
                elif q.get("executable") and type(q["executable"].get("number")) is int:
                    record["build"]=q["executable"]["number"]
                else:
                    return {**record,"console":"Waiting for Jenkins queue…","stages":{}}
            if record["build"] is None:
                return {**record,"console":"","stages":{}}
            b=record["build"]
            path=f"{self.job}/{b}"
            info=self._json(path+"/api/json?tree=building,result,number")
            if not isinstance(info.get("building"),bool):
                raise BridgeError("Unexpected Jenkins build response")
            _,_,raw=self._request(path+"/consoleText")
            console=raw.decode("utf-8",errors="replace")
            stages={}
            for i,stage in re.findall(r"DEMO_STAGE\|([0-7])\|(RUNNING|WAITING|COMPLETE)",console):
                stages[i]=stage
            record["finished"]=not info["building"]
            record["status"]=str(info.get("result") or ("WAITING FOR APPROVAL" if stages.get("3")=="WAITING" else "RUNNING"))
            apis=[{"method":m,"path":path,"status":code} for m,path,code in re.findall(r"DEMO_API\|(GET|POST)\|([^|\r\n]+)\|(\d{3})",console)]
            return {**record,"console":console[-60000:],"stages":stages,"apis":apis,
                    "notification_ready":bool(record["finished"] and record["status"]=="SUCCESS" and stages.get("6")=="COMPLETE" and stages.get("7")=="COMPLETE" and ("DASHBOARD_NOTICE|APPROVED_DEMO_RELEASE|"+record["commit_sha"]) in console),
                    "build_url":self.settings["browser_url"].rstrip("/")+path+"/"}
