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

class EvidenceError(BridgeError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status=status

# One allowlist for both the live status links and the artifact reader. The
# browser cannot pass a host, arbitrary Jenkins job, URL or filesystem path.
LIVE_JOB="/job/secure-firmware-live-release"
LIVE_EVIDENCE_PATHS=frozenset({
    "source/evidence/scan-report.json", "source/evidence/vulns.json",
    "source/evidence/vulns.pdf", "source/evidence/sbom.json",
    "source/evidence/vex.json", "source/evidence/scan-detail.json",
    "source/evidence/scan-summary.json", "source/evidence/upload-file.json",
    "source/signing/signatures.json",
})
EVIDENCE_JSON_LIMIT=16*1024*1024
EVIDENCE_PDF_LIMIT=32*1024*1024

def evidence_paths(data):
    items=data.get("artifacts",[]) if isinstance(data,dict) else []
    if not isinstance(items,list): return []
    return list(dict.fromkeys(
        item["relativePath"] for item in items
        if isinstance(item,dict) and isinstance(item.get("relativePath"),str)
        and item["relativePath"] in LIVE_EVIDENCE_PATHS
    ))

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

    def _request(self,path,method="GET",data=None,limit=1_048_576,accept="application/json, text/plain"):
        if not self.settings["enabled"]:
            raise BridgeError("Local Jenkins connection is disabled")
        token=self.config.jenkins_token()
        auth=base64.b64encode((self.settings["user"]+":"+token).encode()).decode()
        body=urlencode(data).encode() if data is not None else None
        req=Request(self.base+path,data=body,method=method,headers={
            "Authorization":"Basic "+auth,"Accept":accept,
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

    def _live_target(self):
        g=self.config.data["github"]
        return (g["account"]+"/"+g["repository"]).lower(),g["branch"]

    def _live_params(self,data):
        # Job metadata is trusted only for this narrow allowlist. Reject
        # stale/different-target builds before reading console or artifacts.
        params={}
        for action in data.get("actions",[]):
            if not isinstance(action,dict): continue
            for item in action.get("parameters",[]):
                if not isinstance(item,dict): continue
                name=item.get("name")
                if name in {"REPOSITORY","BRANCH","COMMIT_SHA","GITHUB_RUN_ID"}:
                    if name in params: raise BridgeError("Duplicate live build parameters")
                    value=item.get("value")
                    params[name]=value if isinstance(value,str) else ""
        repository,branch=self._live_target()
        if params.get("REPOSITORY","").lower()!=repository or params.get("BRANCH")!=branch:
            raise EvidenceError("Waiting for a build of the configured repository and branch",409)
        return params

    def live_status(self):
        """Read only the fixed live job. Never return raw logs or parameters."""
        job=LIVE_JOB
        data=self._json(job+"/lastBuild/api/json?tree=number,building,result,actions[parameters[name,value]],artifacts[relativePath]")
        number=data.get("number")
        if type(number) is not int or number<=0:
            raise BridgeError("No live build yet")
        params=self._live_params(data)
        sha=params.get("COMMIT_SHA","")
        rid=params.get("GITHUB_RUN_ID","")
        sha=sha if re.fullmatch(r"[0-9a-f]{40}",sha) else ""
        rid=rid if re.fullmatch(r"[1-9][0-9]{0,18}",rid) else ""
        _,_,raw=self._request(job+"/"+str(number)+"/consoleText",limit=2_097_152)
        stages={"VALIDATING_PUSH":"Validating GitHub push","PUSH_VALIDATED":"Push validated",
                "CHECKOUT":"Fetching exact revision","CHECKOUT_COMPLETE":"Checkout complete",
                "SCANNING":"SODIACS upload / scan / report retrieval","SCAN_COMPLETE":"Scan complete",
                "WAITING_APPROVAL":"Waiting for Jenkins approval","APPROVED":"Approval recorded",
                "SIGNING":"PRiSM signing","SIGNED_UNVERIFIED":"Signatures received (unverified)",
                "PUBLICATION_BLOCKED":"Publication blocked"}
        stage="QUEUED"
        history=[]
        events=[]
        console=[]
        stop_reason=None
        # Only our trusted stage markers and known API routes are exposed.
        # Never send arbitrary console text, command arguments, auth data or URLs.
        resource=r"[A-Za-z0-9_.%-]{1,128}"
        scan_route=r"/SoftwarePackages(?:/"+resource+r"(?:/uploads(?:/"+resource+r"(?:/parts/[0-9]+|/complete)?)?|/scans(?:/"+resource+r"(?:/summary|/download)?)?)?)?"
        # Jenkins Timestamper's plain consoleText API can prefix each line
        # with a bracketed ISO-8601 timestamp (e.g. [2026-12-31T22:12:14.647Z]).
        # Also accept older HH:MM:SS prefixes. Never strip arbitrary text:
        # a commit message containing a fake marker is not a stage event.
        timestamp=re.compile(
            r"^(?:\[(?P<iso>\d{4}-\d{2}-\d{2}T"
            r"(?P<iso_clock>\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})))\]"
            r"|(?P<clock>\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?))\s+"
        )
        for line in raw.decode("utf-8",errors="replace").splitlines():
            line=line.strip()
            stamp=timestamp.match(line)
            event_time=(stamp.group("iso_clock") or stamp.group("clock")) if stamp else None
            prefix=(("["+stamp.group("iso")+"]") if stamp.group("iso") else event_time)+"  " if stamp else ""
            body=line[stamp.end():].strip() if stamp else line
            match=re.fullmatch(r"LIVE_STAGE\|([A-Z_]+)",body)
            if match and match.group(1) in stages:
                stage=match.group(1)
                if stage not in history: history.append(stage)
                console.append(prefix+"[Jenkins] "+stages[stage])
                continue
            known_errors={
                "Live stage failed: Signing not opted in; scan evidence retained":"Scan-only mode — signing not enabled",
                "Live stage failed: Scan policy failed or invalid report binding; review artifacts":"Scan policy or report validation failed",
                "Live stage failed: Branch moved after scan; refuse signing of superseded revision":"Branch moved — signing stopped",
                "Live stage failed: CalledProcessError":"Stage command failed — open full Jenkins console",
            }
            for message,reason in known_errors.items():
                if body==message:
                    stop_reason=reason
                    console.append(prefix+"[Jenkins] "+reason)
                    break
            match=re.fullmatch(r"(SODIACS|PRISM)_EVENT\|(\{.*\})",body)
            if not match: continue
            try: event=json.loads(match.group(2))
            except ValueError: continue
            if not isinstance(event,dict): continue
            api=match.group(1)
            method=event.get("method")
            route=event.get("path")
            status=event.get("status")
            entry=None
            valid_route=isinstance(route,str) and (
                (api=="PRISM" and route=="/v1/signatureoverhash") or
                (api=="SODIACS" and re.fullmatch(scan_route,route)))
            if isinstance(method,str) and method in {"GET","POST","PUT","DELETE","PATCH","HEAD"} and valid_route and ((type(status) is int and 100<=status<=599) or status=="transport-error"):
                entry={"api":api,"method":method,"path":route,"status":status}
            elif api=="SODIACS" and event.get("event")=="scan-status" and isinstance(status,str) and status in {"Pending","Queued","Created","InProgress","Running","Completed","Failed","Cancelled","Canceled","Processing","Submitted","Preparing","Finalizing"}:
                entry={"api":api,"method":"POLL","path":"Scan status","status":status}
            elif api=="SODIACS" and event.get("event") in ("scan-resumed","scan-evidence-ready"):
                pid,sid=event.get("packageId"),event.get("scanId")
                if all(isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",v) for v in (pid,sid)):
                    label="Resumed existing scan" if event["event"]=="scan-resumed" else "Scan evidence ready"
                    console.append(prefix+"[SODIACS] "+label+" · package "+pid+" · scan "+sid)
            if entry is not None:
                duration=event.get("durationMs")
                if type(duration) is int and 0<=duration<=3_600_000: entry["duration_ms"]=duration
                if event_time: entry["time"]=event_time
                events.append(entry)
                console.append(prefix+"["+api+"] "+entry["method"]+" "+entry["path"]+" → "+str(entry["status"]))
        artifacts=evidence_paths(data)
        # Browser URL, not container-internal host; no access tokens or raw logs.
        url=self.settings["browser_url"].rstrip("/")+job+"/"+str(number)+"/"
        result=data.get("result")
        if result is not None and (not isinstance(result,str) or result not in {"SUCCESS","FAILURE","ABORTED","UNSTABLE","NOT_BUILT"}): result=None
        if result is not None: console.append("[Jenkins] Finished: "+result)
        # Keep the entire normal demo (including upload events) visible;
        # longer runs stay bounded and the full console is linked in the UI.
        console_limit=550
        event_limit=500
        visible_console=console[-console_limit:]
        if len(console)>console_limit:
            visible_console=["[Jenkins] Showing latest "+str(console_limit)+" of "+str(len(console))+" sanitized lines"]+visible_console
        return {"build":number,"building":data.get("building") is True,"result":result,"stage":stage,
                "stage_history":history,"stop_reason":stop_reason,
                "commit":sha,"github_run_id":rid,"build_url":url,"artifacts":artifacts,
                "repository":self._live_target()[0],"branch":self._live_target()[1],
                "events":events[-event_limit:],"event_count":len(events),"console":"\n".join(visible_console),
                # Real publication has not been implemented. Never infer a
                # customer release from scan, signing, a synthetic marker or SUCCESS.
                "publication_status":"blocked" if stage=="PUBLICATION_BLOCKED" else "not_published",
                "notification_ready":False}

    def live_evidence(self, build, path):
        """Read one archived JSON/PDF belonging to an exact live job build.

        All credentials stay in the existing server-side Jenkins bridge.
        Revalidate membership against the selected build before requesting
        artifact bytes, and reject HTML, redirects and over-limit responses.
        """
        if not isinstance(build,str) or re.fullmatch(r"[1-9][0-9]{0,9}",build) is None or int(build)>2_147_483_647:
            raise EvidenceError("Invalid live build number")
        if not isinstance(path,str) or path not in LIVE_EVIDENCE_PATHS:
            raise EvidenceError("This evidence file is not available for preview",404)
        job=LIVE_JOB+"/"+build
        data=self._json(job+"/api/json?tree=number,actions[parameters[name,value]],artifacts[relativePath]")
        if not isinstance(data,dict) or type(data.get("number")) is not int or data["number"]!=int(build):
            raise EvidenceError("The selected live build is unavailable",404)
        self._live_params(data)
        if path not in evidence_paths(data):
            raise EvidenceError("This evidence file is not archived in the selected build",404)
        is_pdf=path.endswith(".pdf")
        mime="application/pdf" if is_pdf else "application/json"
        limit=EVIDENCE_PDF_LIMIT if is_pdf else EVIDENCE_JSON_LIMIT
        try:
            code,_,raw=self._request(job+"/artifact/"+path,limit=limit,accept=mime)
        except BridgeError as exc:
            if str(exc)=="Jenkins response exceeded size limit":
                raise EvidenceError("Evidence exceeds the local preview size limit; use the Jenkins original",413) from None
            raise
        if code!=200 or not raw:
            raise EvidenceError("Jenkins did not return archived evidence",502)
        if is_pdf:
            if not raw.startswith(b"%PDF-"):
                raise EvidenceError("Jenkins did not return a PDF report",502)
        else:
            try: json.loads(raw.decode("utf-8-sig"))
            except (ValueError,UnicodeError,RecursionError):
                raise EvidenceError("Jenkins did not return a valid UTF-8 JSON report",502) from None
        return path.rsplit("/",1)[-1],mime,raw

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
