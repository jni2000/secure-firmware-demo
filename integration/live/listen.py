#!/usr/bin/env python3
"""Poll completed GitHub push workflows and enqueue a local Jenkins build once per run."""
import argparse
import datetime as dt
import fcntl
import json
import os
import pathlib
import signal
import tempfile
import time
from common import *

def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def save(path,state):
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix=".listener-")
    try:
        with os.fdopen(fd,"w") as f:
            json.dump(state,f,indent=2); f.write("\n"); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
        fd=os.open(path.parent,os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        pathlib.Path(tmp).unlink(missing_ok=True)

class ListenerStatus:
    """Best-effort, bounded status for the dashboard, never authoritative state."""
    def __init__(self, directory, interval, state):
        self.path=directory/"status.json" if directory is not None else None
        self.data={"version":1,**state_target(state).as_dict(),"phase":"starting","github":"unknown","jenkins":"unknown",
                   "interval_seconds":interval,"last_poll_at":None,"recorded_runs":len(state["runs"]),
                   "skipped_runs":0,"events":[]}
        self.update(event="started")

    def update(self, event=None, *, run_id=None, sha=None, queue=None, error=None, **fields):
        # Only locally assigned enums and validated IDs make it to this channel.
        self.data.update(fields)
        if event is not None:
            item={"at":int(time.time()),"kind":event}
            if isinstance(run_id,str) and re.fullmatch(r"[1-9][0-9]{0,18}",run_id): item["run_id"]=run_id
            if isinstance(sha,str) and SHA.fullmatch(sha): item["sha"]=sha
            if type(queue) is int and 0<queue<2**63: item["queue"]=queue
            if isinstance(error,str) and re.fullmatch(r"HTTP [1-5][0-9]{2}",error):
                item["http_status"]=int(error[-3:])
            events=self.data["events"]
            # Do not swamp the panel with an identical outage every poll.
            if not events or {k:v for k,v in events[-1].items() if k!="at"}!={k:v for k,v in item.items() if k!="at"}:
                events.append(item)
            self.data["events"]=events[-40:]
        self.data["updated_at"]=int(time.time())
        if self.path is not None:
            try: save(self.path,self.data)
            except OSError:
                # Observability failures must never change the deduplication ledger.
                print("Listener status snapshot unavailable",flush=True)

def poll_once(github,jenkins,state,path,status=None):
    # Deduplicate by GitHub run ID, including reruns of the same push.
    # Store intent before sending a non-idempotent Jenkins request. An ambiguous
    # response is NOT retried automatically; reconcile with the Jenkins queue.
    if status: status.update(phase="polling",github="checking")
    target=state_target(state)
    runs=[(run,validate_run(run,target)) for run in github.runs(state["since"])]
    if status: status.update(github="ready",last_poll_at=int(time.time()))
    skipped=0
    runs.sort(key=lambda item:(item[0]["created_at"],item[0]["id"]))
    for run,sha in runs:
        rid=str(run["id"])
        if rid in state["runs"] or run.get("created_at","")<state["since"]:
            skipped+=1
            continue
        if status: status.update("run_detected",run_id=rid,sha=sha,phase="submitting")
        state["runs"][rid]={"sha":sha,"status":"submitting","created_at":run["created_at"]}
        save(path,state)
        try:
            queue=jenkins.enqueue(run["id"],sha)
        except LiveError as exc:
            state["runs"][rid]["status"]="needs-reconciliation"
            save(path,state)
            print(f"Run {rid}: {exc}; inspect Jenkins queue before any manual retry",flush=True)
            if status: status.update("needs_reconciliation",run_id=rid,sha=sha,error=str(exc),
                                     recorded_runs=len(state["runs"]))
            continue
        state["runs"][rid].update(status="queued",queue=queue)
        save(path,state)
        print(f"GitHub run {rid} commit {sha}: queued Jenkins item {queue}",flush=True)
        if status: status.update("queued",run_id=rid,sha=sha,queue=queue,recorded_runs=len(state["runs"]))
    if status: status.update(phase="listening",skipped_runs=skipped,recorded_runs=len(state["runs"]))

def state_directory(config, override=None):
    root=config.resolve().parent
    migrated=root/"listener-state"
    if override is not None:
        directory=override
    elif migrated.exists() or migrated.is_symlink():
        require(not (root/"live-listener.json").exists(),
                "Both legacy and migrated state exist; reconcile before starting")
        directory=migrated
    else:
        directory=root
    require(directory.is_dir() and not directory.is_symlink(),"Listener state directory missing or unsafe")
    return directory

def poll_cycle(github,jenkins,state,path,*,check_ready=False,status=None):
    if check_ready:
        if status: status.update(phase="checking_jenkins")
        try:
            jenkins.ensure_ready()
            if status:
                recovered=status.data["jenkins"]!="ready"
                status.update("jenkins_ready" if recovered else None,jenkins="ready")
        except LiveError as exc:
            print(f"Jenkins not ready: {exc}; no GitHub run consumed",flush=True)
            if status: status.update("jenkins_unavailable",error=str(exc),phase="waiting_jenkins",jenkins="unavailable")
            return False
    poll_once(github,jenkins,state,path,status)
    return True

class ProfileController:
    """Single listener owns active target and the atomic dedup ledger.
    Dashboard submits intent only; no credentials or Docker access are exposed."""
    def __init__(self, root, catalog, selection, requests):
        self.root=pathlib.Path(root)
        self.catalog=pathlib.Path(catalog)
        self.selection=pathlib.Path(selection)
        self.requests=pathlib.Path(requests)
        self.last=None
        if self.selection.exists():
            old=read_public_json(self.selection)
            result=old.get("activation")
            if isinstance(result,dict) and isinstance(result.get("id"),str) and re.fullmatch(r"[0-9a-f]{32}",result["id"]):
                self.last=result

    def github(self,target):
        entries=profile_catalog(self.catalog)
        require(profile_id(target) in entries,"Selected target is not provisioned")
        path,cfg=profile_config(self.root,target)
        return GitHub(token(secret_path(path,cfg["github"]["api_token_file"])),target)

    def publish(self,state):
        atomic_control(self.selection,{"version":1,"active":profile_id(state_target(state)),"activation":self.last})

    def request(self):
        if not self.requests.exists(): return None
        return read_public_json(self.requests,8192)

    def handle(self,state,state_path,jenkins):
        try: request=self.request()
        except (LiveError,OSError): return None
        if not request: return None
        rid=request.get("id")
        if (not isinstance(rid,str) or not re.fullmatch(r"[0-9a-f]{32}",rid)
                or (self.last and self.last.get("id")==rid)): return None
        active=profile_id(state_target(state))
        selected=request.get("target")
        stamp=request.get("created")
        def finish(status,message):
            self.last={"id":rid,"status":status,"message":message}
            self.publish(state)
        if (set(request)!={"id","from","target","created"} or type(stamp) is not int
                or not isinstance(selected,str) or not re.fullmatch(r"[0-9a-f]{64}",selected)
                or not isinstance(request.get("from"),str)):
            finish("rejected","Invalid activation request");return None
        if selected==active:
            finish("complete","Repository is already active");return None
        if request["from"]!=active or not 0<=int(time.time())-stamp<=180:
            finish("rejected","Activation request expired or active repository changed; try again");return None
        try:
            entries=profile_catalog(self.catalog)
            require(selected in entries,"Repository is not provisioned")
            entry=entries[selected]
            target=Target(entry["repository"],entry["branch"])
            new_gh=self.github(target)
            # Read-only authorization / branch checks before committing a switch.
            # A workflow may be installed on the target afterwards.
            branch=new_gh.get("/branches/"+quote(target.branch,safe=""))
            require(isinstance(branch,dict) and branch.get("name")==target.branch,"Target branch is unavailable")
            actions=new_gh.get("/actions/workflows",{"per_page":1})
            require(isinstance(actions,dict) and isinstance(actions.get("workflows"),list),
                    "GitHub Actions read access unavailable")
        except (LiveError,KeyError,OSError,ValueError):
            finish("rejected","Target profile, branch or GitHub read permissions unavailable");return None
        try:
            jenkins.ensure_idle()
        except (LiveError,OSError,ValueError):
            finish("rejected","Jenkins is busy or idle state cannot be verified; try again when idle");return None
        new_state,changed=select_target_state(state,target,now(),switch=True)
        require(changed,"Activation did not change target")
        # Commit the ledger first. If publishing the public selection fails,
        # stop the listener; restart reconstructs it from the authoritative ledger.
        save(state_path,new_state)
        self.last={"id":rid,"status":"complete","message":"Repository activated; listening for future pushes"}
        self.publish(new_state)
        print(f"Activated {target.repository} {target.branch}; previous histories preserved.",flush=True)
        return new_state,new_gh,target


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config",type=pathlib.Path,default=pathlib.Path("runtime/config.json"))
    parser.add_argument("--init",action="store_true",help="Start tracking future workflow runs; does not enqueue")
    parser.add_argument("--once",action="store_true")
    parser.add_argument("--container",action="store_true",
                        help="Use only the private Compose Jenkins service URL")
    parser.add_argument("--state-dir",type=pathlib.Path,
                        help="Existing persistent directory for state and lock")
    parser.add_argument("--status-dir",type=pathlib.Path,
                        help="Existing dedicated dashboard status directory")
    parser.add_argument("--interval",type=int,default=60)
    a=parser.parse_args()
    profile_root=os.environ.get("LIVE_PROFILE_ROOT")
    profile_catalog_path=os.environ.get("LIVE_PROFILE_CATALOG")
    profile_selection=os.environ.get("LIVE_ACTIVE_FILE")
    profile_requests=os.environ.get("LIVE_ACTIVATION_REQUEST")
    profiles=bool(profile_root or profile_catalog_path or profile_selection or profile_requests)
    require(not profiles or (a.container and all((profile_root,profile_catalog_path,profile_selection,profile_requests))),
            "Profile mode requires the four Compose profile mounts")
    require(15<=a.interval<=3600,"Invalid polling interval")
    config=read_config(a.config)
    g=validate_target(config)
    target=target_from_config(config)
    j=config["jenkins"]
    require(j["enabled"] is True,"Jenkins is disabled")
    require(not a.container or (a.state_dir is not None and not a.init),
            "Container mode requires staged state; initialize on the host")
    root=state_directory(a.config,a.state_dir)
    state_path=root/"live-listener.json"
    os.umask(0o077)
    lock=state_path.with_suffix(".lock")
    require(not lock.is_symlink(),"Unsafe listener lock")
    with lock.open("a") as stream:
        fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if a.init:
            require(not state_path.exists(),"Listener already initialized; do not reset deduplication state")
            save(state_path,{"since":now(),"runs":{},"target":target.as_dict()})
            print("Listener initialized; only future GitHub runs will trigger builds.")
            return
        state=read_config(state_path,limit=8*1024*1024)
        controller=None
        if profiles:
            controller=ProfileController(profile_root,profile_catalog_path,profile_selection,profile_requests)
            target=state_target(state)
            gh=controller.github(target)
            controller.publish(state)
        else:
            require(state_target(state)==target,
                    "Listener state belongs to another target; run prepare_listener.py --switch-target after stopping the listener")
            gh=GitHub(token(secret_path(a.config,g["api_token_file"])),target)
        jenkins=Jenkins(j["api_url"] if a.container else j["browser_url"],j["user"],
                        token(secret_path(a.config,j["api_token_file"],"jenkins-secrets")),
                        target,container=a.container)
        directory=a.status_dir
        if directory is None and not a.container:
            candidate=a.config.resolve().parent/"listener-status"
            if candidate.is_dir(): directory=candidate
        if directory is not None:
            require(directory.is_dir() and not directory.is_symlink(),"Listener status directory missing or unsafe")
        status=ListenerStatus(directory,a.interval,state)
        def stop(signum,frame):
            raise SystemExit(0)
        signal.signal(signal.SIGTERM,stop)
        print(f"Listening for successful {target.repository} {target.branch} push runs since {state['since']}",flush=True)
        try:
            next_poll=0
            while True:
                if controller:
                    outcome=controller.handle(state,state_path,jenkins)
                    if outcome:
                        status.update("stopped",phase="stopped")
                        state,gh,target=outcome
                        # There is one controller and one live Jenkins job.
                        # Only its push target changes; its API credentials do not.
                        jenkins.target=target
                        status=ListenerStatus(directory,a.interval,state)
                        next_poll=0
                    if time.monotonic()<next_poll:
                        time.sleep(min(2,max(0.1,next_poll-time.monotonic())))
                        continue
                try:
                    ready=poll_cycle(gh,jenkins,state,state_path,check_ready=a.container,status=status)
                    if a.once and not ready:
                        raise LiveError("Jenkins live job unavailable; retry when ready")
                except LiveError as exc:
                    print(f"Listener: {exc}; no build submitted for rejected event",flush=True)
                    status.update("poll_error",error=str(exc),phase="error",
                                  github="unavailable" if status.data["github"]=="checking" else status.data["github"])
                    if a.once: raise
                if a.once: return
                if controller: next_poll=time.monotonic()+a.interval
                else: time.sleep(a.interval)
        finally:
            status.update("stopped",phase="stopped")

if __name__=="__main__":
    try: main()
    except (LiveError,KeyError,ValueError,OSError) as exc:
        raise SystemExit(f"Listener stopped: {exc}")
