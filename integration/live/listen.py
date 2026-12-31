#!/usr/bin/env python3
"""Poll completed GitHub push workflows and enqueue a local Jenkins build once per run."""
import argparse
import datetime as dt
import fcntl
import json
import os
import pathlib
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

def poll_once(github,jenkins,state,path):
    # Deduplicate by GitHub run ID, including reruns of the same push.
    # Store intent before sending a non-idempotent Jenkins request. An ambiguous
    # response is NOT retried automatically; reconcile with the Jenkins queue.
    runs=list(github.runs(state["since"]))
    runs.sort(key=lambda r:(r.get("created_at",""),r.get("id",0)))
    for run in runs:
        sha=validate_run(run)
        rid=str(run["id"])
        if rid in state["runs"] or run.get("created_at","")<state["since"]:
            continue
        state["runs"][rid]={"sha":sha,"status":"submitting","created_at":run["created_at"]}
        save(path,state)
        try:
            queue=jenkins.enqueue(run["id"],sha)
        except LiveError as exc:
            state["runs"][rid]["status"]="needs-reconciliation"
            save(path,state)
            print(f"Run {rid}: {exc}; inspect Jenkins queue before any manual retry",flush=True)
            continue
        state["runs"][rid].update(status="queued",queue=queue)
        save(path,state)
        print(f"GitHub run {rid} commit {sha}: queued Jenkins item {queue}",flush=True)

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

def poll_cycle(github,jenkins,state,path,*,check_ready=False):
    if check_ready:
        try:
            jenkins.ensure_ready()
        except LiveError as exc:
            print(f"Jenkins not ready: {exc}; no GitHub run consumed",flush=True)
            return False
    poll_once(github,jenkins,state,path)
    return True

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config",type=pathlib.Path,default=pathlib.Path("runtime/config.json"))
    parser.add_argument("--init",action="store_true",help="Start tracking future workflow runs; does not enqueue")
    parser.add_argument("--once",action="store_true")
    parser.add_argument("--container",action="store_true",
                        help="Use only the private Compose Jenkins service URL")
    parser.add_argument("--state-dir",type=pathlib.Path,
                        help="Existing persistent directory for state and lock")
    parser.add_argument("--interval",type=int,default=60)
    a=parser.parse_args()
    require(15<=a.interval<=3600,"Invalid polling interval")
    config=read_config(a.config)
    g=validate_target(config)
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
            save(state_path,{"since":now(),"runs":{}})
            print("Listener initialized; only future GitHub runs will trigger builds.")
            return
        state=read_config(state_path)
        gh=GitHub(token(secret_path(a.config,g["api_token_file"])))
        jenkins=Jenkins(j["api_url"] if a.container else j["browser_url"],j["user"],
                        token(secret_path(a.config,j["api_token_file"],"jenkins-secrets")),
                        container=a.container)
        print(f"Listening for successful {REPOSITORY} {BRANCH} push runs since {state['since']}",flush=True)
        while True:
            try:
                ready=poll_cycle(gh,jenkins,state,state_path,check_ready=a.container)
                if a.once and not ready:
                    raise LiveError("Jenkins live job unavailable; retry when ready")
            except LiveError as exc:
                print(f"Listener: {exc}; no build submitted for rejected event",flush=True)
                if a.once: raise
            if a.once: return
            time.sleep(a.interval)

if __name__=="__main__":
    try: main()
    except (LiveError,KeyError,ValueError,OSError) as exc:
        raise SystemExit(f"Listener stopped: {exc}")
