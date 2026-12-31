#!/usr/bin/env python3
"""Stage only listener credentials and migrate the existing deduplication state."""
import argparse
import contextlib
import fcntl
import json
import os
import pathlib
import re
import shutil
import tempfile

from common import (DOCKER_JENKINS_URL, LiveError, REPOSITORY, BRANCH,
                    local_jenkins_url, read_config, require, secret_path,
                    token, validate_target)
from listen import now, save

def private_dir(path, *, create=False):
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    require(path.is_dir() and not path.is_symlink() and not (path.stat().st_mode & 0o077),
            "Listener directory must be private, nonsymlinked and mode 0700")
    return path

@contextlib.contextmanager
def locked(path):
    require(not path.is_symlink(), "Unsafe listener lock")
    with path.open("a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise LiveError("Listener is running; stop the old shell process and listener container first") from None
        yield

def validate_state(path):
    data=read_config(path)
    require(isinstance(data.get("since"),str) and
            re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",data["since"]) and
            isinstance(data.get("runs"),dict),"Invalid listener state; do not initialize over it")
    for rid,entry in data["runs"].items():
        require(re.fullmatch(r"[1-9][0-9]*",rid) and isinstance(entry,dict) and
                re.fullmatch(r"[0-9a-f]{40}",str(entry.get("sha",""))) and
                entry.get("status") in ("submitting","needs-reconciliation","queued"),
                "Invalid listener run record; reconcile state manually")
    return data

def write_private(path, value):
    with path.open("x",encoding="utf-8") as f:
        f.write(value)
    path.chmod(0o600)

def prepare(config_path, *, initialize=False):
    # Caller runs as the same host account that ran the standalone listener.
    # Preserve the original runtime config and never mount it in this service.
    config=read_config(config_path)
    g=validate_target(config)
    j=config["jenkins"]
    require(j["enabled"] is True,"Jenkins is disabled")
    require(isinstance(j["api_url"],str) and j["api_url"].rstrip("/")==DOCKER_JENKINS_URL,
            "Set jenkins.api_url to http://jenkins:8080 for the Compose listener")
    browser=local_jenkins_url(j["browser_url"])
    require(isinstance(j["user"],str) and re.fullmatch(r"[A-Za-z0-9_.@-]+",j["user"]),
            "Invalid Jenkins username")
    github_token=token(secret_path(config_path,g["api_token_file"]))
    jenkins_token=token(secret_path(config_path,j["api_token_file"],"jenkins-secrets"))
    root=config_path.resolve().parent
    legacy=root/"live-listener.json"
    state_dir=root/"listener-state"
    dest=root/"listener-credentials"
    # Lock the legacy path FIRST. Even an older standalone listener cannot race
    # state migration. The new lock is shared by container and updated host CLI.
    with locked(legacy.with_suffix(".lock")):
        private_dir(state_dir,create=True)
        private_dir(root/"listener-status",create=True)
        state=state_dir/"live-listener.json"
        with locked(state.with_suffix(".lock")):
            require(not legacy.is_symlink() and not state.is_symlink(),"Unsafe listener state")
            require(not (legacy.exists() and state.exists()),
                    "Both old and new listener state exist; reconcile manually")
            if legacy.exists() or state.exists():
                require(not initialize,"Listener already initialized; do not reset deduplication state")
                old=validate_state(legacy if legacy.exists() else state)
            else:
                require(initialize,"Existing listener state not found; use --init only for a brand-new listener")
                old=None
            require(not dest.is_symlink(),"Unsafe listener credential directory")
            if dest.exists(): private_dir(dest)
            folder=pathlib.Path(tempfile.mkdtemp(dir=root,prefix=".listener-credentials-"))
            backup=None
            try:
                (folder/"secrets").mkdir(mode=0o700)
                (folder/"jenkins-secrets").mkdir(mode=0o700)
                write_private(folder/"secrets/github_actions_read_token",github_token+"\n")
                write_private(folder/"jenkins-secrets/api_token",jenkins_token+"\n")
                minimal={
                    "github": {"account":REPOSITORY.split("/")[0],"repository":REPOSITORY.split("/")[1],
                               "branch":BRANCH,"user":g["user"],"api_token_file":"secrets/github_actions_read_token"},
                    "jenkins":{"enabled":True,"api_url":DOCKER_JENKINS_URL,"browser_url":browser,
                               "user":j["user"],"api_token_file":"jenkins-secrets/api_token"},
                }
                write_private(folder/"config.json",json.dumps(minimal,indent=2)+"\n")
                if legacy.exists():
                    # Same filesystem; a single atomic move, not a fresh copy.
                    os.rename(legacy,state)
                    for directory in (root,state_dir):
                        fd=os.open(directory,os.O_RDONLY)
                        try: os.fsync(fd)
                        finally: os.close(fd)
                    print("Migrated the original listener state without resetting any run IDs.")
                elif old is None:
                    old={"since":now(),"runs":{}}
                    save(state,old)
                    print("Initialized new listener state; only future runs will trigger.")
                else:
                    print("Existing listener state retained.")
                if dest.exists():
                    backup=pathlib.Path(tempfile.mkdtemp(dir=root,prefix=".listener-previous-"))
                    backup.rmdir()
                    os.rename(dest,backup)
                try:
                    os.rename(folder,dest)
                except OSError:
                    if backup is not None:
                        os.rename(backup,dest)
                        backup=None
                    raise
                if backup is not None: shutil.rmtree(backup)
                print(f"Preserved {len(old['runs'])} recorded GitHub run IDs, since {old['since']}.")
                print("Staged only GitHub read token and Jenkins API token. No other secrets copied.")
                print(f"Run listener as host UID:GID {os.getuid()}:{os.getgid()}.")
            finally:
                if folder.exists(): shutil.rmtree(folder)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",type=pathlib.Path,default=pathlib.Path("runtime/config.json"))
    p.add_argument("--init",action="store_true",help="Initialize only a brand-new listener (never use for migration)")
    a=p.parse_args()
    os.umask(0o077)
    prepare(a.config,initialize=a.init)

if __name__=="__main__":
    try: main()
    except (LiveError, KeyError, ValueError, OSError) as exc:
        raise SystemExit("Listener preparation failed: "+(str(exc) if isinstance(exc,LiveError) else type(exc).__name__))
