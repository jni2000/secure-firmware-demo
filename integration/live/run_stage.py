#!/usr/bin/env python3
"""Trusted job entry point. Never execute checked-out firmware or its workflows."""
import hashlib
import os
import pathlib
import subprocess
import sys
from common import *

BASE=pathlib.Path(__file__).resolve().parent
CI=BASE.parent/"ci"
CONFIG=pathlib.Path(os.environ.get("LIVE_CONFIG_FILE","/opt/firmware-live/config/config.json"))
SOURCE=pathlib.Path.cwd()/"source"
URL="https://github.com/"+REPOSITORY+".git"
GIT_ENV={**os.environ,"GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null",
         "GIT_TERMINAL_PROMPT":"0","GIT_CONFIG_COUNT":"0"}
# Do not inherit git repository overrides from Jenkins or an agent environment.
for key in ("GIT_DIR","GIT_WORK_TREE","GIT_INDEX_FILE","GIT_OBJECT_DIRECTORY","GIT_ALTERNATE_OBJECT_DIRECTORIES"):
    GIT_ENV.pop(key,None)

def git(*args,cwd=None,output=False):
    command=["git","-c","core.hooksPath=/dev/null","-c","protocol.file.allow=never",*args]
    return subprocess.run(command,cwd=cwd,env=GIT_ENV,check=True,text=True,
                          stdout=subprocess.PIPE if output else None).stdout

def context():
    cfg=read_config(CONFIG); g=validate_target(cfg)
    sha=os.environ.get("COMMIT_SHA","")
    rid=os.environ.get("GITHUB_RUN_ID","")
    require(os.environ.get("REPOSITORY")==REPOSITORY and os.environ.get("BRANCH")==BRANCH and
            SHA.fullmatch(sha) and re.fullmatch(r"[1-9][0-9]{0,18}",rid),"Invalid pipeline parameters")
    gh=GitHub(token(secret_path(CONFIG,g["api_token_file"])))
    validate_run(gh.run(int(rid)),sha,int(rid))
    return cfg,sha

def verify_checkout(sha):
    require(SOURCE.is_dir() and not SOURCE.is_symlink() and
            git("rev-parse","HEAD",cwd=SOURCE,output=True).strip()==sha,"Source checkout SHA mismatch")

def checkout(sha):
    require(not SOURCE.exists(),"Source workspace already exists")
    git("init",str(SOURCE))
    git("remote","add","origin",URL,cwd=SOURCE)
    git("fetch","--no-tags","--depth","1","origin",sha,cwd=SOURCE)
    git("checkout","--detach","FETCH_HEAD",cwd=SOURCE)
    verify_checkout(sha)
    for name in ("evidence","signing"):
        target=SOURCE/name
        require(not target.exists() and not target.is_symlink(),
                "Firmware tree uses a reserved evidence/signing directory")

def branch_head(sha):
    expected=f"{sha}\trefs/heads/{BRANCH}"
    actual=git("ls-remote","--heads",URL,"refs/heads/"+BRANCH,output=True).strip()
    require(actual==expected,"Branch moved after scan; refuse signing of superseded revision")

def adapter(action,cfg,sha):
    verify_checkout(sha)
    env={**GIT_ENV,"REPOSITORY":REPOSITORY,"BRANCH":BRANCH,"COMMIT":sha,
         "SODIACS_CONFIG_FILE":str(CONFIG),"PRISM_CONFIG_FILE":str(CONFIG),
         "SODIACS_ENABLE_UPLOAD":"yes" if cfg["live"]["upload"] else "no",
         "PRISM_ENABLE_SIGNING":"yes" if cfg["live"]["signing"] else "no",
         "SIGN_REPORT":str(cfg["release"]["sign_scan_report"]).lower()}
    for key in ("PYTHONPATH","PYTHONHOME","PRISM_PKCS12_PASSWORD","PRISM_CLIENT_KEY_PASSWORD"):
        env.pop(key,None)
    if action=="sign":
        require((CI/"prism_tls.py").is_file(),"PKCS#12 patch not applied")
        branch_head(sha)
        reviewer=os.environ.get("LIVE_REVIEWER","")
        require(reviewer==cfg["jenkins"]["approver"],"Reviewer does not match configured approver")
        approved=os.environ.get("APPROVED_SCAN_REPORT_SHA256","")
        require(re.fullmatch(r"[0-9a-f]{64}",approved),"Missing approved scan digest")
        env.update(REVIEWER=reviewer,SCAN_REPORT_SHA256=approved)
    # The Python script is mounted from the trusted demo, never the pushed repo.
    subprocess.run(["/usr/bin/python3","-E","-s",str(CI/"vendor_adapter.py"),action],
                   cwd=SOURCE,env=env,check=True)

def report_digest(cfg,sha):
    verify_checkout(sha)
    report=SOURCE/"evidence/scan-report.json"
    require(report.is_file() and not report.is_symlink() and not report.parent.is_symlink(),
            "No complete scan evidence")
    raw=report.read_bytes(); data=json.loads(raw)
    require(data.get("repository")==REPOSITORY and data.get("branch")==BRANCH and
            data.get("commit")==sha and data.get("status")=="COMPLETED" and
            all(type(data.get("counts",{}).get(k)) is int and data["counts"][k]==0 for k in ("critical","high")),
            "Scan policy failed or invalid report binding; review artifacts")
    require(cfg["live"]["signing"] is True,"Signing not opted in; scan evidence retained")
    print(hashlib.sha256(raw).hexdigest())

def main():
    require(len(sys.argv)==2,"Expected preflight, checkout, scan, review-digest, approver or sign")
    cfg,sha=context()
    action=sys.argv[1]
    if action=="preflight":
        require(cfg["live"]["upload"] is True,"Source upload not enabled")
        print("Validated successful push run and exact commit.")
    elif action=="checkout": checkout(sha)
    elif action in ("scan","sign"): adapter(action,cfg,sha)
    elif action=="review-digest": report_digest(cfg,sha)
    elif action=="approver": print(cfg["jenkins"]["approver"])
    else: raise LiveError("Unknown stage")

if __name__=="__main__":
    try: main()
    except (LiveError,KeyError,ValueError,OSError,subprocess.CalledProcessError) as exc:
        # No raw subprocess arguments, file contents, credential data or URLs.
        print("Live stage failed: "+(str(exc) if isinstance(exc,LiveError) else type(exc).__name__),file=sys.stderr)
        sys.exit(1)
