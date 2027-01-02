#!/usr/bin/env python3
"""Trusted job entry point. Never execute checked-out firmware or its workflows."""
import hashlib
import gzip
import os
import pathlib
import subprocess
import sys
import xml.etree.ElementTree as ET
from common import *

BASE=pathlib.Path(__file__).resolve().parent
CI=BASE.parent/"ci"
CONFIG=pathlib.Path(os.environ.get("LIVE_CONFIG_FILE","/opt/firmware-live/config/config.json"))
SOURCE=pathlib.Path.cwd()/"source"
GIT_ENV={**os.environ,"GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null",
         "GIT_TERMINAL_PROMPT":"0","GIT_CONFIG_COUNT":"0","GIT_CONFIG_SYSTEM":"/dev/null"}
# Do not inherit git repository overrides from Jenkins or an agent environment.
for key in ("GIT_DIR","GIT_WORK_TREE","GIT_INDEX_FILE","GIT_OBJECT_DIRECTORY","GIT_ALTERNATE_OBJECT_DIRECTORIES"):
    GIT_ENV.pop(key,None)
for key in list(GIT_ENV):
    if key.startswith(("GIT_TRACE","GIT_CONFIG_KEY_","GIT_CONFIG_VALUE_")) or key in {
            "GIT_CONFIG_PARAMETERS","GIT_CURL_VERBOSE","GIT_ASKPASS","SSH_ASKPASS"}:
        GIT_ENV.pop(key,None)

def git(*args,cwd=None,output=False,auth=None):
    command=["git","-c","core.hooksPath=/dev/null","-c","protocol.file.allow=never",
             "-c","http.followRedirects=false",*args]
    env=dict(GIT_ENV)
    if auth is not None:
        # The read token is passed only to trusted Git's HTTPS network
        # operations, never in the clone URL, arguments, repo config or output.
        env.update(GIT_CONFIG_COUNT="1",GIT_CONFIG_KEY_0="http.https://github.com/.extraHeader",
                   GIT_CONFIG_VALUE_0="Authorization: Basic "+base64.b64encode(
                       ("x-access-token:"+auth).encode()).decode())
    try:
        return subprocess.run(command,cwd=cwd,env=env,check=True,text=True,
                              stdout=subprocess.PIPE if output else None,
                              stderr=subprocess.DEVNULL if auth is not None else None).stdout
    except subprocess.CalledProcessError:
        if auth is not None:
            raise LiveError("GitHub HTTPS checkout or branch check failed; verify repo, token Contents read, and network") from None
        raise

def requested_target():
    return Target(os.environ.get("REPOSITORY",""),os.environ.get("BRANCH",""))

def select_profile(action):
    global CONFIG
    root=os.environ.get("LIVE_PROFILE_ROOT")
    selected=os.environ.get("LIVE_ACTIVE_FILE")
    if not root and not selected:
        return None
    require(root and selected,"Incomplete Jenkins repository profile configuration")
    pin=pathlib.Path.cwd()/".live-profile.json"
    if action=="recovery-status":
        active=read_public_json(selected).get("active")
        require(isinstance(active,str) and re.fullmatch(r"[0-9a-f]{64}",active),"No active repository")
        path=pathlib.Path(root)/active/"config.json"
        data=read_config(path);target=target_from_config(data)
        require(profile_id(target)==active,"Active profile mismatch")
        CONFIG=path
        return None
    target=requested_target(); pid=profile_id(target)
    binding={"id":pid,**target.as_dict(),"commit":os.environ.get("COMMIT_SHA",""),
             "run_id":os.environ.get("GITHUB_RUN_ID","")}
    path,cfg=profile_config(root,target)
    if action=="preflight":
        active=read_public_json(selected)
        require(active.get("version")==1 and active.get("active")==pid,
                "Pipeline target is not currently active")
        require(not pin.exists() and not pin.is_symlink(),"Build profile already pinned")
        CONFIG=path
        return pin,binding
    require(read_config(pin)==binding,"Build profile identity mismatch")
    # A manual job may race the idle check. Once preflight pins an authorized
    # target, later stages use that immutable profile, not the new active target.
    CONFIG=path
    return None

def context():
    cfg=read_config(CONFIG); g=validate_target(cfg); target=target_from_config(cfg)
    sha=os.environ.get("COMMIT_SHA","")
    rid=os.environ.get("GITHUB_RUN_ID","")
    require(os.environ.get("REPOSITORY","").lower()==target.repository and os.environ.get("BRANCH")==target.branch and
            SHA.fullmatch(sha) and re.fullmatch(r"[1-9][0-9]{0,18}",rid),"Invalid pipeline parameters")
    gh=GitHub(token(secret_path(CONFIG,g["api_token_file"])),target)
    validate_run(gh.run(int(rid)),target,sha,int(rid))
    return cfg,sha

def verify_checkout(sha):
    require(SOURCE.is_dir() and not SOURCE.is_symlink() and
            git("rev-parse","HEAD",cwd=SOURCE,output=True).strip()==sha,"Source checkout SHA mismatch")

def checkout(sha,target,auth):
    require(not SOURCE.exists(),"Source workspace already exists")
    git("init",str(SOURCE))
    git("remote","add","origin",target.clone_url,cwd=SOURCE)
    git("fetch","--no-tags","--depth","1",target.clone_url,sha,cwd=SOURCE,auth=auth)
    git("checkout","--detach","FETCH_HEAD",cwd=SOURCE)
    verify_checkout(sha)
    for name in ("evidence","signing"):
        reserved=SOURCE/name
        require(not reserved.exists() and not reserved.is_symlink(),
                "Firmware tree uses a reserved evidence/signing directory")

def branch_head(sha,target,auth):
    expected=f"{sha}\trefs/heads/{target.branch}"
    actual=git("ls-remote","--heads",target.clone_url,"refs/heads/"+target.branch,
               output=True,auth=auth).strip()
    require(actual==expected,"Branch moved after scan; refuse signing of superseded revision")

RECOVERY_RECEIPTS=("package.json","upload-file.json","scan-submission.json")
MAX_RECEIPT=4*1024*1024

def safe_archive_path(root, relative):
    path=root
    for component in pathlib.PurePosixPath(relative).parts:
        path=path/component
        require(not path.is_symlink(),"Recovery archive contains a symlink")
    return path

def archive_bytes(path):
    require(path.is_file() and not path.is_symlink() and
            0 < path.stat().st_size <= MAX_RECEIPT,"Missing or invalid recovery receipt")
    return path.read_bytes()

def archive_json(path):
    try:
        data=json.loads(archive_bytes(path))
    except (ValueError, OSError):
        raise LiveError("Unreadable recovery receipt") from None
    require(isinstance(data,dict),"Invalid recovery receipt")
    return data

def prior_commit(build,sha,target):
    # Default local Jenkins storage: identify an earlier invocation even when
    # artifact archiving failed. Never silently create a duplicate package.
    xml=safe_archive_path(build,"build.xml")
    require(xml.is_file() and xml.stat().st_size<=MAX_RECEIPT,
            "Prior Jenkins build metadata unavailable")
    try:
        tree=ET.fromstring(xml.read_bytes())
    except (ET.ParseError,OSError):
        raise LiveError("Cannot read prior Jenkins build metadata") from None
    params={}
    for node in tree.iter():
        if node.tag.endswith("StringParameterValue"):
            name=node.findtext("name")
            if name in {"COMMIT_SHA","REPOSITORY","BRANCH"}:
                require(name not in params,"Duplicate prior build binding")
                params[name]=node.findtext("value")
    if params.get("COMMIT_SHA")!=sha:
        return False
    # Do not infer identity from the commit alone: repositories may share
    # commits (forks) and branches can point to the same commit.
    require(isinstance(params.get("REPOSITORY"),str) and isinstance(params.get("BRANCH"),str),
            "Prior build target missing; reconcile before retrying this commit")
    return Target(params["REPOSITORY"],params["BRANCH"])==target

def stopped_before_first_signing(build,sha,target):
    """Allow completed-scan recovery only for the explicit scan-only stop.

    Jenkins' local build history is trusted. Unknown, missing, truncated or
    ambiguous history never authorizes a second signing attempt.
    """
    require(prior_commit(build,sha,target),"Completed scan build metadata does not match commit")
    signed=safe_archive_path(build,"archive/source/signing")
    require(not signed.exists(),"Previous signing evidence exists; manual reconciliation required")
    log=safe_archive_path(build,"log")
    compressed=False
    if not log.exists():
        log=safe_archive_path(build,"log.gz")
        compressed=True
    require(log.is_file(),"Previous Jenkins console log unavailable")
    limit=32*1024*1024
    try:
        with (gzip.open(log,"rb") if compressed else log.open("rb")) as f:
            raw=f.read(limit+1)
    except (OSError,EOFError):
        raise LiveError("Previous Jenkins console log unreadable") from None
    require(len(raw)<=limit,"Previous Jenkins console log too large")
    require(b"LIVE_STAGE|SCAN_COMPLETE" in raw and
            b"Live stage failed: Signing not opted in; scan evidence retained" in raw and
            b"Finished: FAILURE" in raw and
            not any(marker in raw for marker in (b"LIVE_STAGE|WAITING_APPROVAL",
                b"LIVE_STAGE|APPROVED",b"LIVE_STAGE|SIGNING",b"PRISM_EVENT|")),
            "Completed scan evidence already exists; automatic re-signing/re-upload refused")

def find_recovery(sha,target,before=None):
    require(os.environ.get("JOB_NAME")==JOB,"Recovery requires the local live Jenkins job")
    home=os.environ.get("JENKINS_HOME")
    require(home and pathlib.Path(home).is_absolute(),"Jenkins home is unavailable")
    builds=safe_archive_path(pathlib.Path(home),"jobs/"+JOB+"/builds")
    require(builds.is_dir(),"Local Jenkins build archive is unavailable")
    if before is not None:
        require(re.fullmatch(r"[1-9][0-9]*",before),"Invalid Jenkins build number")
    numbers=sorted((int(p.name) for p in builds.iterdir()
                    if re.fullmatch(r"[1-9][0-9]*",p.name) and
                    (before is None or int(p.name)<int(before))),reverse=True)
    for number in numbers:
        build=safe_archive_path(builds,str(number))
        require(build.is_dir(),"Prior Jenkins build directory unavailable")
        if not prior_commit(build,sha,target):
            continue
        evidence=safe_archive_path(build,"archive/source/evidence")
        package_path=safe_archive_path(evidence,"package.json")
        require(package_path.exists(),
                "Earlier build for this target and commit has no package receipt; reconcile it before retrying")
        package=archive_json(package_path)
        require(package.get("commit")==sha and isinstance(package.get("repository"),str) and
                package["repository"].lower()==target.repository and package.get("branch")==target.branch,
                "Prior package receipt has wrong repository/branch/commit")
        if safe_archive_path(evidence,"scan-report.json").exists():
            # Recover the exact scan only when the earlier run stopped at the
            # scan-only gate before any approval or signing stage. All reports
            # will be downloaded and verified again; approval remains required.
            stopped_before_first_signing(build,sha,target)
        receipts={name:archive_bytes(safe_archive_path(evidence,name)) for name in RECOVERY_RECEIPTS}
        submission=archive_json(safe_archive_path(evidence,"scan-submission.json"))
        package_id,scan_id=package.get("id"),submission.get("id")
        require(all(isinstance(x,str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",x)
                    for x in (package_id,scan_id)) and
                submission.get("softwarePackageId")==package_id,
                "Prior scan receipt has invalid identity")
        return number,package_id,scan_id,receipts
    return None

def recovery_status(sha,target):
    result=find_recovery(sha,target)
    require(result is not None,"No matching archived recovery receipts; do not retry this failed scan yet")
    number,package_id,scan_id,_=result
    print(f"Recovery available: Jenkins build #{number}, package={package_id}, scan={scan_id}")

def restore_recovery(sha,target,*,signing_enabled=False):
    before=os.environ.get("BUILD_NUMBER","")
    result=find_recovery(sha,target,before=before)
    if result is None:
        return False
    number,package_id,scan_id,receipts=result
    prior=pathlib.Path(os.environ["JENKINS_HOME"])/"jobs"/JOB/"builds"/str(number)
    if safe_archive_path(prior,"archive/source/evidence/scan-report.json").exists():
        require(signing_enabled is True,"Enable live PRiSM signing before recovering the completed scan")
        print(f"Previous build #{number} stopped before approval/signing; retrieving existing completed scan for fresh review.",flush=True)
    evidence=SOURCE/"evidence"
    evidence.mkdir(mode=0o700,exist_ok=False)
    for name,raw in receipts.items():
        with (evidence/name).open("xb") as stream:
            stream.write(raw)
    print(f"Resuming existing SODIACS scan: package={package_id}, scan={scan_id} (Jenkins build #{number}); no upload or new scan.",flush=True)
    return True

def adapter(action,cfg,sha):
    verify_checkout(sha)
    target=target_from_config(cfg)
    env={**GIT_ENV,"REPOSITORY":target.repository,"BRANCH":target.branch,"COMMIT":sha,
         "SODIACS_CONFIG_FILE":str(CONFIG),"PRISM_CONFIG_FILE":str(CONFIG),
         "SODIACS_ENABLE_UPLOAD":"yes" if cfg["live"]["upload"] else "no",
         "PRISM_ENABLE_SIGNING":"yes" if cfg["live"]["signing"] else "no",
         "SIGN_REPORT":str(cfg["release"]["sign_scan_report"]).lower()}
    for key in ("PYTHONPATH","PYTHONHOME","PRISM_PKCS12_PASSWORD","PRISM_CLIENT_KEY_PASSWORD"):
        env.pop(key,None)
    if action=="sign":
        require((CI/"prism_tls.py").is_file(),"PKCS#12 patch not applied")
        branch_head(sha,target,token(secret_path(CONFIG,cfg["github"]["api_token_file"])))
        reviewer=os.environ.get("LIVE_REVIEWER","")
        require(reviewer==cfg["jenkins"]["approver"],"Reviewer does not match configured approver")
        approved=os.environ.get("APPROVED_SCAN_REPORT_SHA256","")
        require(re.fullmatch(r"[0-9a-f]{64}",approved),"Missing approved scan digest")
        env.update(REVIEWER=reviewer,SCAN_REPORT_SHA256=approved)
    if action=="scan" and restore_recovery(sha,target,signing_enabled=cfg["live"]["signing"]):
        action="resume_scan"
    # The Python script is mounted from the trusted demo, never the pushed repo.
    subprocess.run(["/usr/bin/python3","-E","-s",str(CI/"vendor_adapter.py"),action],
                   cwd=SOURCE,env=env,check=True)

def report_digest(cfg,sha):
    verify_checkout(sha)
    report=SOURCE/"evidence/scan-report.json"
    require(report.is_file() and not report.is_symlink() and not report.parent.is_symlink(),
            "No complete scan evidence")
    raw=report.read_bytes(); data=json.loads(raw)
    target=target_from_config(cfg)
    require(data.get("repository")==target.repository and data.get("branch")==target.branch and
            data.get("commit")==sha and data.get("status")=="COMPLETED" and
            all(type(data.get("counts",{}).get(k)) is int and data["counts"][k]==0 for k in ("critical","high")),
            "Scan policy failed or invalid report binding; review artifacts")
    require(cfg["live"]["signing"] is True,"Signing not opted in; scan evidence retained")
    print(hashlib.sha256(raw).hexdigest())

def main():
    require(len(sys.argv)==2,"Expected preflight, checkout, scan, review-digest, approver, sign or recovery-status")
    action=sys.argv[1]
    pin=select_profile(action)
    if action=="recovery-status":
        sha=os.environ.get("COMMIT_SHA","")
        require(SHA.fullmatch(sha),"Invalid commit SHA")
        recovery_status(sha,target_from_config(read_config(CONFIG)))
        return
    cfg,sha=context()
    if action=="preflight":
        require(cfg["live"]["upload"] is True,"Source upload not enabled")
        if pin:
            # Workspace root is trusted; no checked-out code is executed.
            with os.fdopen(os.open(pin[0],os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"w") as f:
                json.dump(pin[1],f)
        print("Validated successful push run and exact commit.")
    elif action=="checkout": checkout(sha,target_from_config(cfg),token(secret_path(CONFIG,cfg["github"]["api_token_file"])))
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
