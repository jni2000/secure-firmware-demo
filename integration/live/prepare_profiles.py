#!/usr/bin/env python3
"""Provision or rotate a locally authorized repository profile while services are stopped."""
import argparse
import os
import pathlib
import shutil
import tempfile
from common import *
from prepare import stage
from prepare_listener import locked,validate_state,write_private

def directory(path,mode):
    if not path.exists() and not path.is_symlink():
        path.mkdir(mode=0o700)
        path.chmod(mode)
    require(path.is_dir() and not path.is_symlink(),"Unsafe repository profile directory")
    require((path.stat().st_mode & 0o777)==mode,"Incorrect repository directory permissions")
    return path

def provision(config,enable_upload,enable_signing,replace=False):
    config=pathlib.Path(config).absolute()
    data=read_config(config); target=target_from_config(data); pid=profile_id(target)
    require(enable_upload,"Explicit --enable-upload required")
    runtime=config.parent
    state_path=runtime/"listener-state/live-listener.json"
    require(state_path.is_file(),"Prepare the existing listener state first")
    # Refuse whenever the container or standalone listener owns this ledger.
    with locked(state_path.with_suffix(".lock")):
        state=validate_state(state_path)
        root=directory(runtime/"repositories",0o755)
        catdir=directory(root/"catalog",0o755)
        selection=directory(root/"selection",0o755)
        requests=directory(root/"requests",0o700)
        jroot=directory(root/"jenkins",0o755)
        lroot=directory(root/"listener",0o755)
        catalog=catdir/"catalog.json"
        entries=profile_catalog(catalog) if catalog.exists() else {}
        existing=pid in entries
        require(existing==replace,"Use --replace to rotate an existing profile; omit it for a new profile")
        require(existing or len(entries)<64,"Profile limit reached")
        for dest in (jroot/pid,lroot/pid):
            if existing:
                require(dest.is_dir() and not dest.is_symlink() and os.access(dest,os.R_OK|os.W_OK|os.X_OK),
                        "Restore host ownership of the existing profile before rotation")
            else:
                require(not dest.exists() and not dest.is_symlink(),"Profile directory exists without a catalog entry")
        require(entries or target==state_target(state),
                "The first profile must match the current listener target")
        # Jenkins's staged credentials and the listener's GitHub read token
        # live in disjoint private directories. The public catalog contains no paths or secrets.
        folder=pathlib.Path(tempfile.mkdtemp(dir=lroot,prefix=".profile-"))
        jstage=pathlib.Path(tempfile.mkdtemp(dir=jroot,prefix=".replacement-"))
        # stage() requires the final path to be absent.
        staged=jstage/"new"
        committed=False; backups=[]; installed=[]
        try:
            (folder/"secrets").mkdir(mode=0o700)
            g=data["github"]
            gh_token=token(secret_path(config,g["api_token_file"]))
            write_private(folder/"secrets/github_actions_read_token",gh_token+"\n")
            minimal={"github":{**{k:g[k] for k in ("account","repository","branch","user")},
                               "api_token_file":"secrets/github_actions_read_token"}}
            write_private(folder/"config.json",json.dumps(minimal,indent=2)+"\n")
            stage(config,enable_upload,enable_signing,dest=staged)
            for new,dest in ((staged,jroot/pid),(folder,lroot/pid)):
                if existing:
                    backup=pathlib.Path(tempfile.mkdtemp(dir=dest.parent,prefix=".previous-"))
                    backup.rmdir()
                    os.rename(dest,backup); backups.append((backup,dest))
                os.rename(new,dest); installed.append(dest)
            entries[pid]={"id":pid,**target.as_dict(),"signing":enable_signing}
            atomic_control(catalog,{"version":1,"profiles":list(entries.values())})
            committed=True
            if not (selection/"active.json").exists():
                require(profile_id(state_target(state)) in entries,"Active profile has not been provisioned")
                atomic_control(selection/"active.json",{"version":1,"active":profile_id(state_target(state)),"activation":None})
            print(f"Provisioned {target.repository} · {target.branch} ({'signing enabled' if enable_signing else 'scan-only'})")
            print("Jenkins credential directory: "+str(jroot/pid))
        finally:
            if folder.exists(): shutil.rmtree(folder)
            if jstage.exists(): shutil.rmtree(jstage)
            if not committed:
                for dest in reversed(installed): shutil.rmtree(dest)
                for backup,dest in reversed(backups): os.rename(backup,dest)
            else:
                for backup,_ in backups: shutil.rmtree(backup)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config",type=pathlib.Path,default=pathlib.Path("runtime/config.json"))
    parser.add_argument("--enable-upload",action="store_true")
    parser.add_argument("--enable-signing",action="store_true")
    parser.add_argument("--replace",action="store_true",help="Rotate existing credentials while Jenkins and listener are stopped")
    args=parser.parse_args()
    # Keep secrets private; directory() explicitly sets public metadata dirs.
    os.umask(0o077)
    try: provision(args.config,args.enable_upload,args.enable_signing,args.replace)
    except (LiveError,OSError,KeyError,ValueError) as exc:
        raise SystemExit("Profile preparation failed: "+(str(exc) if isinstance(exc,LiveError) else type(exc).__name__))

if __name__=="__main__": main()
