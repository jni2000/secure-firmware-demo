#!/usr/bin/env python3
"""Set the target and stage only the credentials required by the local live Jenkins job."""
import argparse
import json
import os
import pathlib
import shutil
import tempfile
from common import *

def write_json(path,data):
    with path.open("x") as f:
        json.dump(data,f,indent=2); f.write("\n")

def configure(path):
    data=read_config(path)
    expected={"account":"jni2000","repository":"stm32-mw-mcuboot","branch":"main","user":"jni2000"}
    if all(data["github"].get(k)==v for k,v in expected.items()):
        return
    backup=path.with_name(path.name+".pre-live-push")
    if not backup.exists():
        with os.fdopen(os.open(backup,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as f: f.write(path.read_bytes())
    data["github"].update(expected)
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix=".config-")
    try:
        with os.fdopen(fd,"w") as f: json.dump(data,f,indent=2); f.write("\n")
        os.replace(tmp,path)
    finally: pathlib.Path(tmp).unlink(missing_ok=True)

def stage(path, enable_upload, enable_signing):
    data=read_config(path); g=validate_target(data)
    require(enable_upload,"Explicit --enable-upload required before sending source externally")
    if enable_signing:
        require(data["prism"].get("auth_mode")=="pkcs12",
                "Apply and configure the preceding PRiSM PKCS#12 patch first")
        require((pathlib.Path(__file__).resolve().parent.parent/"ci/prism_tls.py").is_file(),
                "Missing PRiSM PKCS#12 client implementation")
    dest=path.parent/"live-credentials"
    require(not dest.exists() and not dest.is_symlink(),
            "Staged directory exists; stop live builds and remove it before restaging")
    folder=pathlib.Path(tempfile.mkdtemp(dir=path.parent,prefix=".live-credentials-"))
    try:
        (folder/"secrets").mkdir(mode=0o700)
        def copy(ref,name,private=True):
            source=secret_path(path,ref)
            if private: private_file(source)
            else: require(source.is_file() and not source.is_symlink(),"Missing CA file")
            require(0<source.stat().st_size<=20*1024*1024,"Invalid credential size")
            target=folder/"secrets"/name
            with source.open("rb") as inp,target.open("xb") as out: shutil.copyfileobj(inp,out)
            target.chmod(0o600)
            return "secrets/"+name
        github={k:g[k] for k in ("account","repository","branch","user")}
        github["api_token_file"]=copy(g["api_token_file"],"github_actions_read_token")
        token(folder/github["api_token_file"])
        sodiacs=dict(data["sodiacs"])
        require(sodiacs["api_key_header"]=="X-API-KEY","SODIACS header mismatch")
        sodiacs["vendor_api_key_file"]=copy(sodiacs["vendor_api_key_file"],"sodiacs_vendor_api_key")
        token(folder/sodiacs["vendor_api_key_file"])
        sodiacs["customer_api_key_file"]="secrets/customer-key-not-provisioned"
        prism={}
        if enable_signing:
            prism=dict(data["prism"])
            require(not prism["client_certificate_file"] and not prism["client_private_key_file"],
                    "PKCS#12 mode must not include PEM private credentials")
            for key,name,private in (("client_pkcs12_file","prism-client.p12",True),
                    ("client_pkcs12_password_file","prism-p12-password",True),
                    ("root_ca_file","prism-root-ca.crt",False)):
                prism[key]=copy(prism[key],name,private)
            prism["sub_ca_files"]=[copy(ref,f"prism-sub-ca-{i}.crt",False) for i,ref in enumerate(prism["sub_ca_files"])]
        approver=data["jenkins"]["approver"]
        require(isinstance(approver,str) and re.fullmatch(r"[A-Za-z0-9_.@-]+",approver),
                "Configure an explicit Jenkins approver username")
        require(type(data["release"]["sign_scan_report"]) is bool,"Invalid sign_scan_report")
        target={"github":github,"sodiacs":sodiacs,"prism":prism,
                "jenkins":{"approver":approver},"release":data["release"],
                "live":{"upload":True,"signing":enable_signing}}
        write_json(folder/"config.json",target)
        os.rename(folder,dest)
        print("Staged private live credentials. Customer key, SSH keys and Jenkins token were not copied.")
    finally:
        if folder.exists(): shutil.rmtree(folder)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",type=pathlib.Path,default=pathlib.Path("runtime/config.json"))
    p.add_argument("--configure",action="store_true")
    p.add_argument("--stage",action="store_true")
    p.add_argument("--enable-upload",action="store_true")
    p.add_argument("--enable-signing",action="store_true")
    a=p.parse_args(); os.umask(0o077)
    require(a.configure or a.stage,"Select --configure or --stage")
    if a.configure: configure(a.config); print("GitHub target configured.")
    if a.stage: stage(a.config,a.enable_upload,a.enable_signing)

if __name__=="__main__":
    try: main()
    except (LiveError,KeyError,ValueError,OSError) as exc:
        raise SystemExit(f"Preparation failed: {exc}")
