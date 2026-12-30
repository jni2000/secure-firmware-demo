#!/usr/bin/env python3
"""Add isolated terminal profiles and the new demo job to a v2 config."""
import argparse,json,os,pathlib,shutil
p=argparse.ArgumentParser()
p.add_argument("config",type=pathlib.Path,nargs="?",default=pathlib.Path("runtime/config.json"))
a=p.parse_args()
template=json.loads((pathlib.Path(__file__).resolve().parent/"config.example.json").read_text())
old=json.loads(a.config.read_text())
if old.get("mode")!="simulation": p.error("Expected v2 simulation configuration")
for k in ("customer","terminal_gateway"):
    old.setdefault(k,template[k])
old["development"].setdefault("ssh_auth","key")
if old["development"]["ssh_key_file"].startswith("secrets/"):
    old["development"]["ssh_key_file"]="terminal-secrets/developer_key"
if old["development"]["known_hosts_file"].startswith("secrets/"):
    old["development"]["known_hosts_file"]=template["development"]["known_hosts_file"]
old["jenkins"]["job"]=template["jenkins"]["job"]
backup=a.config.with_name(a.config.name+".pre-manual")
if not backup.exists():
    shutil.copyfile(a.config,backup);backup.chmod(0o600)
temp=a.config.with_name(a.config.name+".tmp")
fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,"w") as f:json.dump(old,f,indent=2);f.write("\n")
os.replace(temp,a.config)
print("Added manual terminals; configure SSH authentication and verified known_hosts in the configured terminal-secrets directory. No credentials were copied.")
