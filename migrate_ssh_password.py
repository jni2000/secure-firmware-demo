#!/usr/bin/env python3
"""Switch both existing manual-git SSH profiles to interactive password login."""
import argparse
import json
import os
from pathlib import Path
import tempfile

from local_config import Configuration, ConfigError

def migrate(path, developer_user=None, customer_user=None):
    path=Path(path).resolve()
    original=path.read_bytes()
    config=Configuration(path)
    for role,user in (("development",developer_user),("customer",customer_user)):
        config.data[role]["ssh_auth"]="password"
        config.data[role]["ssh_key_file"]=""
        if user is not None:
            config.data[role]["ssh_user"]=user
    # Validate the new configuration in the same directory as its secrets.
    fd,temp=tempfile.mkstemp(prefix=".ssh-password-",dir=path.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as stream:
            json.dump(config.data,stream,indent=2)
            stream.write("\n")
        Configuration(temp)
        backup=path.with_name(path.name+".pre-password")
        try:
            with os.fdopen(os.open(backup,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as stream:
                stream.write(original)
        except FileExistsError:
            # Keep the first backup; never overwrite it.
            pass
        os.replace(temp,path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("config",type=Path,nargs="?",default=Path("runtime/config.json"))
    p.add_argument("--developer-user",help="Existing Ubuntu SSH login username")
    p.add_argument("--customer-user",help="Existing Ubuntu SSH login username")
    a=p.parse_args()
    try:
        migrate(a.config,a.developer_user,a.customer_user)
    except (OSError,ConfigError) as exc:
        p.exit(1,f"Migration failed: {exc}\n")
    print("Both terminal profiles use interactive SSH passwords; no password stored.")
    print(f"Original configuration preserved in {a.config.name}.pre-password (first migration).")

if __name__=="__main__":
    main()
