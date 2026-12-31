#!/usr/bin/env python3
"""Migrate the PRiSM JSON section without reading/copying any credentials."""
import argparse
import json
import os
import pathlib
import tempfile
from local_config import Configuration, ConfigError

def migrate(path):
    path=pathlib.Path(path).resolve()
    original=path.read_bytes()
    config=Configuration(path)
    raw=json.loads(original)
    if raw["prism"]==config.data["prism"]:
        return False
    raw["prism"]=config.data["prism"]
    fd,temp=tempfile.mkstemp(prefix=".prism-config-",dir=path.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            json.dump(raw,f,indent=2)
            f.write("\n")
        Configuration(temp)
        backup=path.with_name(path.name+".pre-prism-pkcs12")
        try:
            with os.fdopen(os.open(backup,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as f:
                f.write(original)
        except FileExistsError:
            pass
        os.replace(temp,path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    return True

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("config",type=pathlib.Path,nargs="?",default=pathlib.Path("runtime/config.json"))
    a=p.parse_args()
    try:
        changed=migrate(a.config)
    except (ConfigError,OSError) as exc:
        p.exit(1,f"Migration failed: {exc}\n")
    if changed:
        print(f"Updated PRiSM configuration. Backup: {a.config.name}.pre-prism-pkcs12")
    else:
        print("PRiSM certificate configuration is already current.")
    print("Review the PRiSM URL, identity and ConfigPaths. Add your private PKCS#12 and password, root and sub-CA files. No credentials were copied.")

if __name__=="__main__":
    main()
