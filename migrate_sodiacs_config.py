#!/usr/bin/env python3
"""Migrate the SODIACS JSON section without reading/copying any API keys."""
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
    if raw["sodiacs"]==config.data["sodiacs"]:
        return False
    raw["sodiacs"]=config.data["sodiacs"]
    fd,temp=tempfile.mkstemp(prefix=".sodiacs-config-",dir=path.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            json.dump(raw,f,indent=2)
            f.write("\n")
        Configuration(temp)
        backup=path.with_name(path.name+".pre-sodiacs-keys")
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
        print(f"Updated SODIACS configuration. Backup: {a.config.name}.pre-sodiacs-keys")
    else:
        print("SODIACS API key configuration is already current.")
    print("Set the tenant URLs and store the vendor and customer API keys separately. No key values were read or copied.")

if __name__=="__main__":
    main()
