"""Trusted human operator only. Never expose as an agent tool."""
import argparse
import hashlib
import json
import os
import re
import secrets
import tempfile
from pathlib import Path

def main():
    os.umask(0o077)
    if os.geteuid()==0:
        raise SystemExit("Dedicated non-root account required")
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=["init","issue","revoke"])
    p.add_argument("--room")
    p.add_argument("--agent")
    a=p.parse_args()
    base=Path.home()/".openconsensus-vault"
    for d in (base,base/"secrets",base/"state",base/"channel"):
        d.mkdir(mode=0o700,exist_ok=True)
        if d.is_symlink() or d.stat().st_uid!=os.getuid():
            raise SystemExit("Unsafe directory")
        d.chmod(0o700)
    key,reg=base/"secrets/data.key",base/"secrets/agents.json"
    if key.is_symlink() or reg.is_symlink():
        raise SystemExit("Unsafe secret path")
    if a.action=="init":
        if not key.exists():
            if (base/"state/secure.sqlite3").exists():
                raise SystemExit("Restore original key")
            with key.open("xb") as f:
                f.write(secrets.token_bytes(32))
        if not reg.exists():
            with reg.open("x") as f:
                f.write("{}")
        key.chmod(0o600);reg.chmod(0o600)
        print("Vault initialized")
        return
    if not key.is_file() or not reg.is_file():
        raise SystemExit("Run init first")
    if not all(x and x!="all" and re.fullmatch(r"[A-Za-z0-9_-]{1,64}",x) for x in (a.room,a.agent)):
        p.error("Valid room and agent required")
    identity={"room":a.room,"agent":a.agent}
    records={k:v for k,v in json.loads(reg.read_text()).items() if v!=identity}
    if a.action=="issue":
        token=secrets.token_hex(32)
        records[hashlib.sha256(token.encode()).hexdigest()]=identity
    with tempfile.NamedTemporaryFile(mode="w",dir=reg.parent,delete=False) as f:
        json.dump(records,f)
        f.flush()
        os.fsync(f.fileno())
        name=f.name
    os.chmod(name,0o600)
    os.replace(name,reg)
    if a.action=="issue":
        print("Save privately in the client secret configuration; never paste in chat or Git.")
        print(token)
    else:
        print("Revoked")
if __name__=="__main__":
    main()
