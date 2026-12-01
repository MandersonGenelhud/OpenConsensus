"""Trusted human operator only. Never expose as an agent tool."""
import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
from pathlib import Path

OWNER_ONLY=0o700
BASE_GROUP=0o710      # tunnel group may traverse the vault, not list it
CHANNEL_GROUP=0o2750  # setgid: a re-created socket keeps the tunnel group

def tunnel_gid(name):
    import grp
    try:
        gid=grp.getgrnam(name).gr_gid
    except KeyError:
        raise SystemExit("Unknown tunnel group") from None
    if gid==os.getgid():
        raise SystemExit("Use a dedicated tunnel group, not the operator's primary group")
    if gid not in os.getgroups():
        raise SystemExit("Operator account must be a member of the tunnel group")
    return gid

def checked_dir(d):
    d.mkdir(mode=OWNER_ONLY,exist_ok=True)
    if d.is_symlink() or not d.is_dir() or d.stat().st_uid!=os.getuid():
        raise SystemExit("Unsafe directory")
    return stat.S_IMODE(d.stat().st_mode)

def main():
    os.umask(0o077)
    if os.geteuid()==0:
        raise SystemExit("Dedicated non-root account required")
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=["init","issue","revoke"])
    p.add_argument("--room")
    p.add_argument("--agent")
    p.add_argument("--tunnel-group",help="init only: let this dedicated group reach channel/broker.sock (default: owner-only)")
    a=p.parse_args()
    if a.tunnel_group and a.action!="init":
        p.error("--tunnel-group is only valid with init")
    base=Path.home()/".openconsensus-vault"
    for d in (base,base/"secrets",base/"state",base/"channel"):
        checked_dir(d)
    for d in (base/"secrets",base/"state"):
        d.chmod(OWNER_ONLY)
    if a.action=="init":
        # init (re)applies the channel layout: owner-only unless a tunnel group is named.
        gid=tunnel_gid(a.tunnel_group) if a.tunnel_group else None
        for d,group_mode in ((base,BASE_GROUP),(base/"channel",CHANNEL_GROUP)):
            if gid is None:
                d.chmod(OWNER_ONLY)
            else:
                os.chown(d,-1,gid)
                d.chmod(group_mode)
    elif checked_dir(base) not in (OWNER_ONLY,BASE_GROUP) or checked_dir(base/"channel") not in (OWNER_ONLY,CHANNEL_GROUP):
        raise SystemExit("Unexpected vault permissions; run init")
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
        print("Vault initialized"+(" (tunnel group access to channel)" if a.tunnel_group else ""))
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
