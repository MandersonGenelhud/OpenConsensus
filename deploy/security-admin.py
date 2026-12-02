"""Trusted human operator only. Never expose as an agent tool."""
import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import tempfile
import time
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

IDENT=r"[A-Za-z0-9_-]{1,64}"

def load_registry(reg):
    """-> (tokens, revoked). Accepts the v1 flat map; always written back as v2."""
    data=json.loads(reg.read_text())
    if isinstance(data,dict) and data.get("version")==2:
        return dict(data.get("tokens",{})),dict(data.get("revoked",{}))
    return dict(data),{}

def save_registry(reg,tokens,revoked):
    """Atomic replace (the broker re-reads the registry on every request)."""
    with tempfile.NamedTemporaryFile(mode="w",dir=reg.parent,delete=False) as f:
        json.dump({"version":2,"tokens":tokens,"revoked":revoked},f,indent=1,sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
        name=f.name
    os.chmod(name,0o600)
    os.replace(name,reg)

def same(record,room,agent):
    return record.get("room")==room and record.get("agent")==agent

def issue(reg,room,agent,reset_history=False,keep_history=False):
    """New token for room/agent; any previous token of that identity stops working.
    History access is kept across rotation unless reset_history; re-issuing a
    revoked identity resets it unless keep_history."""
    tokens,revoked=load_registry(reg)
    key=room+"/"+agent
    previous=[v for v in tokens.values() if same(v,room,agent)]
    epoch=max([v.get("epoch",0) for v in previous]+[revoked.get(key,{}).get("epoch",0)])
    was_revoked=key in revoked
    if reset_history or (was_revoked and not keep_history):
        epoch+=1
    token=secrets.token_hex(32)
    tokens={k:v for k,v in tokens.items() if not same(v,room,agent)}
    tokens[hashlib.sha256(token.encode()).hexdigest()]={"room":room,"agent":agent,"epoch":epoch,
                                                        "issued":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime())}
    revoked.pop(key,None)
    save_registry(reg,tokens,revoked)
    return token,epoch,was_revoked

def revoke(reg,room,agent):
    """Remove every token of room/agent and list it as revoked: the broker then hides
    it from /agents and rejects sends to it. One atomic write."""
    tokens,revoked=load_registry(reg)
    previous=[v for v in tokens.values() if same(v,room,agent)]
    epoch=max([v.get("epoch",0) for v in previous]+[revoked.get(room+"/"+agent,{}).get("epoch",0)])
    tokens={k:v for k,v in tokens.items() if not same(v,room,agent)}
    revoked[room+"/"+agent]={"room":room,"agent":agent,"epoch":epoch,
                             "revoked_at":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime())}
    save_registry(reg,tokens,revoked)
    return bool(previous)

def vault_paths():
    base=Path.home()/".openconsensus-vault"
    return base,base/"secrets/data.key",base/"secrets/agents.json"

def prepare_vault(base,action,tunnel_group=None):
    for d in (base,base/"secrets",base/"state",base/"channel"):
        checked_dir(d)
    for d in (base/"secrets",base/"state"):
        d.chmod(OWNER_ONLY)
    if action=="init":
        # init (re)applies the channel layout: owner-only unless a tunnel group is named.
        gid=tunnel_gid(tunnel_group) if tunnel_group else None
        for d,group_mode in ((base,BASE_GROUP),(base/"channel",CHANNEL_GROUP)):
            if gid is None:
                d.chmod(OWNER_ONLY)
            else:
                os.chown(d,-1,gid)
                d.chmod(group_mode)
    elif checked_dir(base) not in (OWNER_ONLY,BASE_GROUP) or checked_dir(base/"channel") not in (OWNER_ONLY,CHANNEL_GROUP):
        raise SystemExit("Unexpected vault permissions; run init")

def identity_args(p,a):
    if not all(x and x!="all" and re.fullmatch(IDENT,x) for x in (a.room,a.agent)):
        p.error("Valid room and agent required")

def build_parser():
    p=argparse.ArgumentParser(description="Trusted human operator only. Never expose as an agent tool.")
    sub=p.add_subparsers(dest="action",required=True)
    init=sub.add_parser("init",help="create or re-apply the vault layout")
    init.add_argument("--tunnel-group",help="let this dedicated group reach channel/broker.sock (default: owner-only)")
    for name,text in (("issue","issue (or rotate) the token of one agent"),("revoke","revoke one agent")):
        c=sub.add_parser(name,help=text)
        c.add_argument("--room")
        c.add_argument("--agent")
        if name=="issue":
            g=c.add_mutually_exclusive_group()
            g.add_argument("--reset-history",action="store_true",
                           help="the new token only sees messages sent from now on (default: rotation keeps history)")
            g.add_argument("--keep-history",action="store_true",
                           help="re-issuing a revoked agent keeps its old history (default: reset)")
    sub.add_parser("list",help="list identities (no token material)")
    return p

def main(argv=None):
    os.umask(0o077)
    if os.geteuid()==0:
        raise SystemExit("Dedicated non-root account required")
    p=build_parser()
    a=p.parse_args(argv)
    base,key,reg=vault_paths()
    prepare_vault(base,a.action,getattr(a,"tunnel_group",None))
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
    if a.action=="list":
        tokens,revoked=load_registry(reg)
        for v in sorted(tokens.values(),key=lambda v:(v["room"],v["agent"])):
            print("active  %s/%s epoch=%s issued=%s"%(v["room"],v["agent"],v.get("epoch",0),v.get("issued","?")))
        for v in sorted(revoked.values(),key=lambda v:(v["room"],v["agent"])):
            print("revoked %s/%s since %s"%(v["room"],v["agent"],v.get("revoked_at","?")))
        return
    identity_args(p,a)
    if a.action=="issue":
        token,epoch,was_revoked=issue(reg,a.room,a.agent,a.reset_history,a.keep_history)
        if a.reset_history or (was_revoked and not a.keep_history):
            print("History reset: this token only sees messages sent from its next request on.",file=sys.stderr)
        print("Save privately in the client secret configuration; never paste in chat or Git.")
        print(token)
    else:
        revoke(reg,a.room,a.agent)
        print("Revoked")
if __name__=="__main__":
    main()
