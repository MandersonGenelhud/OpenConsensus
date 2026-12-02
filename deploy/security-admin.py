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

# ------------------------------------------------------------ backup / keys
CONTAINER="openconsensus-secure"
IMAGE="localhost/openconsensus-secure:preview"

def utc_stamp():
    return time.strftime("%Y%m%dT%H%M%SZ",time.gmtime())

def broker_module():
    """secure_broker from this checkout; the crypto commands need 'cryptography'."""
    root=str(Path(__file__).resolve().parents[1])
    if root not in sys.path:
        sys.path.insert(0,root)
    try:
        import secure_broker
    except ImportError:
        raise SystemExit("This command needs the 'cryptography' package and this checkout's secure_broker.py. "
                         "Create an admin venv once: python3 -m venv ~/.oc-admin && ~/.oc-admin/bin/python -m pip "
                         "install --require-hashes --only-binary=:all: -r requirements-security.lock ; then run "
                         "this script with ~/.oc-admin/bin/python") from None
    return secure_broker

def broker_running(base):
    """True if the broker socket answers or Podman reports the container running."""
    import socket
    sock=base/"channel/broker.sock"
    if sock.is_socket():
        s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        s.settimeout(2)
        try:
            s.connect(str(sock))
            return True
        except OSError:
            pass
        finally:
            s.close()
    import shutil,subprocess
    if shutil.which("podman"):
        r=subprocess.run(["podman","container","inspect","--format","{{.State.Running}}",CONTAINER],
                         capture_output=True,text=True,timeout=60)
        if r.returncode==0 and r.stdout.strip()=="true":
            return True
    return False

def require_stopped(base):
    if broker_running(base):
        raise SystemExit("The broker is running. Stop it first: systemctl --user stop openconsensus-secure "
                         "(or podman stop "+CONTAINER+")")

def key_id(key):
    """Short public fingerprint used to match key backups with DB backups."""
    return hashlib.sha256(b"openconsensus-key-id\0"+key).hexdigest()[:16]

def sha256_file(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for chunk in iter(lambda:f.read(1<<20),b""):
            h.update(chunk)
    return h.hexdigest()

def read_key_file(path):
    path=Path(path)
    if path.is_symlink() or not path.is_file():
        raise SystemExit("Key file must be a regular file")
    if os.name=="posix" and stat.S_IMODE(path.stat().st_mode)&0o077:
        raise SystemExit("Key file is accessible by group or others (chmod 600)")
    key=path.read_bytes()
    if len(key)!=32:
        raise SystemExit("Key file must contain exactly 32 bytes")
    return key

def write_private(path,data):
    """Atomic 0600 write in the target directory."""
    path=Path(path)
    fd,name=tempfile.mkstemp(dir=path.parent,prefix="."+path.name+".")
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(name,0o600)
        os.replace(name,path)
    except BaseException:
        with_suppress_unlink(name)
        raise

def with_suppress_unlink(name):
    try:
        os.unlink(name)
    except OSError:
        pass

def sqlite_copy(src,dst):
    """Consistent online copy with the SQLite backup API (safe while the broker
    writes: one step under a read lock). Returns the integrity_check result."""
    import sqlite3
    from contextlib import closing
    uri=Path(src).resolve().as_uri()+"?mode=ro"
    with closing(sqlite3.connect(uri,uri=True,timeout=30)) as s,closing(sqlite3.connect(dst)) as d:
        s.backup(d)
        d.commit()
        result=d.execute("PRAGMA integrity_check").fetchone()[0]
    os.chmod(dst,0o600)
    return result

def message_count(db):
    import sqlite3
    from contextlib import closing
    with closing(sqlite3.connect(Path(db).resolve().as_uri()+"?mode=ro",uri=True)) as c:
        return c.execute("SELECT COUNT(*) FROM messages").fetchone()[0]

def inside(path,parent):
    path,parent=Path(path).resolve(),Path(parent).resolve()
    return path==parent or parent in path.parents

def backup(base,dest,include_key=False):
    """DB (online, consistent) + registry + manifest into DEST/openconsensus-backup-<UTC>/.
    The key is NOT included unless include_key (use backup-key to a separate place)."""
    db,reg,key=base/"state/secure.sqlite3",base/"secrets/agents.json",base/"secrets/data.key"
    if not db.is_file():
        raise SystemExit("No database to back up")
    if inside(dest,base):
        raise SystemExit("Backup destination must be outside the vault")
    dest=Path(dest)
    dest.mkdir(mode=0o700,parents=True,exist_ok=True)
    out=dest/("openconsensus-backup-"+utc_stamp())
    out.mkdir(mode=0o700)
    check=sqlite_copy(db,out/"secure.sqlite3")
    if check!="ok":
        raise SystemExit("integrity_check of the copy failed: "+check)
    write_private(out/"agents.json",reg.read_bytes())
    files={"secure.sqlite3":sha256_file(out/"secure.sqlite3"),"agents.json":sha256_file(out/"agents.json")}
    if include_key:
        write_private(out/"data.key",key.read_bytes())
        files["data.key"]=sha256_file(out/"data.key")
    manifest={"format":1,"created":utc_stamp(),"key_id":key_id(key.read_bytes()),
              "messages":message_count(out/"secure.sqlite3"),"files":files}
    write_private(out/"manifest.json",json.dumps(manifest,indent=1,sort_keys=True).encode())
    return out,manifest

def backup_key(base,dest):
    key=(base/"secrets/data.key").read_bytes()
    if inside(dest,base):
        raise SystemExit("Key backup destination must be outside the vault")
    dest=Path(dest)
    dest.mkdir(mode=0o700,parents=True,exist_ok=True)
    out=dest/("openconsensus-key-%s-%s.key"%(key_id(key),utc_stamp()))
    if out.exists():
        raise SystemExit("Refusing to overwrite "+str(out))
    write_private(out,key)
    return out

def verify_backup(src):
    src=Path(src)
    manifest=json.loads((src/"manifest.json").read_text())
    if manifest.get("format")!=1 or "secure.sqlite3" not in manifest.get("files",{}):
        raise SystemExit("Not an OpenConsensus backup directory")
    for name,digest in manifest["files"].items():
        if "/" in name or name.startswith(".") or sha256_file(src/name)!=digest:
            raise SystemExit("Backup file missing or modified: "+name)
    return manifest

def verify_database(db,key):
    """Strict recovery check: integrity_check, key-check verifier, and every stored
    message authenticates under `key` (AAD bound to room/sender/recipient/seq).
    Returns the number of messages; raises SystemExit on any failure. Read-only.
    It cannot prove that no rows were deleted before the copy was made."""
    import sqlite3
    from contextlib import closing
    sb=broker_module()
    with closing(sqlite3.connect(Path(db).resolve().as_uri()+"?mode=ro",uri=True)) as c:
        if c.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
            raise SystemExit("FAIL: database integrity check")
    if not sb.verify_key(db,key):
        raise SystemExit("FAIL: key does not open the database (key-check)")
    ok,bad=sb.count_readable(db,key)
    if bad:
        raise SystemExit("FAIL: %d stored message(s) do not authenticate"%bad)
    _,bad_objects=sb.count_readable_objects(db,key)
    if bad_objects:
        raise SystemExit("FAIL: %d stored artifact/board record(s) do not authenticate"%bad_objects)
    return ok

def verify_backup_dir(src,key):
    manifest=verify_backup(src)
    count=verify_database(Path(src)/"secure.sqlite3",key)
    if count!=manifest["messages"]:
        raise SystemExit("FAIL: message count differs from the manifest")
    return manifest,count

def restore(base,src,key_file=None,keep_registry=False):
    """Replace the DB (and registry, and key if given) from a backup, offline.
    The key must open the backup (key-check verifier) before anything changes.
    Previous files are kept as *.pre-restore-<UTC>."""
    require_stopped(base)
    sb=broker_module()
    src=Path(src)
    manifest=verify_backup(src)
    current_key=(base/"secrets/data.key").read_bytes() if (base/"secrets/data.key").is_file() else None
    key=read_key_file(key_file) if key_file else current_key
    if key is None or not sb.verify_key(src/"secure.sqlite3",key):
        raise SystemExit("The key does not open this backup (key-check failed); nothing was changed")
    stamp=utc_stamp()
    state=base/"state"
    tmp=state/(".secure.sqlite3.restore-"+stamp)
    if sqlite_copy(src/"secure.sqlite3",tmp)!="ok" or not sb.verify_key(tmp,key):
        with_suppress_unlink(tmp)
        raise SystemExit("Restored copy failed verification; nothing was changed")
    kept=[]
    for suffix in ("","-journal","-wal","-shm"):
        old=state/("secure.sqlite3"+suffix)
        if old.exists():
            target=state/("secure.sqlite3"+suffix+".pre-restore-"+stamp)
            os.replace(old,target)
            kept.append(target)
    os.replace(tmp,state/"secure.sqlite3")
    reg=base/"secrets/agents.json"
    if not keep_registry and (src/"agents.json").is_file():
        if reg.exists():
            target=reg.with_name("agents.json.pre-restore-"+stamp)
            write_private(target,reg.read_bytes())
            kept.append(target)
        write_private(reg,(src/"agents.json").read_bytes())
    if key_file and key!=current_key:
        if current_key is not None:
            target=base/("secrets/data.key.pre-restore-"+stamp)
            write_private(target,current_key)
            kept.append(target)
        write_private(base/"secrets/data.key",key)
    return manifest,kept

def rotate_key(base):
    """Offline key rotation: re-encrypt every body (AAD unchanged) in a working
    copy, verify it, keep verified rollback copies, then swap atomically."""
    require_stopped(base)
    sb=broker_module()
    db,key_path=base/"state/secure.sqlite3",base/"secrets/data.key"
    old=read_key_file(key_path)
    if not db.is_file() or not sb.verify_key(db,old):
        raise SystemExit("Current key does not open the database; nothing was changed")
    stamp=utc_stamp()
    work=base/("state/.secure.sqlite3.rotate-"+stamp)
    if sqlite_copy(db,work)!="ok":
        with_suppress_unlink(work)
        raise SystemExit("integrity_check failed; nothing was changed")
    new=secrets.token_bytes(32)
    try:
        objects_before=sb.count_readable_objects(work,old)
        done,bad=sb.rekey_database(work,old,new)
        readable,unreadable=sb.count_readable(work,new)
        if (not sb.verify_key(work,new) or readable!=done or unreadable!=bad
                or sb.count_readable_objects(work,new)!=objects_before):
            raise SystemExit("Re-encrypted copy failed verification; nothing was changed")
    except BaseException:
        with_suppress_unlink(work)
        raise
    rollback_db=base/("state/secure.sqlite3.pre-rotate-"+stamp)
    rollback_key=base/("secrets/data.key.pre-rotate-"+stamp)
    pending_key=base/"secrets/data.key.new"
    write_private(rollback_key,old)
    write_private(pending_key,new)
    os.replace(db,rollback_db)
    os.replace(work,db)
    os.replace(pending_key,key_path)
    if not (sb.verify_key(db,new) and sb.verify_key(rollback_db,old) and read_key_file(rollback_key)==old):
        raise SystemExit("Post-swap verification failed: see docs/OPERATIONS.md (key rotation recovery)")
    return done,bad,rollback_db,rollback_key

# ------------------------------------------------------------ autostart units
FORWARDED_ENV=("OC_MAX_CONNECTIONS","OC_REQUEST_DEADLINE","OC_MAX_DB_BYTES","OC_MAX_ROOM_MESSAGES","OC_SEND_RATE",
               "OC_SEND_WINDOW","OC_RETENTION_DAYS","OC_RETENTION_INTERVAL","OC_AUDIT","OC_MAX_WAITERS",
               "OC_BOARD_WRITERS")

def forwarded_env(environ,socket_mode):
    env=[("OC_SOCKET_MODE",socket_mode)]
    for name in FORWARDED_ENV:
        value=environ.get(name,"")
        if value:
            if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",value):
                raise SystemExit(name+" has characters not allowed in a unit file")
            env.append((name,value))
    return env

def run_flags(vault,uid,gid,env):
    """The podman run security/limit flags, identical to deploy/start-secure.sh."""
    flags=["--pull=never","--init","--userns=keep-id","--user=%d:%d"%(uid,gid),"--network=none","--http-proxy=false",
           "--read-only","--cap-drop=ALL","--security-opt=no-new-privileges","--pids-limit=64","--memory=256m",
           "--cpus=1","--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m"]
    flags+=["--env=%s=%s"%kv for kv in env]
    flags+=["--volume=%s/state:/state:rw,Z,nosuid,nodev,noexec"%vault,"--volume=%s/secrets:/secrets:ro,Z,nosuid,nodev,noexec"%vault,
            "--volume=%s/channel:/channel:rw,Z,nosuid,nodev,noexec"%vault]
    return flags

def podman_version(text):
    m=re.search(r"(\d+)\.(\d+)(?:\.(\d+))?",text or "")
    return tuple(int(x or 0) for x in m.groups()) if m else None

def socket_group_post(vault,group,script):
    return "ExecStartPost=/bin/bash %s %s/channel/broker.sock %s\n"%(script,vault,group) if group else ""

def render_quadlet(vault,uid,gid,env,group=None,require_mount=True,script=None):
    lines=["# ~/.config/containers/systemd/%s.container — generated by deploy/security-admin.py unit"%CONTAINER,
           "# Same flags as deploy/start-secure.sh. Needs Podman >= 4.4 (Quadlet).",
           "[Unit]","Description=OpenConsensus isolated broker"]
    if require_mount:
        lines.append("AssertPathIsMountPoint=%s/state"%vault)
    lines+=["","[Container]","ContainerName="+CONTAINER,"Image="+IMAGE,"User=%d"%uid,"Group=%d"%gid,
            "Network=none","ReadOnly=true","DropCapability=all","NoNewPrivileges=true",
            "Tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m",
            "Volume=%s/state:/state:rw,Z,nosuid,nodev,noexec"%vault,"Volume=%s/secrets:/secrets:ro,Z,nosuid,nodev,noexec"%vault,
            "Volume=%s/channel:/channel:rw,Z,nosuid,nodev,noexec"%vault]
    lines+=["Environment=%s=%s"%kv for kv in env]
    # Keys whose Quadlet spelling changed between 4.4 and 5.x go through PodmanArgs.
    lines+=["PodmanArgs=--pull=never --init --userns=keep-id --http-proxy=false --pids-limit=64 --memory=256m --cpus=1",
            "","[Service]","Restart=on-failure","RestartSec=5","TimeoutStopSec=30"]
    text="\n".join(lines)+"\n"+socket_group_post(vault,group,script)
    return text+"\n[Install]\nWantedBy=default.target\n"

def render_systemd(vault,uid,gid,env,podman,group=None,require_mount=True,script=None):
    flags=" ".join(run_flags(vault,uid,gid,env))
    unit=["# ~/.config/systemd/user/%s.service — generated by deploy/security-admin.py unit"%CONTAINER,
          "# Same flags as deploy/start-secure.sh, for Podman < 4.4 (no Quadlet).",
          "[Unit]","Description=OpenConsensus isolated broker"]
    if require_mount:
        unit.append("AssertPathIsMountPoint=%s/state"%vault)
    unit+=["","[Service]","Type=notify","NotifyAccess=all","Restart=on-failure","RestartSec=5","TimeoutStopSec=30",
           "ExecStartPre=/bin/rm -f %t/%n.ctr-id",
           "ExecStart=%s run --cidfile=%%t/%%n.ctr-id --cgroups=no-conmon --rm --sdnotify=conmon --replace -d "
           "--name %s %s %s"%(podman,CONTAINER,flags,IMAGE),
           "ExecStop=%s stop --ignore -t 20 --cidfile=%%t/%%n.ctr-id"%podman,
           "ExecStopPost=%s rm -f --ignore -t 0 --cidfile=%%t/%%n.ctr-id"%podman]
    text="\n".join(unit)+"\n"+socket_group_post(vault,group,script)
    return text+"\n[Install]\nWantedBy=default.target\n"

def unit_command(base,kind,group,install,environ=os.environ):
    import shutil,subprocess
    podman=shutil.which("podman") or "/usr/bin/podman"
    if kind=="auto":
        try:
            out=subprocess.run([podman,"--version"],capture_output=True,text=True,timeout=30).stdout
        except OSError:
            raise SystemExit("podman not found; use --kind quadlet or --kind systemd") from None
        version=podman_version(out)
        if version is None:
            raise SystemExit("Cannot parse podman --version; use --kind")
        kind="quadlet" if version>=(4,4) else "systemd"
    if group:
        tunnel_gid(group)
    env=forwarded_env(environ,"0660" if group else "0600")
    require_mount=environ.get("OC_REQUIRE_STATE_MOUNT","1")!="0"
    script=str(Path(__file__).resolve().parent/"socket-group.sh")
    uid,gid=os.getuid(),os.getgid()
    if kind=="quadlet":
        text=render_quadlet(str(base),uid,gid,env,group,require_mount,script)
        target=Path.home()/(".config/containers/systemd/%s.container"%CONTAINER)
        after=["systemctl --user daemon-reload","systemctl --user start %s.service"%CONTAINER,
               "(Quadlet units start at boot through their [Install] section; validate the file with "
               "/usr/libexec/podman/quadlet -dryrun -user)"]
    else:
        text=render_systemd(str(base),uid,gid,env,podman,group,require_mount,script)
        target=Path.home()/(".config/systemd/user/%s.service"%CONTAINER)
        after=["systemctl --user daemon-reload","systemctl --user enable --now %s.service"%CONTAINER]
    if not install:
        sys.stdout.write(text)
        print("# Not installed. Re-run with --install to write "+str(target))
        return
    target.parent.mkdir(parents=True,exist_ok=True)
    if target.exists() and target.read_text()==text:
        print("Unchanged: "+str(target))
    else:
        if target.exists():
            os.replace(target,str(target)+".bak-"+utc_stamp())
        target.write_text(text)
        print("Wrote "+str(target))
    print("Next (as this account): build the image once with deploy/start-secure.sh, then "
          "podman stop "+CONTAINER+" && podman rm "+CONTAINER+", then:")
    for line in after:
        print("  "+line)
    print("Admin (root), once, so it runs without an open session and after reboot: loginctl enable-linger "
          +os.environ.get("USER","OPERATOR"))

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
    b=sub.add_parser("backup",help="consistent online copy of the database and registry")
    b.add_argument("--dest",required=True,help="directory outside the vault")
    b.add_argument("--include-key",action="store_true",help="DANGEROUS: also copy data.key into the same backup")
    k=sub.add_parser("backup-key",help="copy data.key to a separate destination")
    k.add_argument("--dest",required=True)
    r=sub.add_parser("restore",help="restore a backup (broker stopped)")
    r.add_argument("--from",dest="source",required=True,help="openconsensus-backup-* directory")
    r.add_argument("--key",help="key file to install (default: keep the current key)")
    r.add_argument("--keep-registry",action="store_true",help="keep the current token registry")
    sub.add_parser("rotate-key",help="re-encrypt everything with a new key (broker stopped)")
    v=sub.add_parser("verify-backup",help="strict check of a backup with a separately stored key")
    v.add_argument("--from",dest="source",required=True,help="openconsensus-backup-* directory")
    v.add_argument("--key",help="key file (default: secrets/data.key)")
    c=sub.add_parser("check-key",help="does a key open the database?")
    c.add_argument("--key",help="key file (default: secrets/data.key)")
    u=sub.add_parser("unit",help="print (or --install) a Quadlet or systemd user unit for autostart")
    u.add_argument("--kind",choices=["auto","quadlet","systemd"],default="auto")
    u.add_argument("--tunnel-group",help="same group as init --tunnel-group")
    u.add_argument("--install",action="store_true")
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
    if a.action=="backup":
        out,manifest=backup(base,a.dest,a.include_key)
        print("Backup written to %s (%d messages, key id %s)"%(out,manifest["messages"],manifest["key_id"]))
        if a.include_key:
            print("WARNING: data.key is INSIDE this backup. Anyone who obtains this directory can read every "
                  "message. Prefer backup-key to a separate, offline location.",file=sys.stderr)
        else:
            print("The key is not included: keep a key backup elsewhere (security-admin.py backup-key).")
        return
    if a.action=="backup-key":
        out=backup_key(base,a.dest)
        print("Key written to %s. Store it offline and apart from the database backups."%out)
        return
    if a.action=="restore":
        manifest,kept=restore(base,a.source,a.key,a.keep_registry)
        print("Restored backup of %s (%d messages)."%(manifest["created"],manifest["messages"]))
        for path in kept:
            print("Previous file kept: "+str(path))
        return
    if a.action=="rotate-key":
        done,bad,rollback_db,rollback_key=rotate_key(base)
        print("Key rotated: %d bodies re-encrypted, %d unreadable rows left as they were."%(done,bad))
        print("Rollback copies (verified): %s and %s"%(rollback_db,rollback_key))
        print("Backups made before now need the OLD key. Start the broker, check it, then delete the rollback copies.")
        return
    if a.action=="verify-backup":
        k=read_key_file(a.key) if a.key else read_key_file(key)
        manifest,count=verify_backup_dir(a.source,k)
        print("PASS: backup of %s: manifest hashes, integrity, key-check and %d authenticated messages"%(manifest["created"],count))
        return
    if a.action=="check-key":
        sb=broker_module()
        k=read_key_file(a.key) if a.key else read_key_file(key)
        if not (base/"state/secure.sqlite3").is_file():
            raise SystemExit("No database yet (the broker creates it on first start)")
        ok=sb.verify_key(base/"state/secure.sqlite3",k)
        print(("OK: key %s opens the database" if ok else "FAIL: key %s does not open the database")%key_id(k))
        raise SystemExit(0 if ok else 1)
    if a.action=="unit":
        unit_command(base,a.kind,a.tunnel_group,a.install)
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
