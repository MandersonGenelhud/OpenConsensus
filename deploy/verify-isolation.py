"""Operator-only preflight for a running isolated VPS broker. Linux/Podman.
Does not inspect other projects, print secrets, or change firewall/services.
Run under the same dedicated non-root operator account as the broker.
If the socket is shared with a tunnel-only account, export the same
OC_TUNNEL_GROUP used for start-secure.sh so group permissions are checked.
"""
import http.client
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile

NAME = "openconsensus-secure"

def command(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=30).stdout

def require(condition, label):
    if not condition:
        raise SystemExit("FAIL: " + label)
    print("PASS: " + label)

def mode_of(path):
    st = path.lstat()
    return st, stat.S_IMODE(st.st_mode)

def check_vault_permissions(base):
    """Owner-only by default; with OC_TUNNEL_GROUP set, only the channel path is shared."""
    group = os.environ.get("OC_TUNNEL_GROUP", "")
    gid = None
    if group:
        import grp
        gid = grp.getgrnam(group).gr_gid
    for name in ("secrets", "state"):
        st, mode = mode_of(base/name)
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and mode == 0o700, name + " directory owner-only 0700")
    for name in ("secrets/data.key", "secrets/agents.json"):
        st, mode = mode_of(base/name)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and mode == 0o600, name + " owner-only 0600")
    sock_st, sock_mode = mode_of(base/"channel/broker.sock")
    require(stat.S_ISSOCK(sock_st.st_mode) and sock_st.st_uid == os.getuid(), "broker socket owned by operator")
    base_st, base_mode = mode_of(base)
    chan_st, chan_mode = mode_of(base/"channel")
    require(all(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() for s in (base_st,chan_st)), "vault and channel owned by operator")
    if gid is None:
        require(base_mode == 0o700 and chan_mode == 0o700 and sock_mode == 0o600, "vault, channel and socket owner-only (0700/0700/0600)")
    else:
        require(base_mode == 0o710 and base_st.st_gid == gid, "vault traversable by tunnel group only (0710)")
        require(chan_mode == 0o2750 and chan_st.st_gid == gid, "channel directory group " + group + " (2750)")
        require(sock_mode == 0o660 and sock_st.st_gid == gid, "broker socket group " + group + " (0660)")
        print("NOTE: also confirm the tunnel account can traverse " + str(Path.home()) + " (e.g. ACL g:" + group + ":--x) and nothing more.")

def main():
    require(os.getuid() != 0, "dedicated non-root operator")
    require(command("podman","info","--format","{{.Host.Security.Rootless}}").strip()=="true","rootless Podman")
    data=json.loads(command("podman","inspect",NAME))[0]
    host=data["HostConfig"]
    require(data["State"]["Running"],"container running")
    require(host["NetworkMode"]=="none","network namespace none")
    require(not host.get("Privileged"),"not privileged")
    require(host.get("ReadonlyRootfs") is True,"read-only root filesystem")
    require(not any(v for v in (host.get("PortBindings") or {}).values()),"no published TCP ports")
    base=Path.home()/".openconsensus-vault"
    require(host.get("PidMode") not in ("host",) and host.get("IpcMode") not in ("host",) and host.get("UTSMode") not in ("host",),"no shared host namespaces")
    expected = {
        (str(base / "state"), "/state", True),
        (str(base / "secrets"), "/secrets", False),
        (str(base / "channel"), "/channel", True),
    }
    mounts=data["Mounts"]
    binds = [m for m in mounts if m.get("Type") == "bind"]
    actual = {(m["Source"], m["Destination"], m.get("RW")) for m in binds}
    require(len(binds) == len(expected) and actual == expected,
            "exact host bind mounts and permissions")
    require(all(m.get("Type") == "bind" or
                (m.get("Type") == "tmpfs" and m["Destination"] == "/tmp")
                for m in mounts), "no extra inspected mounts")
    require(int(host.get("Memory") or 0)>0 and int(host["Memory"])<=256*1024*1024,"memory limit")
    require(0<int(host.get("PidsLimit") or 0)<=64,"process limit")
    cpu_limit=int(host.get("NanoCpus") or 0)
    quota=int(host.get("CpuQuota") or 0)
    period=int(host.get("CpuPeriod") or 0)
    require(0<cpu_limit<=1_000_000_000 or (0<quota<=period),"CPU limit")
    # Use a newly created canary, never inspect unrelated project files.
    with tempfile.NamedTemporaryFile(prefix="oc-canary-",dir=Path.home()) as marker:
        probe=r"""
import json,os,socket,sys
from pathlib import Path
status=dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
blocked=False
try:
    with socket.create_connection(("192.0.2.1",443),timeout=2):
        pass
except OSError:
    blocked=True
write_blocked=False
try:
    Path("/app/.oc-write-test").touch(exist_ok=False)
except OSError:
    write_blocked=True
else:
    Path("/app/.oc-write-test").unlink()
print(json.dumps({"nonroot":os.getuid()!=0,"caps_zero":int(status["CapEff"].strip(),16)==0,
"no_new_privs":status["NoNewPrivs"].strip()=="1","no_host_canary":not Path(sys.argv[1]).exists(),
"seccomp_filter":status.get("Seccomp","").strip()=="2",
"bounded_caps_zero":int(status["CapBnd"].strip(),16)==0,
"loopback_only":{p.name for p in Path("/sys/class/net").iterdir()}=={"lo"},
"no_ipv4_routes":len(Path("/proc/net/route").read_text().splitlines())==1,
"isolated_namespaces":all(os.readlink("/proc/self/ns/"+k)!=v for k,v in json.loads(sys.argv[2]).items()),
"network_blocked":blocked,"write_blocked":write_blocked}))
"""
        namespaces={k:os.readlink('/proc/self/ns/'+k) for k in ('pid','ipc','uts','user','net','mnt')}
        result=json.loads(command("podman","exec",NAME,"python","-c",probe,marker.name,json.dumps(namespaces)))
        for label,value in result.items():
            require(value is True,label)
    check_vault_permissions(base)
    class UnixHTTP(http.client.HTTPConnection):
        def connect(self):
            self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            self.sock.settimeout(5)
            self.sock.connect(str(base/"channel/broker.sock"))
    conn=UnixHTTP("localhost",timeout=5)
    try:
        conn.request("POST","/agents",json.dumps({"room":"demo"}),{"Authorization":"Bearer "+"0"*64,"Content-Type":"application/json"})
        response=conn.getresponse()
        require(response.status==403,"private Unix socket reachable; invalid token denied")
    finally:
        conn.close()
    print("PASS: basic isolation preflight. Real MCP exchange, revocation and restart persistence must still be tested on target.")

if __name__=="__main__":
    main()
