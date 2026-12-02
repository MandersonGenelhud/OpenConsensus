"""Operator-only preflight for a running isolated VPS broker. Linux/Podman.
Does not inspect other projects, print secrets, or change firewall/services.
Run under the same dedicated non-root operator account as the broker.
If the socket is shared with a tunnel-only account, export the same
OC_TUNNEL_GROUP used for start-secure.sh so group permissions are checked.

Checks are split into pure functions over collected data (podman inspect JSON,
/proc files read inside the container) so they can be unit-tested with
fixtures; see docs/OPERATIONS.md section 9 for the fields used and fallbacks.
Environment: OC_TUNNEL_GROUP, OC_REQUIRE_STATE_MOUNT (default 1),
OC_STATE_MAX_BYTES (default 4 GiB), OC_REQUIRE_RESTART_POLICY (default 1).
"""
import http.client
import json
import os
from pathlib import Path
import re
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

def warn(label):
    print("WARN: " + label)

def unescape_mount(field):
    """Mount table fields escape space, tab, newline and backslash as octal."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)

def parse_mountinfo(text):
    """/proc/<pid>/mountinfo -> list of dicts (see proc(5))."""
    mounts = []
    for line in text.splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        a, b = left.split(), right.split()
        if len(a) < 6 or len(b) < 2:
            continue
        mounts.append({"id": a[0], "parent": a[1], "dev": a[2], "root": unescape_mount(a[3]),
                       "mount_point": unescape_mount(a[4]), "options": set(a[5].split(",")),
                       "fstype": b[0], "source": unescape_mount(b[1]),
                       "super_options": set(b[2].split(",")) if len(b) > 2 else set()})
    return mounts

def state_quota_findings(state, home, mountinfo_text, max_bytes, stat=os.stat, statvfs=None):
    statvfs = statvfs or os.statvfs  # resolved at call time: os.statvfs does not exist on Windows
    """(ok, label) pairs: state must be its own bounded nodev/nosuid/noexec mount."""
    state = os.path.realpath(state)
    entries = [m for m in parse_mountinfo(mountinfo_text) if m["mount_point"] == state]
    if not entries:
        return [(False, "state directory is a separate mount (deploy/host-setup.sh quota)")]
    mount = entries[-1]  # the topmost mount on that path is the visible one
    findings = [(True, "state directory is a separate mount (%s on %s)" % (mount["fstype"], mount["source"]))]
    findings.append((stat(state).st_dev != stat(home).st_dev, "state filesystem differs from the home filesystem"))
    missing = {"nodev", "nosuid", "noexec"} - mount["options"]
    findings.append((not missing, "state mounted nodev,nosuid,noexec" + (" (missing: %s)" % ",".join(sorted(missing)) if missing else "")))
    vfs = statvfs(state)
    size = vfs.f_blocks * vfs.f_frsize
    findings.append((0 < size <= max_bytes, "state filesystem size %d MiB <= OC_STATE_MAX_BYTES (%d MiB)" % (size // 2**20, max_bytes // 2**20)))
    return findings

def env_flag(name, default):
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    if raw not in ("0", "1"):
        raise SystemExit(name + " must be 0 or 1")
    return raw == "1"

def env_bytes(name, default):
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    if not raw.isdigit() or int(raw) < 1:
        raise SystemExit(name + " must be a positive integer (bytes)")
    return int(raw)

def check_state_quota(base, mountinfo_text=None):
    """FAIL by default; OC_REQUIRE_STATE_MOUNT=0 downgrades to warnings."""
    strict = env_flag("OC_REQUIRE_STATE_MOUNT", True)
    max_bytes = env_bytes("OC_STATE_MAX_BYTES", 4 * 2**30)
    if mountinfo_text is None:
        mountinfo_text = Path("/proc/self/mountinfo").read_text()
    for ok, label in state_quota_findings(base/"state", Path.home(), mountinfo_text, max_bytes):
        if ok:
            print("PASS: " + label)
        elif strict:
            require(False, label + " [set OC_REQUIRE_STATE_MOUNT=0 to downgrade to a warning]")
        else:
            warn(label)

# ------------------------------------------------------------------ helpers
def host_process_uids(name):
    """Host uids of the container's processes (`podman top NAME huser`)."""
    import pwd
    uids = set()
    for line in command("podman", "top", name, "huser").splitlines()[1:]:
        value = line.strip()
        if not value:
            continue
        uids.add(int(value) if value.isdigit() else pwd.getpwnam(value).pw_uid)
    return uids

def report(findings, strict=True):
    """Print (ok, label) findings; the first failure stops with exit status 1."""
    for ok, label in findings:
        if ok:
            print("PASS: " + label)
        elif strict:
            require(False, label)
        else:
            warn(label)

def dig(data, *path, default=None):
    """Nested lookup tolerant of missing keys and None values."""
    for key in path:
        if not isinstance(data, dict) or data.get(key) is None:
            return default
        data = data[key]
    return data

def as_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default

# ------------------------------------------------------ inside the container
def parse_status(text):
    return {k.strip(): v.strip() for k, v in (l.split(":", 1) for l in (text or "").splitlines() if ":" in l)}

def status_findings(status_text):
    """/proc/self/status of the broker's container process."""
    st = parse_status(status_text)
    out = [(st.get("Seccomp") == "2", "seccomp filter mode active (Seccomp: 2, got %s)" % st.get("Seccomp", "missing"))]
    for cap in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        value = st.get(cap)
        ok = value is not None and re.fullmatch(r"[0-9a-fA-F]+", value) is not None and int(value, 16) == 0
        out.append((ok, "%s is zero (got %s)" % (cap, value or "missing")))
    out.append((st.get("NoNewPrivs") == "1", "NoNewPrivs is 1 (got %s)" % st.get("NoNewPrivs", "missing")))
    return out

def network_findings(interfaces, route_text, ipv6_route_text):
    """Only loopback; no IPv4 routes; IPv6 routes (if any) only via lo."""
    out = [(sorted(interfaces or []) == ["lo"], "only the lo interface (found: %s)" % ",".join(sorted(interfaces or [])))]
    v4 = [l.split() for l in (route_text or "").splitlines()[1:] if l.strip()]
    out.append((not v4, "no IPv4 routes in /proc/net/route (%d found)" % len(v4)))
    v6 = [l.split() for l in (ipv6_route_text or "").splitlines() if l.strip()]
    foreign = sorted({r[-1] for r in v6 if r and r[-1] != "lo"})
    out.append((not foreign, "IPv6 routes only via lo" + (" (also via %s)" % ",".join(foreign) if foreign else "")))
    return out

NAMESPACES = ("cgroup", "ipc", "mnt", "net", "pid", "user", "uts")

def namespace_findings(container_ns, host_ns, pid_ns=None):
    """Each namespace of the container differs from the verifier's own (host) one.
    pid_ns: the same links read from the host side via /proc/<container pid>/ns,
    when readable, must match what the probe saw (it really ran in that container)."""
    out = []
    for ns in NAMESPACES:
        c, h = (container_ns or {}).get(ns), (host_ns or {}).get(ns)
        out.append((bool(c) and bool(h) and c != h, "%s namespace differs from the host (%s vs %s)" % (ns, c, h)))
    if pid_ns:
        same = all(pid_ns.get(ns) == (container_ns or {}).get(ns) for ns in NAMESPACES if pid_ns.get(ns))
        out.append((same, "probe namespaces match the inspected container PID"))
    return out

def cgroup_findings(memory_max, pids_max, cpu_max, memory_limit=256 * 2**20, pids_limit=64, cpus=1.0):
    """cgroup v2 limits as seen from inside (memory.max, pids.max, cpu.max)."""
    mem = (memory_max or "").strip()
    out = [(mem.isdigit() and 0 < int(mem) <= memory_limit, "memory.max <= %d MiB (got %s)" % (memory_limit // 2**20, mem or "missing"))]
    pids = (pids_max or "").strip()
    out.append((pids.isdigit() and 0 < int(pids) <= pids_limit, "pids.max <= %d (got %s)" % (pids_limit, pids or "missing")))
    parts = (cpu_max or "").split()
    ok = len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit() and int(parts[1]) > 0 \
        and int(parts[0]) / int(parts[1]) <= cpus
    out.append((ok, "cpu.max <= %s CPU (got %s)" % (cpus, " ".join(parts) or "missing")))
    return out

SYSTEM_MOUNTS = {"/proc", "/sys", "/dev", "/dev/shm", "/dev/mqueue", "/dev/pts", "/sys/fs/cgroup",
                 "/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/run/.containerenv", "/run", "/var/tmp",
                 "/run/podman-init",  # catatonit, bind-mounted read-only by --init
                 # --userns=keep-id: Podman writes passwd/group copies with the
                 # operator's entry into its own run directory and bind-mounts
                 # those two files (not host files).
                 "/etc/passwd", "/etc/group"}
SYSTEM_PREFIXES = ("/proc/", "/sys/", "/dev/")

def container_mount_findings(mountinfo_text):
    """Mount table seen inside the container: read-only root, the three vault
    mounts with the right modes, a noexec /tmp, and nothing else besides the
    runtime's standard /proc, /sys, /dev and /etc/{hosts,hostname,resolv.conf}."""
    mounts = {}
    for m in parse_mountinfo(mountinfo_text):
        mounts[m["mount_point"]] = m  # later (upper) mounts win
    def opts(path):
        return mounts[path]["options"] if path in mounts else set()
    out = [("/" in mounts and "ro" in opts("/"), "root filesystem mounted read-only")]
    out.append(("ro" in opts("/secrets"), "/secrets mounted read-only"))
    for path in ("/state", "/channel"):
        out.append(("rw" in opts(path) and {"nosuid", "nodev"} <= opts(path), path + " mounted rw,nosuid,nodev"))
    tmp = opts("/tmp")
    out.append((mounts.get("/tmp", {}).get("fstype") == "tmpfs" and {"noexec", "nosuid", "nodev"} <= tmp,
                "/tmp is tmpfs noexec,nosuid,nodev"))
    expected = {"/", "/secrets", "/state", "/channel", "/tmp"}
    extra = sorted(p for p in mounts if p not in expected and p not in SYSTEM_MOUNTS
                   and not p.startswith(SYSTEM_PREFIXES))
    out.append((not extra, "no extra mounts inside the container" + (" (found: %s)" % ", ".join(extra) if extra else "")))
    return out

# ----------------------------------------------------------- podman inspect
def inspect_findings(data, expected_binds, uid, gid, host_uids=None):
    """Fields of `podman inspect` (Podman 4.x and 5.x shapes). Missing optional
    fields fall back to the in-container checks, which are authoritative."""
    host = data.get("HostConfig") or {}
    out = [(dig(data, "State", "Running") is True, "container running")]
    net = host.get("NetworkMode")
    nets = dig(data, "NetworkSettings", "Networks", default={}) or {}
    out.append((net == "none" or (net is None and set(nets) <= {"none"}), "network mode none (got %s)" % net))
    out.append((not host.get("Privileged"), "not privileged"))
    shared = [k for k in ("PidMode", "IpcMode", "UTSMode", "CgroupnsMode") if host.get(k) == "host"]
    out.append((not shared, "no shared host namespaces" + (" (%s=host)" % ",".join(shared) if shared else "")))
    out.append((host.get("ReadonlyRootfs") is True, "read-only root filesystem"))
    ports = [v for v in (host.get("PortBindings") or {}).values() if v]
    ports += [v for v in (dig(data, "NetworkSettings", "Ports", default={}) or {}).values() if v]
    out.append((not ports, "no published ports"))
    caps = data.get("EffectiveCaps")
    if caps is not None:  # Podman >= 4.x top-level field
        out.append((caps == [], "no effective capabilities in inspect (%s)" % ",".join(caps)))
    added = host.get("CapAdd") or []
    out.append((not added, "no added capabilities"))
    secopts = [str(o) for o in host.get("SecurityOpt") or []]
    out.append((not any("seccomp=unconfined" in o or "label=disable" in o or "apparmor=unconfined" in o for o in secopts),
                "seccomp/MAC confinement not disabled"))
    if secopts:
        out.append((any(o.startswith("no-new-privileges") for o in secopts), "no-new-privileges in SecurityOpt"))
    user = dig(data, "Config", "User", default="")
    out.append((user in ("%d:%d" % (uid, gid), str(uid)), "container user is the operator %d:%d (got %s)" % (uid, gid, user)))
    userns = host.get("UsernsMode") or ""
    if userns.startswith("keep-id"):
        out.append((True, "user namespace keep-id (got %s)" % userns))
    elif userns == "host":
        out.append((False, "user namespace keep-id (got host)"))
    elif host_uids is not None:
        # Some Podman builds (e.g. 4.9) report keep-id as "private" or "". What
        # keep-id guarantees is observable from the host: the broker processes run
        # under the operator's own host uid, not a subordinate uid.
        out.append((bool(host_uids) and set(host_uids) == {uid},
                    "broker processes run as the operator uid on the host (keep-id effect; UsernsMode=%s, host uids %s)"
                    % (userns or "empty", ",".join(str(u) for u in sorted(host_uids)))))
    elif userns:
        out.append((False, "user namespace keep-id (got %s; host uid not checked)" % userns))
    memory = as_int(host.get("Memory"))
    out.append((0 < memory <= 256 * 2**20, "memory limit <= 256 MiB"))
    pids = as_int(host.get("PidsLimit"))
    out.append((0 < pids <= 64, "process limit <= 64"))
    nano, quota, period = as_int(host.get("NanoCpus")), as_int(host.get("CpuQuota")), as_int(host.get("CpuPeriod"))
    out.append((0 < nano <= 10**9 or (0 < quota <= period), "CPU limit <= 1"))
    mounts = data.get("Mounts") or []
    binds = [m for m in mounts if m.get("Type") == "bind"]
    real = lambda p: os.path.realpath(p) if p else p
    actual = {(real(m.get("Source")), m.get("Destination"), bool(m.get("RW"))) for m in binds}
    wanted = {(real(src), dst, rw) for src, dst, rw in expected_binds}
    out.append((len(binds) == len(wanted) and actual == wanted, "exact host bind mounts and modes"))
    others = [m for m in mounts if m.get("Type") != "bind"
              and not (m.get("Type") == "tmpfs" and m.get("Destination") == "/tmp")]
    out.append((not others, "no volumes or other inspected mounts"))
    tmpfs = host.get("Tmpfs") or {}
    if tmpfs:
        out.append((set(tmpfs) == {"/tmp"} and {"noexec", "nosuid", "nodev"} <= set(str(tmpfs["/tmp"]).split(",")),
                    "only /tmp as tmpfs, noexec,nosuid,nodev"))
    return out

RESTART_POLICIES = ("on-failure", "always", "unless-stopped")

def restart_findings(data, systemd_restart=None):
    """Restart through Podman's policy (start-secure.sh) or a systemd unit
    (Quadlet / generated unit: label PODMAN_SYSTEMD_UNIT, Restart= read with
    systemctl --user show)."""
    policy = dig(data, "HostConfig", "RestartPolicy", "Name", default="") or ""
    unit = dig(data, "Config", "Labels", "PODMAN_SYSTEMD_UNIT", default="") or ""
    if policy in RESTART_POLICIES:
        return [(True, "restart policy %s" % policy)]
    if unit:
        return [(systemd_restart in RESTART_POLICIES,
                 "systemd unit %s restarts on failure (Restart=%s)" % (unit, systemd_restart or "unknown"))]
    return [(False, "restart policy present (podman --restart or a systemd/Quadlet unit; got '%s')" % policy)]

def leftover_secret_findings(secrets_dir):
    """Rollback/restore copies of the key are mounted into the container too."""
    names = sorted(p.name for p in Path(secrets_dir).iterdir() if p.name not in ("data.key", "agents.json"))
    return [(not names, "no extra files in secrets/" + (" (delete after review: %s)" % ", ".join(names) if names else ""))]

PROBE = r"""
import json, os, socket, sys
from pathlib import Path
def read(path):
    try:
        return Path(path).read_text()
    except OSError:
        return None
def link(path):
    try:
        return os.readlink(path)
    except OSError:
        return None
blocked = False
try:
    with socket.create_connection(("192.0.2.1", 443), timeout=2):
        pass
except OSError:
    blocked = True
write_blocked = False
try:
    Path("/app/.oc-write-test").touch(exist_ok=False)
except OSError:
    write_blocked = True
else:
    Path("/app/.oc-write-test").unlink()
try:
    interfaces = sorted(os.listdir("/sys/class/net"))
except OSError:
    interfaces = None
print(json.dumps({
    "uid": os.getuid(), "gid": os.getgid(),
    "status": read("/proc/self/status"),
    "interfaces": interfaces,
    "route": read("/proc/net/route"), "ipv6_route": read("/proc/net/ipv6_route"),
    "ns": {n: link("/proc/self/ns/" + n) for n in ("cgroup", "ipc", "mnt", "net", "pid", "user", "uts")},
    "memory_max": read("/sys/fs/cgroup/memory.max"), "pids_max": read("/sys/fs/cgroup/pids.max"),
    "cpu_max": read("/sys/fs/cgroup/cpu.max"),
    "mountinfo": read("/proc/self/mountinfo"),
    "network_blocked": blocked, "write_blocked": write_blocked,
    "no_host_canary": not Path(sys.argv[1]).exists(),
}))
"""

def own_namespaces(pid="self"):
    out = {}
    for ns in NAMESPACES:
        try:
            out[ns] = os.readlink("/proc/%s/ns/%s" % (pid, ns))
        except OSError:
            pass
    return out

def systemd_restart_value(unit):
    try:
        out = command("systemctl", "--user", "show", "-p", "Restart", "--value", unit)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.strip() or None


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
    require(all(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() for s in (base_st, chan_st)), "vault and channel owned by operator")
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
    base=Path.home()/".openconsensus-vault"
    expected = {
        (str(base / "state"), "/state", True),
        (str(base / "secrets"), "/secrets", False),
        (str(base / "channel"), "/channel", True),
    }
    report(inspect_findings(data, expected, os.getuid(), os.getgid(), host_process_uids(NAME)))
    unit = dig(data, "Config", "Labels", "PODMAN_SYSTEMD_UNIT", default="")
    report(restart_findings(data, systemd_restart_value(unit) if unit else None),
           strict=env_flag("OC_REQUIRE_RESTART_POLICY", True))
    # Use a newly created canary, never inspect unrelated project files.
    with tempfile.NamedTemporaryFile(prefix="oc-canary-",dir=Path.home()) as marker:
        probe=json.loads(command("podman","exec",NAME,"python","-c",PROBE,marker.name))
    report([(probe["uid"] == os.getuid() and probe["uid"] != 0, "broker runs as the operator uid inside (keep-id), not root"),
            (probe["network_blocked"] is True, "outbound connection fails"),
            (probe["write_blocked"] is True, "image directory not writable"),
            (probe["no_host_canary"] is True, "host home not visible inside")])
    report(status_findings(probe["status"]))
    report(network_findings(probe["interfaces"], probe["route"], probe["ipv6_route"]))
    pid = as_int(dig(data, "State", "Pid"))
    report(namespace_findings(probe["ns"], own_namespaces(), own_namespaces(pid) if pid > 0 else None))
    report(cgroup_findings(probe["memory_max"], probe["pids_max"], probe["cpu_max"]))
    report(container_mount_findings(probe["mountinfo"]))
    check_vault_permissions(base)
    report(leftover_secret_findings(base/"secrets"), strict=False)
    check_state_quota(base)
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
    print("PASS: isolation preflight. Real MCP exchange, revocation and restart persistence must still be tested on target.")

if __name__=="__main__":
    main()
