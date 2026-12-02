"""Pure decision functions of deploy/verify-isolation.py against fixture data
(podman inspect shapes of 4.x and 5.x, /proc files as seen inside a rootless
read-only container). No Podman needed."""
import contextlib
import copy
import importlib.util
import io
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VAULT = "/home/op/.openconsensus-vault"
BINDS = {(VAULT + "/state", "/state", True), (VAULT + "/secrets", "/secrets", False), (VAULT + "/channel", "/channel", True)}

def load_verify():
    spec = importlib.util.spec_from_file_location("verify_isolation", ROOT/"deploy/verify-isolation.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

STATUS = """Name:\tpython
Umask:\t0077
State:\tS (sleeping)
Uid:\t1000\t1000\t1000\t1000
NoNewPrivs:\t1
Seccomp:\t2
Seccomp_filters:\t1
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
CapBnd:\t0000000000000000
CapAmb:\t0000000000000000
"""

ROUTE_EMPTY = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
ROUTE_DEFAULT = ROUTE_EMPTY + "eth0\t00000000\t0102000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
IPV6_LO = ("00000000000000000000000000000001 80 00000000000000000000000000000000 00 "
           "00000000000000000000000000000000 00000000 00000001 00000000 80200001       lo\n")
IPV6_ETH = IPV6_LO + ("fe800000000000000000000000000000 40 00000000000000000000000000000000 00 "
                      "00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0\n")

MOUNTINFO = """\
1098 1003 0:76 / / ro,relatime - overlay overlay rw,lowerdir=/x,upperdir=/y,workdir=/z
1099 1098 0:79 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
1100 1098 0:80 / /dev rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755
1101 1100 0:81 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,gid=100004,mode=620,ptmxmode=666
1102 1100 0:75 / /dev/mqueue rw,nosuid,nodev,noexec,relatime - mqueue mqueue rw
1103 1098 0:82 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs rw
1104 1103 0:27 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw,nsdelegate
1105 1098 7:0 / /state rw,nosuid,nodev,noexec,relatime - ext4 /dev/loop0 rw
1106 1098 253:1 /home/op/.openconsensus-vault/secrets /secrets ro,nosuid,nodev,relatime - ext4 /dev/vda1 rw
1107 1098 253:1 /home/op/.openconsensus-vault/channel /channel rw,nosuid,nodev,relatime - ext4 /dev/vda1 rw
1108 1098 0:83 / /tmp rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,size=16384k
1109 1098 0:84 /containers/overlay-containers/abc/userdata/hosts /etc/hosts rw,nosuid,nodev,relatime - tmpfs tmpfs rw
1110 1098 0:84 /containers/overlay-containers/abc/userdata/hostname /etc/hostname rw,nosuid,nodev,relatime - tmpfs tmpfs rw
1111 1098 0:84 /containers/overlay-containers/abc/userdata/resolv.conf /etc/resolv.conf rw,nosuid,nodev,relatime - tmpfs tmpfs rw
1112 1098 0:84 /containers/overlay-containers/abc/userdata/.containerenv /run/.containerenv rw,nosuid,nodev,relatime - tmpfs tmpfs rw
1113 1100 0:78 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs shm rw,size=64000k
1114 1098 0:85 / /run rw,nosuid,nodev,relatime - tmpfs tmpfs rw
1115 1098 0:86 / /var/tmp rw,nosuid,nodev,relatime - tmpfs tmpfs rw
1116 1099 0:80 /null /proc/kcore ro,nosuid - tmpfs tmpfs rw,size=65536k,mode=755
1117 1103 0:87 / /sys/firmware ro,relatime - tmpfs tmpfs ro
1118 1098 0:88 /usr/libexec/podman/catatonit /run/podman-init ro,nosuid,nodev,relatime - ext4 /dev/vda1 rw
"""

def inspect_podman4():
    """Shape of `podman inspect` from Podman 4.x (fields abbreviated)."""
    return {
        "State": {"Running": True, "Pid": 4242},
        "EffectiveCaps": None,
        "Config": {"User": "1000:1000", "Labels": None},
        "NetworkSettings": {"Ports": {}},
        "Mounts": [
            {"Type": "bind", "Source": VAULT + "/state", "Destination": "/state", "RW": True, "Options": ["rbind"]},
            {"Type": "bind", "Source": VAULT + "/secrets", "Destination": "/secrets", "RW": False, "Options": ["rbind"]},
            {"Type": "bind", "Source": VAULT + "/channel", "Destination": "/channel", "RW": True, "Options": ["rbind"]},
        ],
        "HostConfig": {
            "NetworkMode": "none", "Privileged": False, "ReadonlyRootfs": True, "PortBindings": {},
            "CapAdd": [], "CapDrop": ["CAP_CHOWN", "CAP_KILL"], "SecurityOpt": ["no-new-privileges"],
            "UsernsMode": "", "Memory": 268435456, "PidsLimit": 64, "NanoCpus": 0,
            "CpuQuota": 100000, "CpuPeriod": 100000,
            "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=16m"},
            "RestartPolicy": {"Name": "on-failure", "MaximumRetryCount": 0},
        },
    }

def inspect_podman5():
    """Shape of `podman inspect` from Podman 5.x run by a Quadlet unit."""
    data = inspect_podman4()
    data["EffectiveCaps"] = []
    data["Config"]["Labels"] = {"PODMAN_SYSTEMD_UNIT": "openconsensus-secure.service"}
    data["NetworkSettings"] = {"Networks": {}, "Ports": None}
    data["Mounts"].append({"Type": "tmpfs", "Source": "tmpfs", "Destination": "/tmp", "RW": True})
    host = data["HostConfig"]
    host.update({"UsernsMode": "keep-id", "NanoCpus": 1000000000, "CpuQuota": 0, "CpuPeriod": 0,
                 "SecurityOpt": ["no-new-privileges:true"], "PortBindings": None,
                 "RestartPolicy": {"Name": "", "MaximumRetryCount": 0}})
    return data

class VerifyFixtureTests(unittest.TestCase):
    def setUp(self):
        self.v = load_verify()

    def assert_all(self, findings, ok=True):
        if ok:
            bad = [l for good, l in findings if not good]
            self.assertFalse(bad, bad)
        else:
            self.assertFalse(all(good for good, _ in findings), findings)

    def failing(self, findings):
        return [l for good, l in findings if not good]

    def test_status(self):
        self.assert_all(self.v.status_findings(STATUS))
        for old, new in (("Seccomp:\t2", "Seccomp:\t0"), ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
                         ("CapBnd:\t0000000000000000", "CapBnd:\t00000000a80425fb"),
                         ("CapAmb:\t0000000000000000\n", "")):
            with self.subTest(new or old):
                self.assert_all(self.v.status_findings(STATUS.replace(old, new)), ok=False)
        self.assert_all(self.v.status_findings(None), ok=False)

    def test_network(self):
        self.assert_all(self.v.network_findings(["lo"], ROUTE_EMPTY, IPV6_LO))
        self.assert_all(self.v.network_findings(["lo"], ROUTE_EMPTY, None))  # IPv6 disabled
        self.assertEqual(len(self.failing(self.v.network_findings(["eth0", "lo"], ROUTE_DEFAULT, IPV6_ETH))), 3)
        self.assert_all(self.v.network_findings(None, ROUTE_EMPTY, ""), ok=False)

    def test_namespaces(self):
        host = {n: "%s:[4026531%03d]" % (n, i) for i, n in enumerate(self.v.NAMESPACES)}
        ctr = {n: "%s:[4026532%03d]" % (n, i) for i, n in enumerate(self.v.NAMESPACES)}
        self.assert_all(self.v.namespace_findings(ctr, host, ctr))
        self.assert_all(self.v.namespace_findings(ctr, host, None))
        shared = dict(ctr, net=host["net"])
        self.assertEqual(self.failing(self.v.namespace_findings(shared, host)),
                         ["net namespace differs from the host (%s vs %s)" % (host["net"], host["net"])])
        self.assert_all(self.v.namespace_findings(ctr, host, dict(ctr, pid="pid:[1]")), ok=False)
        self.assert_all(self.v.namespace_findings({}, host), ok=False)

    def test_cgroups(self):
        self.assert_all(self.v.cgroup_findings("268435456\n", "64\n", "100000 100000\n"))
        self.assert_all(self.v.cgroup_findings("134217728", "32", "50000 100000"))
        self.assertEqual(len(self.failing(self.v.cgroup_findings("max", "max", "max 100000"))), 3)
        self.assertEqual(len(self.failing(self.v.cgroup_findings(None, None, None))), 3)
        self.assert_all(self.v.cgroup_findings("268435456", "64", "200000 100000"), ok=False)

    def test_container_mounts(self):
        self.assert_all(self.v.container_mount_findings(MOUNTINFO))
        rw_root = MOUNTINFO.replace("/ / ro,relatime", "/ / rw,relatime")
        self.assertEqual(self.failing(self.v.container_mount_findings(rw_root)), ["root filesystem mounted read-only"])
        extra = MOUNTINFO + "1120 1098 253:1 /home/op/projects /work rw,nosuid,nodev - ext4 /dev/vda1 rw\n"
        self.assertEqual(self.failing(self.v.container_mount_findings(extra)), ["no extra mounts inside the container (found: /work)"])
        # keep-id passwd/group copies (seen on Podman 4.9 hosted runners) are expected
        keepid = MOUNTINFO + ("1121 1098 0:52 /containers/x/userdata/passwd /etc/passwd rw,nosuid,nodev - tmpfs tmpfs rw\n"
                              "1122 1098 0:52 /containers/x/userdata/group /etc/group rw,nosuid,nodev - tmpfs tmpfs rw\n")
        self.assertEqual(self.failing(self.v.container_mount_findings(keepid)), [])
        self.assertEqual(self.failing(self.v.container_mount_findings(keepid + "1123 1098 253:1 /etc /host-etc ro - ext4 /dev/vda1 rw\n")),
                         ["no extra mounts inside the container (found: /host-etc)"])
        rw_secrets = MOUNTINFO.replace("/secrets ro,", "/secrets rw,")
        self.assertEqual(self.failing(self.v.container_mount_findings(rw_secrets)), ["/secrets mounted read-only"])
        exec_tmp = MOUNTINFO.replace("/tmp rw,nosuid,nodev,noexec,", "/tmp rw,nosuid,nodev,")
        self.assertEqual(self.failing(self.v.container_mount_findings(exec_tmp)), ["/tmp is tmpfs noexec,nosuid,nodev"])
        # A later mount over /secrets is what the process sees.
        over = MOUNTINFO + "1121 1106 0:90 / /secrets rw,nosuid,nodev - tmpfs tmpfs rw\n"
        self.assertIn("/secrets mounted read-only", self.failing(self.v.container_mount_findings(over)))

    def test_keep_id_reported_as_private(self):
        # Podman 4.9 (Ubuntu 24.04 runners) reports --userns=keep-id as "private".
        data = inspect_podman5()
        data["HostConfig"]["UsernsMode"] = "private"
        self.assert_all(self.v.inspect_findings(data, BINDS, 1000, 1000, {1000}))
        for label, uids in (("subordinate uid", {100999}), ("mixed", {1000, 100999}), ("no processes", set())):
            with self.subTest(label):
                failed = [m for ok, m in self.v.inspect_findings(data, BINDS, 1000, 1000, uids) if not ok]
                self.assertTrue(any("host uid" in m for m in failed), failed)
        failed = [m for ok, m in self.v.inspect_findings(data, BINDS, 1000, 1000) if not ok]
        self.assertTrue(any("host uid not checked" in m for m in failed), failed)

    def test_inspect_shapes(self):
        for label, data in (("podman 4.x", inspect_podman4()), ("podman 5.x", inspect_podman5())):
            with self.subTest(label):
                self.assert_all(self.v.inspect_findings(data, BINDS, 1000, 1000))
        mutations = {
            "network": lambda d: d["HostConfig"].update(NetworkMode="pasta"),
            "privileged": lambda d: d["HostConfig"].update(Privileged=True),
            "host pid namespace": lambda d: d["HostConfig"].update(PidMode="host"),
            "host ipc namespace": lambda d: d["HostConfig"].update(IpcMode="host"),
            "writable root": lambda d: d["HostConfig"].update(ReadonlyRootfs=False),
            "port": lambda d: d["HostConfig"].update(PortBindings={"8765/tcp": [{"HostPort": "8765"}]}),
            "caps": lambda d: d.update(EffectiveCaps=["CAP_NET_RAW"]),
            "cap add": lambda d: d["HostConfig"].update(CapAdd=["CAP_SYS_ADMIN"]),
            "seccomp off": lambda d: d["HostConfig"].update(SecurityOpt=["no-new-privileges", "seccomp=unconfined"]),
            "user": lambda d: d["Config"].update(User="0:0"),
            "userns": lambda d: d["HostConfig"].update(UsernsMode="host"),
            "memory": lambda d: d["HostConfig"].update(Memory=0),
            "pids": lambda d: d["HostConfig"].update(PidsLimit=0),
            "cpu": lambda d: d["HostConfig"].update(NanoCpus=0, CpuQuota=0, CpuPeriod=0),
            "secrets rw": lambda d: d["Mounts"][1].update(RW=True),
            "extra bind": lambda d: d["Mounts"].append({"Type": "bind", "Source": "/home/op/work", "Destination": "/work", "RW": True}),
            "volume": lambda d: d["Mounts"].append({"Type": "volume", "Name": "x", "Destination": "/data", "RW": True}),
            "tmpfs exec": lambda d: d["HostConfig"].update(Tmpfs={"/tmp": "rw,size=16m"}),
            "stopped": lambda d: d["State"].update(Running=False),
        }
        for label, mutate in mutations.items():
            with self.subTest(label):
                data = inspect_podman5()
                mutate(data)
                self.assert_all(self.v.inspect_findings(data, BINDS, 1000, 1000), ok=False)

    def test_symlinked_home_is_resolved(self):
        tmp = Path(tempfile.mkdtemp(prefix="oc-vi-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp/"real").mkdir()
        try:
            (tmp/"link").symlink_to(tmp/"real")
        except OSError:
            self.skipTest("symlinks unavailable")
        data = inspect_podman4()
        for m in data["Mounts"]:
            m["Source"] = m["Source"].replace("/home/op", str(tmp/"real"))
        binds = {(s.replace("/home/op", str(tmp/"link")), d, rw) for s, d, rw in BINDS}
        self.assert_all(self.v.inspect_findings(data, binds, 1000, 1000))

    def test_restart(self):
        self.assert_all(self.v.restart_findings(inspect_podman4()))
        quadlet = inspect_podman5()
        self.assert_all(self.v.restart_findings(quadlet, "on-failure"))
        self.assert_all(self.v.restart_findings(quadlet, "no"), ok=False)
        self.assert_all(self.v.restart_findings(quadlet, None), ok=False)
        bare = inspect_podman4()
        bare["HostConfig"]["RestartPolicy"] = None
        self.assert_all(self.v.restart_findings(bare), ok=False)

    def test_leftover_secrets_and_report_modes(self):
        tmp = Path(tempfile.mkdtemp(prefix="oc-vs-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        for name in ("data.key", "agents.json"):
            (tmp/name).write_text("x")
        self.assert_all(self.v.leftover_secret_findings(tmp))
        (tmp/"data.key.pre-rotate-20261201T000000Z").write_text("x")
        findings = self.v.leftover_secret_findings(tmp)
        self.assert_all(findings, ok=False)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.v.report(findings, strict=False)
        self.assertIn("WARN: no extra files in secrets/", out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            self.v.report(findings)

    def test_probe_is_valid_python(self):
        compile(self.v.PROBE, "probe", "exec")
        self.assertNotIn("secrets/data.key", self.v.PROBE, "the probe never reads key material")

    def test_dig_tolerates_missing_and_null(self):
        self.assertEqual(self.v.dig({"a": None}, "a", "b", default=1), 1)
        self.assertEqual(self.v.dig({"a": {"b": 2}}, "a", "b"), 2)
        self.assertEqual(copy.deepcopy(self.v.dig({}, "x", default=[])), [])

if __name__ == "__main__":
    unittest.main()
