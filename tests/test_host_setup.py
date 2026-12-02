"""deploy/host-setup.sh (admin script) and the state-quota check of verify-isolation.py.

Three layers:
- dry-run planning and refusals (POSIX, bash; root or not);
- the tunnel/sshd flow against fake system commands on PATH (no real accounts
  or sshd are touched);
- a real loopback ext4 mount, only when running as root with loop devices
  (skipped elsewhere, e.g. in CI).
"""
import contextlib
import importlib.util
import io
import os
import unittest
try:
    import pwd
except ImportError:  # Windows: host-setup.sh is Linux-only
    raise unittest.SkipTest("POSIX only (needs pwd)")
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT/"deploy/host-setup.sh"
BASH = shutil.which("bash")
POSIX = os.name == "posix" and BASH is not None and sys.platform.startswith("linux")
posix_only = unittest.skipUnless(POSIX, "Linux with bash required")

def load_verify():
    spec = importlib.util.spec_from_file_location("verify_isolation", ROOT/"deploy/verify-isolation.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def operator_identity():
    """(name, uid, gid) of a non-root account that may own the fake home."""
    if os.geteuid() != 0:
        pw = pwd.getpwuid(os.getuid())
    else:
        try:
            pw = pwd.getpwnam(os.environ.get("OC_TEST_USER", "nobody"))
        except KeyError:
            return None
        if pw.pw_uid == 0:
            return None
    return pw.pw_name, pw.pw_uid, pw.pw_gid

@posix_only
class HostSetupPlanTests(unittest.TestCase):
    def setUp(self):
        ident = operator_identity()
        if ident is None:
            self.skipTest("no unprivileged account to act as operator")
        self.name, self.uid, self.gid = ident
        self.tmp = Path(tempfile.mkdtemp(prefix="oc-hs-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = self.tmp/"home"
        self.home.mkdir(mode=0o700)
        if os.geteuid() == 0:
            os.chown(self.home, self.uid, self.gid)
        self.image = self.tmp/"images/state.img"

    def run_script(self, *args):
        return subprocess.run([BASH, str(SCRIPT), *args], capture_output=True, text=True, timeout=60)

    def quota(self, *extra):
        return self.run_script("quota", "--operator", self.name, "--home", str(self.home),
                               "--image", str(self.image), "--size", "64M", "--dry-run", *extra)

    def test_dry_run_plan_changes_nothing(self):
        r = self.quota()
        self.assertEqual(r.returncode, 0, r.stderr)
        plan = [l for l in r.stdout.splitlines() if l.startswith("+ ")]
        self.assertTrue(any(l.startswith("+ fallocate -l 67108864") for l in plan), plan)
        self.assertTrue(any(l.startswith("+ mkfs.ext4 ") and "root_owner=%d:%d" % (self.uid, self.gid) in l for l in plan))
        mount = [l for l in plan if l.startswith("+ mount ")]
        self.assertEqual(len(mount), 1)
        self.assertIn(r"loop\,nodev\,nosuid\,noexec", mount[0])
        self.assertIn("fstab", r.stdout)
        self.assertIn("Options=loop,nodev,nosuid,noexec", r.stdout)
        self.assertFalse((self.home/".openconsensus-vault").exists())
        self.assertFalse(self.image.exists())

    def test_refusals(self):
        vault = self.home/".openconsensus-vault"
        cases = {
            "bad size": (["--size", "10K"], "--size"),
            "too small": (["--size", "16M"], "between 64M"),
        }
        for label, (extra, message) in cases.items():
            with self.subTest(label):
                r = self.run_script("quota", "--operator", self.name, "--home", str(self.home),
                                    "--image", str(self.image), "--dry-run", *extra)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(message, r.stderr)
        r = self.run_script("quota", "--operator", self.name, "--home", str(self.home),
                            "--image", str(self.home/"state.img"), "--dry-run")
        self.assertIn("outside the operator's home", r.stderr)
        r = self.run_script("quota", "--operator", "root", "--dry-run")
        self.assertIn("non-root", r.stderr)
        r = self.run_script("quota", "--dry-run")
        self.assertIn("--operator USER is required", r.stderr)
        # Existing data in state/ needs an explicit --migrate-existing.
        (vault/"state").mkdir(parents=True, mode=0o700)
        (vault/"state/secure.sqlite3").write_bytes(b"data")
        if os.geteuid() == 0:
            for p in (vault, vault/"state"):
                os.chown(p, self.uid, self.gid)
        r = self.quota()
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertIn("already contains data", r.stderr)
        r = self.quota("--migrate-existing")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("+ mv -- ", r.stdout)
        self.assertIn("+ cp -a -- ", r.stdout)
        # A symlinked vault is refused (root must not follow operator symlinks).
        shutil.rmtree(vault)
        (self.tmp/"elsewhere").mkdir()
        vault.symlink_to(self.tmp/"elsewhere")
        r = self.quota()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not a plain directory", r.stderr)

    def test_print_sshd(self):
        r = self.run_script("print-sshd", "--tunnel-user", "oc-tunnel")
        self.assertEqual(r.returncode, 0, r.stderr)
        for line in ("Match User oc-tunnel", "PermitTTY no", "AllowTcpForwarding no",
                     "AllowStreamLocalForwarding local", "X11Forwarding no", "AllowAgentForwarding no",
                     "PermitTunnel no", "GatewayPorts no", "Match all"):
            self.assertIn(line, r.stdout)
        self.assertRegex(r.stdout, r"ForceCommand /(usr/)?s?bin/nologin")
        self.assertNotEqual(self.run_script("print-sshd", "--tunnel-user", "Bad User").returncode, 0)

FAKES = {
    # Identity database backed by files in $FAKE (no real accounts touched).
    "getent": r'''
        db="$FAKE/$1"; [[ -f "$db" ]] || exit 2
        line="$(grep "^$2:" "$db" || true)"; [[ -n "$line" ]] || exit 2; echo "$line"''',
    "id": r'''
        if [[ "$1" == -u ]]; then echo 0; exit; fi
        user="${@: -1}"
        if [[ "$1" == -G ]]; then cat "$FAKE/groups.$user" 2>/dev/null || exit 1
        else cat "$FAKE/gnames.$user" 2>/dev/null || exit 1; fi''',
    "groupadd": r'''echo "groupadd $*" >> "$FAKE/log"; echo "${@: -1}:x:2001:" >> "$FAKE/group"''',
    "useradd": r'''
        echo "useradd $*" >> "$FAKE/log"; name="${@: -1}"
        echo "$name:x:2001:2001::$FAKE/thome:/usr/sbin/nologin" >> "$FAKE/passwd"
        echo 2001 > "$FAKE/groups.$name"; mkdir -p "$FAKE/thome"''',
    "usermod": r'''echo "usermod $*" >> "$FAKE/log"''',
    "setfacl": r'''echo "setfacl $*" >> "$FAKE/log"''',
    "install": r'''
        echo "install $*" >> "$FAKE/log"
        if [[ " $* " == *" -d "* ]]; then mkdir -p "${@: -1}"; exit; fi
        cp "${@: -2:1}" "${@: -1}"''',
    "sshd": r'''
        echo "sshd $*" >> "$FAKE/log"
        if [[ "$1" == -t ]]; then exit "${FAKE_SSHD_T:-0}"; fi
        if [[ -n "${FAKE_SSHD_EFFECTIVE:-}" ]]; then printf '%s\n' "$FAKE_SSHD_EFFECTIVE"; exit; fi
        dropin="$(cat "$FAKE"/dropin/*.conf)"
        echo "$dropin" | awk '/^Match User/{m=1;next} /^Match all/{m=0} m{print tolower($1), $2}' ''',
    "ssh-keygen": r'''exit 0''',
}

@posix_only
class HostSetupTunnelTests(unittest.TestCase):
    """The tunnel flow with every system command replaced by a logging fake."""
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="oc-hst-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.fake = self.tmp/"fake"
        self.bin = self.tmp/"bin"
        for d in (self.fake, self.bin, self.fake/"dropin", self.fake/"ophome"):
            d.mkdir()
        for name, body in FAKES.items():
            path = self.bin/name
            path.write_text("#!%s\nset -eu\n%s\n" % (BASH, textwrap.dedent(body)))
            path.chmod(0o755)
        uid = os.stat(self.fake/"ophome").st_uid
        if uid == 0:
            ident = operator_identity()
            if ident is None:
                self.skipTest("no unprivileged account to own the fake operator home")
            uid = ident[1]
            os.chown(self.fake/"ophome", uid, -1)
        (self.fake/"passwd").write_text("operator:x:%d:1500::%s:/bin/bash\n" % (uid, self.fake/"ophome"))
        (self.fake/"group").write_text("operator:x:1500:\n")
        (self.fake/"gnames.operator").write_text("operator\n")
        self.main_config = self.fake/"sshd_config"
        self.main_config.write_text("Include %s/*.conf\n" % (self.fake/"dropin"))
        self.env = {"PATH": "%s:%s" % (self.bin, os.environ.get("PATH", "/usr/bin:/bin")),
                    "FAKE": str(self.fake), "SSHD_MAIN_CONFIG": str(self.main_config), "LC_ALL": "C"}

    def tunnel(self, *extra, env=None):
        return subprocess.run([BASH, str(SCRIPT), "tunnel", "--operator", "operator",
                               "--sshd-dropin-dir", str(self.fake/"dropin"), *extra],
                              capture_output=True, text=True, timeout=60, env={**self.env, **(env or {})})

    def log(self):
        path = self.fake/"log"
        return path.read_text() if path.exists() else ""

    def test_creates_tunnel_account_and_prints_dropin_only(self):
        r = self.tunnel()
        self.assertEqual(r.returncode, 0, r.stderr)
        log = self.log()
        self.assertIn("groupadd --system -- oc-tunnel", log)
        self.assertRegex(log, r"useradd --system --create-home --gid oc-tunnel --shell /(usr/)?s?bin/nologin -- oc-tunnel")
        self.assertIn("usermod -p * -- oc-tunnel", log)
        self.assertIn("usermod -aG oc-tunnel -- operator", log)
        self.assertIn("setfacl -m g:oc-tunnel:--x -- %s" % (self.fake/"ophome"), log)
        self.assertNotIn("sshd", log, "sshd must not be touched without --write-sshd-dropin")
        self.assertEqual(list((self.fake/"dropin").iterdir()), [])
        self.assertIn("Match User oc-tunnel", r.stdout)
        self.assertIn("NOT written", r.stdout)
        # Every privileged action is echoed.
        for cmd in ("groupadd", "useradd", "usermod", "setfacl"):
            self.assertIn("+ " + cmd, r.stdout)
        # Second run: account exists and is accepted unchanged (idempotent).
        (self.fake/"log").unlink()
        r = self.tunnel()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("useradd", self.log())
        self.assertNotIn("groupadd", self.log())

    def test_existing_account_with_shell_or_extra_groups_is_refused(self):
        (self.fake/"group").write_text("operator:x:1500:\noc-tunnel:x:2001:\n")
        (self.fake/"passwd").write_text((self.fake/"passwd").read_text() + "oc-tunnel:x:2001:2001::/x:/bin/bash\n")
        (self.fake/"groups.oc-tunnel").write_text("2001\n")
        r = self.tunnel()
        self.assertEqual(r.returncode, 3)
        self.assertIn("login shell", r.stderr)
        (self.fake/"passwd").write_text((self.fake/"passwd").read_text().replace("/x:/bin/bash", "/x:/usr/sbin/nologin"))
        (self.fake/"groups.oc-tunnel").write_text("2001 27\n")
        (self.fake/"gnames.oc-tunnel").write_text("oc-tunnel sudo\n")
        r = self.tunnel()
        self.assertEqual(r.returncode, 3)
        self.assertIn("other groups", r.stderr)

    def test_write_dropin_validates_and_never_reloads(self):
        r = self.tunnel("--write-sshd-dropin")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        target = self.fake/"dropin/10-openconsensus-tunnel.conf"
        self.assertIn("AllowStreamLocalForwarding local", target.read_text())
        log = self.log()
        self.assertIn("sshd -t", log)
        self.assertIn("sshd -T -C user=oc-tunnel,host=localhost,addr=127.0.0.1", log)
        self.assertNotRegex(log + r.stdout, r"(?m)^\+ (systemctl|service|kill)")
        self.assertIn("PASS: effective allowstreamlocalforwarding local", r.stdout)
        self.assertIn("NOT reloaded", r.stdout)
        # Unchanged content: no rewrite.
        r = self.tunnel("--write-sshd-dropin")
        self.assertIn("already up to date", r.stdout)

    def test_sshd_t_failure_restores_previous_file(self):
        target = self.fake/"dropin/10-openconsensus-tunnel.conf"
        target.write_text("# previous\n")
        r = self.tunnel("--write-sshd-dropin", env={"FAKE_SSHD_T": "1"})
        self.assertEqual(r.returncode, 1)
        self.assertEqual(target.read_text(), "# previous\n")
        self.assertIn("restoring", r.stderr)
        target.unlink()
        r = self.tunnel("--write-sshd-dropin", env={"FAKE_SSHD_T": "1"})
        self.assertEqual(r.returncode, 1)
        self.assertFalse(target.exists())

    def test_effective_mismatch_fails(self):
        r = self.tunnel("--write-sshd-dropin", env={"FAKE_SSHD_EFFECTIVE": "permittty no\nallowtcpforwarding yes"})
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL: effective allowtcpforwarding is 'yes'", r.stdout)

    def test_pubkey_is_installed_with_restrictions(self):
        key = self.tmp/"ws.pub"
        key.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotARealKey0000000000000000000 workstation\n")
        r = self.tunnel("--pubkey", str(key))
        self.assertEqual(r.returncode, 0, r.stderr)
        ak = self.fake/"thome/.ssh/authorized_keys"
        self.assertEqual(ak.read_text().splitlines(), ["restrict,port-forwarding " + key.read_text().strip()])
        r = self.tunnel("--pubkey", str(key))
        self.assertIn("key already in", r.stdout)
        key.write_text('command="/bin/sh" ssh-ed25519 AAAA\n')
        self.assertNotEqual(self.tunnel("--pubkey", str(key)).returncode, 0)

class StateQuotaDecisionTests(unittest.TestCase):
    """Pure decision logic of verify-isolation.py's state quota check."""
    MOUNTINFO = textwrap.dedent("""\
        22 1 259:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw
        95 22 7:0 / /home/op/.openconsensus-vault/state rw,nosuid,nodev,noexec,relatime shared:50 - ext4 /dev/loop0 rw
        """)

    def setUp(self):
        self.verify = load_verify()

    def findings(self, mountinfo, *, same_dev=False, size=1 << 30, limit=4 << 30):
        class V:
            f_blocks, f_frsize = size // 4096, 4096
        stat = lambda p: type("S", (), {"st_dev": 1 if same_dev or "state" not in str(p) else 2})()
        with unittest.mock.patch("os.path.realpath", lambda p: str(p)):
            return self.verify.state_quota_findings("/home/op/.openconsensus-vault/state", "/home/op",
                                                    mountinfo, limit, stat=stat, statvfs=lambda p: V)

    def test_bounded_separate_mount_passes(self):
        self.assertTrue(all(ok for ok, _ in self.findings(self.MOUNTINFO)))

    def test_failures(self):
        not_mounted = self.findings(self.MOUNTINFO.splitlines()[0])
        self.assertEqual([ok for ok, _ in not_mounted], [False])
        self.assertFalse(dict((l.split(" (")[0], ok) for ok, l in self.findings(self.MOUNTINFO, same_dev=True))
                         ["state filesystem differs from the home filesystem"])
        too_big = self.findings(self.MOUNTINFO, size=100 << 30)
        self.assertFalse(too_big[-1][0])
        no_noexec = self.findings(self.MOUNTINFO.replace("nodev,noexec", "nodev"))
        self.assertIn((False, "state mounted nodev,nosuid,noexec (missing: noexec)"), no_noexec)

    def test_escaped_mount_points_and_topmost_wins(self):
        info = (self.MOUNTINFO + "96 95 0:40 / /home/op/.openconsensus-vault/state rw,relatime - tmpfs tmpfs rw\n")
        result = self.findings(info)
        self.assertIn("tmpfs", result[0][1])
        self.assertIn((False, "state mounted nodev,nosuid,noexec (missing: nodev,noexec,nosuid)"), result)
        parsed = self.verify.parse_mountinfo(r"1 0 0:1 / /a\040b rw - ext4 /dev/x rw" + "\n")
        self.assertEqual(parsed[0]["mount_point"], "/a b")

    def test_policy_fail_by_default_warn_on_opt_out(self):
        base = Path(tempfile.mkdtemp(prefix="oc-q-"))
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        (base/"state").mkdir()
        mountinfo = "22 1 259:1 / / rw - ext4 /dev/vda1 rw\n"
        with unittest.mock.patch.dict(os.environ, {"OC_REQUIRE_STATE_MOUNT": ""}), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            self.verify.check_state_quota(base, mountinfo)
        out = io.StringIO()
        with unittest.mock.patch.dict(os.environ, {"OC_REQUIRE_STATE_MOUNT": "0"}), contextlib.redirect_stdout(out):
            self.verify.check_state_quota(base, mountinfo)
        self.assertIn("WARN: state directory is a separate mount", out.getvalue())
        with unittest.mock.patch.dict(os.environ, {"OC_REQUIRE_STATE_MOUNT": "yes"}), self.assertRaises(SystemExit):
            self.verify.check_state_quota(base, mountinfo)

def loop_available():
    if not POSIX or os.geteuid() != 0:
        return False
    if not all(shutil.which(c) for c in ("mkfs.ext4", "fallocate", "findmnt", "losetup", "mount", "umount")):
        return False
    probe = subprocess.run(["losetup", "-f"], capture_output=True)
    return probe.returncode == 0

@unittest.skipUnless(loop_available(), "needs root, loop devices and e2fsprogs (validate on host)")
class HostSetupLoopMountTests(unittest.TestCase):
    """Real fixed-size filesystem; only where the test runs as root with loop devices."""
    def setUp(self):
        ident = operator_identity()
        if ident is None:
            self.skipTest("no unprivileged account to act as operator")
        self.name, self.uid, self.gid = ident
        self.tmp = Path(tempfile.mkdtemp(prefix="oc-loop-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = self.tmp/"home"
        self.home.mkdir(mode=0o700)
        os.chown(self.home, self.uid, self.gid)
        self.image = self.tmp/"img/state.img"
        self.state = self.home/".openconsensus-vault/state"

    def setup_quota(self, *extra):
        return subprocess.run([BASH, str(SCRIPT), "quota", "--operator", self.name, "--home", str(self.home),
                               "--image", str(self.image), "--size", "64M", *extra],
                              capture_output=True, text=True, timeout=120)

    def umount(self):
        subprocess.run(["umount", str(self.state)], capture_output=True)

    def test_fixed_size_mount_is_bounded_idempotent_and_detected(self):
        r = self.setup_quota()
        self.addCleanup(self.umount)
        self.assertEqual(r.returncode, 0, r.stderr)
        opts = subprocess.run(["findmnt", "-n", "-o", "OPTIONS", "--mountpoint", str(self.state)],
                              capture_output=True, text=True).stdout
        for flag in ("nodev", "nosuid", "noexec"):
            self.assertIn(flag, opts.split(","))
        st = os.stat(self.state)
        self.assertEqual((st.st_uid, st.st_mode & 0o777), (self.uid, 0o700))
        vfs = os.statvfs(self.state)
        self.assertLessEqual(vfs.f_blocks * vfs.f_frsize, 64 * 2**20)
        self.assertEqual(oct(os.stat(self.image).st_mode & 0o777), oct(0o600))
        again = self.setup_quota()
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("already mounted", again.stdout)
        self.assertNotIn("mkfs", again.stdout)
        verify = load_verify()
        mountinfo = Path("/proc/self/mountinfo").read_text()
        findings = verify.state_quota_findings(self.state, self.home, mountinfo, 64 * 2**20)
        self.assertTrue(all(ok for ok, _ in findings), findings)
        # Writing past the size fails with ENOSPC instead of filling the host disk.
        with self.assertRaises(OSError) as ctx:
            with open(self.state/"fill", "wb") as f:
                for _ in range(80):
                    f.write(b"\0" * 2**20)
                    f.flush()
                    os.fsync(f.fileno())
        self.assertEqual(ctx.exception.errno, 28)

if __name__ == "__main__":
    unittest.main()
