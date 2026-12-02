"""Backup/restore, key rotation, autostart units and clean shutdown of the broker."""
import contextlib
import hashlib
import importlib.util
import json
import os
import re
import secrets
import shlex
import signal
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from secure_broker import EncryptedStore, ScopedAPI, count_readable, verify_key

ROOT = Path(__file__).resolve().parents[1]
POSIX = os.name == "posix" and hasattr(socket, "AF_UNIX") and hasattr(socketserver, "UnixStreamServer")
posix_only = unittest.skipUnless(POSIX, "Unix sockets and POSIX permissions required")

def load_admin():
    spec = importlib.util.spec_from_file_location("security_admin", ROOT/"deploy/security-admin.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

class VaultFixture(unittest.TestCase):
    """A vault layout in a temp dir, populated through the real store and API."""
    def setUp(self):
        self.admin = load_admin()
        self.tmp = Path(tempfile.mkdtemp(prefix="oc-ops-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.base = self.tmp/"vault"
        for d in ("state", "secrets", "channel"):
            (self.base/d).mkdir(parents=True, mode=0o700)
        self.key = secrets.token_bytes(32)
        self.keyfile = self.base/"secrets/data.key"
        self.keyfile.write_bytes(self.key)
        os.chmod(self.keyfile, 0o600)
        self.reg = self.base/"secrets/agents.json"
        self.reg.write_text("{}")
        self.db = self.base/"state/secure.sqlite3"
        self.tokens = {a: self.admin.issue(self.reg, "one", a)[0] for a in ("alice", "bob")}
        self.api = ScopedAPI(EncryptedStore(self.db, self.key), self.reg)
        for a in ("alice", "bob"):
            self.call(a, "/register", agent=a, capabilities=[])

    def call(self, who, route, api=None, **fields):
        return (api or self.api).call(route, "Bearer " + self.tokens[who], {"room": "one", **fields})

    def send(self, body, api=None):
        return self.call("alice", "/send", api, sender="alice", recipient="bob", body=body)["seq"]

    def bodies(self, key=None):
        api = ScopedAPI(EncryptedStore(self.db, key or self.key), self.reg)
        return [m["body"] for m in self.call("bob", "/inbox", api, agent="bob", after=0, limit=10)]

    def files_bytes(self, directory):
        return b"".join(p.read_bytes() for p in Path(directory).rglob("*") if p.is_file())

    @contextlib.contextmanager
    def running_broker(self):
        from secure_broker import make_server
        server = make_server(str(self.base/"channel/broker.sock"), self.api)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            server.server_close()
            thread.join(3)
            (self.base/"channel/broker.sock").unlink(missing_ok=True)

class BackupTests(VaultFixture):
    def test_online_backup_is_consistent_and_excludes_the_key(self):
        for i in range(5):
            self.send("before-%d" % i)
        stop = threading.Event()
        def writer():  # keeps writing while the backup runs
            i = 0
            while not stop.is_set():
                with contextlib.suppress(Exception):
                    self.send("during-%d" % i)
                i += 1
        t = threading.Thread(target=writer, daemon=True)
        t.start()
        try:
            out, manifest = self.admin.backup(self.base, self.tmp/"backups")
        finally:
            stop.set()
            t.join(5)
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["agents.json", "manifest.json", "secure.sqlite3"])
        self.assertNotIn(self.key, self.files_bytes(out))
        self.assertGreaterEqual(manifest["messages"], 5)
        self.assertEqual(manifest["key_id"], self.admin.key_id(self.key))
        self.assertTrue(verify_key(out/"secure.sqlite3", self.key))
        self.assertEqual(count_readable(out/"secure.sqlite3", self.key)[1], 0)
        if os.name == "posix":
            for p in [out, *out.iterdir()]:
                self.assertEqual(p.stat().st_mode & 0o077, 0, p)
        self.admin.verify_backup(out)
        with self.assertRaises(SystemExit):
            self.admin.backup(self.base, self.base/"state/bk")

    def test_include_key_and_separate_key_backup(self):
        out, manifest = self.admin.backup(self.base, self.tmp/"b", include_key=True)
        self.assertEqual((out/"data.key").read_bytes(), self.key)
        self.assertIn("data.key", manifest["files"])
        keyfile = self.admin.backup_key(self.base, self.tmp/"keys")
        self.assertEqual(keyfile.read_bytes(), self.key)
        self.assertIn(self.admin.key_id(self.key), keyfile.name)

    def test_verify_backup_is_strict(self):
        self.send("one")
        out, _ = self.admin.backup(self.base, self.tmp/"b")
        manifest, count = self.admin.verify_backup_dir(out, self.key)
        self.assertEqual(count, 1)
        with self.assertRaisesRegex(SystemExit, "key-check"):
            self.admin.verify_backup_dir(out, secrets.token_bytes(32))
        copy = self.tmp/"copy.sqlite3"
        copy.write_bytes((out/"secure.sqlite3").read_bytes())
        with contextlib.closing(sqlite3.connect(copy)) as c, c:
            c.execute("UPDATE messages SET body=?", (b"x" * 40,))
        with self.assertRaisesRegex(SystemExit, "do not authenticate"):
            self.admin.verify_database(copy, self.key)

    def test_tampered_backup_is_refused(self):
        out, _ = self.admin.backup(self.base, self.tmp/"b")
        with open(out/"agents.json", "ab") as f:
            f.write(b" ")
        with self.assertRaisesRegex(SystemExit, "modified"):
            self.admin.verify_backup(out)

class RestoreTests(VaultFixture):
    def test_restore_verifies_key_keeps_previous_and_swaps(self):
        self.send("kept")
        out, _ = self.admin.backup(self.base, self.tmp/"b")
        self.send("lost after backup")
        old_registry = self.reg.read_bytes()
        self.admin.issue(self.reg, "one", "carol")
        wrong = self.tmp/"wrong.key"
        wrong.write_bytes(secrets.token_bytes(32))
        os.chmod(wrong, 0o600)
        before = self.db.read_bytes()
        with self.assertRaisesRegex(SystemExit, "key-check failed"):
            self.admin.restore(self.base, out, str(wrong))
        self.assertEqual(self.db.read_bytes(), before, "nothing changes on a wrong key")
        manifest, kept = self.admin.restore(self.base, out)
        self.assertEqual(self.bodies(), ["kept"])
        self.assertEqual(self.reg.read_bytes(), old_registry, "registry restored from the backup")
        names = sorted(p.name.split(".pre-restore-")[0] for p in kept)
        self.assertEqual(names, ["agents.json", "secure.sqlite3"])
        previous = [p for p in kept if p.name.startswith("secure.sqlite3")][0]
        self.assertEqual(count_readable(previous, self.key), (2, 0))

    def test_restore_with_key_file_onto_new_vault(self):
        self.send("disaster recovery")
        out, _ = self.admin.backup(self.base, self.tmp/"b")
        keyfile = self.admin.backup_key(self.base, self.tmp/"keys")
        # A fresh host: new random key from init, no database yet.
        self.db.unlink()
        self.keyfile.write_bytes(secrets.token_bytes(32))
        self.admin.restore(self.base, out, str(keyfile))
        self.assertEqual(self.keyfile.read_bytes(), self.key)
        self.assertEqual(self.bodies(), ["disaster recovery"])
        self.assertTrue(list((self.base/"secrets").glob("data.key.pre-restore-*")))

    @posix_only
    def test_restore_and_rotation_refuse_while_broker_runs(self):
        out, _ = self.admin.backup(self.base, self.tmp/"b")
        with self.running_broker():
            with self.assertRaisesRegex(SystemExit, "broker is running"):
                self.admin.restore(self.base, out)
            with self.assertRaisesRegex(SystemExit, "broker is running"):
                self.admin.rotate_key(self.base)
        self.admin.restore(self.base, out)

class KeyRotationTests(VaultFixture):
    def test_rotate_reencrypts_all_bodies_with_verified_rollback(self):
        seqs = [self.send("message %d" % i) for i in range(12)]
        with contextlib.closing(sqlite3.connect(self.db)) as c, c:  # one tampered row
            body = c.execute("SELECT body FROM messages WHERE seq=?", (seqs[3],)).fetchone()[0]
            c.execute("UPDATE messages SET body=? WHERE seq=?", (body[:-1] + bytes([body[-1] ^ 1]), seqs[3]))
            old_rows = dict(c.execute("SELECT seq, body FROM messages"))
        done, bad, rollback_db, rollback_key = self.admin.rotate_key(self.base)
        self.assertEqual((done, bad), (11, 1))
        new = self.keyfile.read_bytes()
        self.assertNotEqual(new, self.key)
        self.assertFalse(verify_key(self.db, self.key))
        self.assertTrue(verify_key(self.db, new))
        self.assertTrue(verify_key(rollback_db, self.key))
        self.assertEqual(rollback_key.read_bytes(), self.key)
        self.assertFalse((self.base/"secrets/data.key.new").exists())
        with contextlib.closing(sqlite3.connect(self.db)) as c:
            new_rows = dict(c.execute("SELECT seq, body FROM messages"))
        self.assertEqual(set(new_rows), set(old_rows))
        self.assertTrue(all(new_rows[s] != old_rows[s] for s in new_rows if s != seqs[3]))
        bodies = self.bodies(new)
        self.assertEqual(len(bodies), 10)  # limit 10; the tampered row stays unreadable
        self.assertIsNone(bodies[3])
        self.assertEqual(bodies[0], "message 0")
        self.assertEqual(count_readable(self.db, new), (11, 1))
        # AAD unchanged: a body moved to another seq does not authenticate.
        with contextlib.closing(sqlite3.connect(self.db)) as c, c:
            c.execute("UPDATE messages SET body=? WHERE seq=?", (new_rows[seqs[0]], seqs[1]))
        self.assertEqual(count_readable(self.db, new), (10, 2))
        self.assertFalse([p for p in (self.base/"state").iterdir() if p.name.startswith(".secure")])

    def test_rotation_refuses_wrong_current_key(self):
        self.send("x")
        self.keyfile.write_bytes(secrets.token_bytes(32))
        before = self.db.read_bytes()
        with self.assertRaisesRegex(SystemExit, "does not open"):
            self.admin.rotate_key(self.base)
        self.assertEqual(self.db.read_bytes(), before)

class UnitGenerationTests(unittest.TestCase):
    """Autostart units must reproduce exactly the podman run flags of start-secure.sh."""
    VAULT = "/home/OPERATOR/.openconsensus-vault"

    def setUp(self):
        self.admin = load_admin()

    def start_secure_flags(self):
        text = (ROOT/"deploy/start-secure.sh").read_text()
        block = text[text.index("podman run -d"):text.index("localhost/openconsensus-secure:preview\n", text.index("podman run -d"))]
        tokens = shlex.split(block.replace("\\\n", " "))[2:]  # drop "podman run"
        flags, i = set(), 0
        subst = {'"$(id -u):$(id -g)"': "1000:1000", "$(id -u):$(id -g)": "1000:1000"}
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("-d", '"${ENV_ARGS[@]}"', "${ENV_ARGS[@]}"):
                i += 1
                continue
            if tok in ("--name", "--user", "--tmpfs", "-v"):
                value = subst.get(tokens[i + 1], tokens[i + 1]).replace("$VAULT", self.VAULT)
                name = {"-v": "--volume"}.get(tok, tok)
                if tok != "--name":
                    flags.add(name + "=" + value)
                i += 2
                continue
            flags.add(tok)
            i += 1
        flags.discard("--restart=on-failure")  # the autostart units restart through systemd instead
        return flags

    def test_systemd_unit_matches_start_secure(self):
        env = self.admin.forwarded_env({"OC_RETENTION_DAYS": "30"}, "0600")
        unit = self.admin.render_systemd(self.VAULT, 1000, 1000, env, "/usr/bin/podman")
        exec_start = [l for l in unit.splitlines() if l.startswith("ExecStart=")][0]
        flags = set(exec_start.split()) - {"--env=OC_SOCKET_MODE=0600", "--env=OC_RETENTION_DAYS=30"}
        expected = self.start_secure_flags()
        self.assertLessEqual(expected, flags, expected - flags)
        self.assertIn("--env=OC_RETENTION_DAYS=30", exec_start)
        for line in ("Restart=on-failure", "AssertPathIsMountPoint=%s/state" % self.VAULT, "Type=notify",
                     "WantedBy=default.target"):
            self.assertIn(line, unit)
        self.assertIn("ExecStop=/usr/bin/podman stop --ignore -t 20", unit)

    def test_quadlet_matches_start_secure(self):
        env = self.admin.forwarded_env({}, "0660")
        unit = self.admin.render_quadlet(self.VAULT, 1000, 1000, env, "oc-tunnel", True, "/opt/oc/deploy/socket-group.sh")
        args = [l for l in unit.splitlines() if l.startswith("PodmanArgs=")][0][len("PodmanArgs="):].split()
        mapped = set(args) | {"--user=1000:1000", "--network=none", "--read-only", "--cap-drop=ALL",
                              "--security-opt=no-new-privileges"}
        for key in ("User=1000", "Group=1000", "Network=none", "ReadOnly=true", "DropCapability=all",
                    "NoNewPrivileges=true", "Tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m",
                    "Volume=%s/state:/state:rw,Z,nosuid,nodev,noexec" % self.VAULT, "Volume=%s/secrets:/secrets:ro,Z,nosuid,nodev,noexec" % self.VAULT,
                    "Volume=%s/channel:/channel:rw,Z,nosuid,nodev,noexec" % self.VAULT, "Environment=OC_SOCKET_MODE=0660",
                    "Image=localhost/openconsensus-secure:preview", "Restart=on-failure"):
            self.assertIn(key + "\n", unit)
        mapped |= {"--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m"} | {
            "--volume=%s/%s" % (self.VAULT, v) for v in ("state:/state:rw,Z,nosuid,nodev,noexec", "secrets:/secrets:ro,Z,nosuid,nodev,noexec", "channel:/channel:rw,Z,nosuid,nodev,noexec")}
        self.assertEqual(self.start_secure_flags(), mapped)
        self.assertIn("ExecStartPost=/bin/bash /opt/oc/deploy/socket-group.sh %s/channel/broker.sock oc-tunnel" % self.VAULT, unit)
        no_mount = self.admin.render_quadlet(self.VAULT, 1000, 1000, env, None, False)
        self.assertNotIn("AssertPathIsMountPoint", no_mount)
        self.assertNotIn("ExecStartPost", no_mount)

    def test_version_and_env_validation(self):
        self.assertEqual(self.admin.podman_version("podman version 4.4.1"), (4, 4, 1))
        self.assertEqual(self.admin.podman_version("podman version 5.2"), (5, 2, 0))
        self.assertIsNone(self.admin.podman_version("nope"))
        with self.assertRaises(SystemExit):
            self.admin.forwarded_env({"OC_AUDIT": "file\nExecStartPre=/bin/sh"}, "0600")

@posix_only
class GracefulShutdownTests(unittest.TestCase):
    """SIGTERM (podman stop / systemd) shuts the broker down cleanly."""
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="oc-sig-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.sock = self.tmp/"broker.sock"
        key = self.tmp/"data.key"
        key.write_bytes(secrets.token_bytes(32))
        self.token = secrets.token_hex(32)
        (self.tmp/"agents.json").write_text(json.dumps(
            {hashlib.sha256(self.token.encode()).hexdigest(): {"room": "one", "agent": "alice"}}))
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import secure_broker as b; "
                "cfg = b.settings_from_env({'OC_REQUEST_DEADLINE': '2', 'OC_RETENTION_DAYS': '30'}); "
                "b.serve(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], cfg, sys.argv[6])")
        self.proc = subprocess.Popen([sys.executable, "-c", code, str(ROOT), str(self.sock), str(self.tmp/"db.sqlite3"),
                                      str(key), str(self.tmp/"agents.json"), str(self.tmp/"audit.log")],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(self.cleanup)
        for _ in range(100):
            if self.sock.exists():
                break
            time.sleep(0.05)
        self.assertTrue(self.sock.exists(), self.proc.stderr.read1() if self.proc.poll() is not None else "no socket")

    def cleanup(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(5)
        self.proc.stdout.close()
        self.proc.stderr.close()

    def request(self):
        import http.client
        class Conn(http.client.HTTPConnection):
            def connect(conn):
                conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                conn.sock.connect(str(self.sock))
        c = Conn("localhost", timeout=5)
        try:
            c.request("POST", "/register", json.dumps({"room": "one", "agent": "alice", "capabilities": []}),
                      {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
            return c.getresponse().status
        finally:
            c.close()

    def audit_events(self):
        return [json.loads(l)["event"] for l in (self.tmp/"audit.log").read_text().splitlines()]

    def test_sigterm_stops_cleanly_and_removes_socket(self):
        self.assertEqual(self.request(), 200)
        self.proc.send_signal(signal.SIGTERM)
        self.assertEqual(self.proc.wait(10), 0)
        self.assertFalse(self.sock.exists())
        events = self.audit_events()
        self.assertEqual((events[0], events[-1], sorted(events[1:-1])), ("start", "stop", ["request", "retention"]))
        stop = json.loads((self.tmp/"audit.log").read_text().splitlines()[-1])
        self.assertEqual(stop["signal"], signal.SIGTERM)
        self.assertNotIn("unfinished", stop)
        self.assertEqual(self.proc.stderr.read(), b"")

    def test_in_flight_request_is_drained_within_the_deadline(self):
        slow = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(slow.close)
        slow.connect(str(self.sock))
        slow.sendall(b"POST /agents HTTP/1.1\r\n")
        time.sleep(0.2)
        started = time.monotonic()
        self.proc.send_signal(signal.SIGINT)
        self.assertEqual(self.proc.wait(15), 0)
        self.assertLess(time.monotonic() - started, 9)
        self.assertFalse(self.sock.exists())
        self.assertEqual(self.audit_events()[-1], "stop")

if __name__ == "__main__":
    unittest.main()
