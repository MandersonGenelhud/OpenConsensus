"""End-to-end tests for the secure profile: Unix-socket HTTP broker, legacy
bridge through a simulated SSH tunnel, limits, and the operator tools."""
import contextlib
import hashlib
import http.client
import importlib.util
import io
import json
import os
import secrets
import shutil
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path
from secure_broker import (EncryptedStore, ScopedAPI, Denied, RateLimiter, RateLimited,
                           MAX_BODY_BYTES, MAX_REQUEST_BYTES, body_text, settings_from_env)
from mcp_bridge import BrokerClient

ROOT = Path(__file__).resolve().parents[1]
POSIX = os.name == "posix" and hasattr(socket, "AF_UNIX") and hasattr(socketserver, "UnixStreamServer")
posix_only = unittest.skipUnless(POSIX, "Unix sockets and POSIX permissions required")

class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout=10):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path
    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.unix_path)
        self.sock = sock

class TunnelForwarder:
    """Loopback TCP -> Unix socket, standing in for `ssh -L 127.0.0.1:PORT:/path/broker.sock`."""
    def __init__(self, unix_path):
        class Pipe(socketserver.BaseRequestHandler):
            def handle(self):
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as upstream:
                    upstream.connect(unix_path)
                    def pump(src, dst):
                        try:
                            while True:
                                data = src.recv(65536)
                                if not data:
                                    break
                                dst.sendall(data)
                        except OSError:
                            pass
                        finally:
                            with contextlib.suppress(OSError):
                                dst.shutdown(socket.SHUT_WR)
                    back = threading.Thread(target=pump, args=(upstream, self.request), daemon=True)
                    back.start()
                    pump(self.request, upstream)
                    back.join(10)
        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True
        self.server = Server(("127.0.0.1", 0), Pipe)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

@posix_only
class BrokerFixture(unittest.TestCase):
    """Real secure broker on a Unix socket in a private temp directory."""
    server_options = {}
    store_options = {}
    api_options = {}

    def setUp(self):
        from secure_broker import make_server
        self.make_server = make_server
        self.tmp = Path(tempfile.mkdtemp(prefix="oc-"))  # short path: AF_UNIX limit
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.key = secrets.token_bytes(32)
        self.db = self.tmp/"secure.sqlite3"
        self.reg = self.tmp/"agents.json"
        self.sock = str(self.tmp/"broker.sock")
        self.records = {}
        self.tokens = {}
        for room, agent in (("one", "alice"), ("one", "bob"), ("two", "charlie")):
            self.issue(room, agent)
        self.start()
        for room, agent in (("one", "alice"), ("one", "bob"), ("two", "charlie")):
            status, _, _ = self.post("/register", agent, {"room": room, "agent": agent, "capabilities": []})
            self.assertEqual(status, 200)

    def start(self):
        self.store = EncryptedStore(self.db, self.key, **self.store_options)
        self.api = ScopedAPI(self.store, self.reg, **self.api_options)
        self.server = self.make_server(self.sock, self.api, **self.server_options)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=3)
            self.server = None
            Path(self.sock).unlink(missing_ok=True)

    def issue(self, room, agent):
        token = secrets.token_hex(32)
        self.records = {h: i for h, i in self.records.items() if i != {"room": room, "agent": agent}}
        self.records[hashlib.sha256(token.encode()).hexdigest()] = {"room": room, "agent": agent}
        self.reg.write_text(json.dumps(self.records))
        self.tokens[agent] = token
        return token

    def revoke(self, agent):
        digest = hashlib.sha256(self.tokens[agent].encode()).hexdigest()
        del self.records[digest]
        self.reg.write_text(json.dumps(self.records))

    def post(self, route, who, data, *, raw=None, headers=None, method="POST"):
        """who: agent name (its token), a literal Authorization value, or None."""
        conn = UnixHTTPConnection(self.sock)
        try:
            body = raw if raw is not None else json.dumps(data).encode()
            conn.putrequest(method, route, skip_accept_encoding=True)
            hdrs = {"Content-Type": "application/json", "Content-Length": str(len(body))}
            if who is not None:
                hdrs["Authorization"] = who if " " in who else "Bearer " + self.tokens[who]
            hdrs.update(headers or {})
            for k, v in hdrs.items():
                if v is not None:
                    conn.putheader(k, v)
            conn.endheaders(body if method == "POST" else None)
            response = conn.getresponse()
            payload = response.read()
            try:
                payload = json.loads(payload)
            except ValueError:
                pass
            return response.status, payload, dict(response.getheaders())
        finally:
            conn.close()

    def send(self, sender, recipient, body, room="one"):
        return self.post("/send", sender, {"room": room, "sender": sender, "recipient": recipient, "body": body})

class SecureHTTPTests(BrokerFixture):
    def test_round_trip_over_unix_socket(self):
        status, result, headers = self.send("alice", "bob", "PRIVATE-canary-91")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn(b"PRIVATE-canary-91", self.db.read_bytes())
        status, rows, _ = self.post("/inbox", "bob", {"room": "one", "agent": "bob"})
        self.assertEqual(status, 200)
        self.assertEqual([(r["seq"], r["body"]) for r in rows], [(result["seq"], "PRIVATE-canary-91")])
        status, agents, _ = self.post("/agents", "alice", {"room": "one"})
        self.assertEqual([a["id"] for a in agents], ["alice", "bob"])

    def test_negative_cases(self):
        denied = {"error": "Access denied"}
        invalid = {"error": "Invalid request"}
        cases = [
            ("unknown token", "/agents", "Bearer " + "0"*64, {"room": "one"}, 403, denied),
            ("malformed token", "/agents", "Bearer x", {"room": "one"}, 403, denied),
            ("uppercase token", "/agents", "Bearer " + self.tokens["alice"].upper(), {"room": "one"}, 403, denied),
            ("no bearer prefix", "/agents", "Basic " + self.tokens["alice"], {"room": "one"}, 403, denied),
            ("missing authorization", "/agents", None, {"room": "one"}, 403, denied),
            ("impersonated sender", "/send", "alice", {"room": "one", "sender": "bob", "recipient": "alice", "body": "x"}, 403, denied),
            ("someone else's inbox", "/inbox", "alice", {"room": "one", "agent": "bob"}, 403, denied),
            ("register as another", "/register", "alice", {"room": "one", "agent": "bob", "capabilities": []}, 403, denied),
            ("cross-room listing", "/agents", "charlie", {"room": "one"}, 403, denied),
            ("cross-room send", "/send", "charlie", {"room": "one", "sender": "charlie", "recipient": "alice", "body": "x"}, 403, denied),
            ("unknown route", "/exec", "alice", {"room": "one"}, 403, denied),
            ("path traversal route", "/../secrets", "alice", {"room": "one"}, 403, denied),
            ("extra field", "/agents", "alice", {"room": "one", "path": "/etc/passwd"}, 403, denied),
            ("non-object JSON", "/agents", "alice", ["one"], 403, denied),
            ("blank body", "/send", "alice", {"room": "one", "sender": "alice", "recipient": "bob", "body": "   "}, 400, invalid),
            ("unregistered recipient", "/send", "alice", {"room": "one", "sender": "alice", "recipient": "zed", "body": "x"}, 400, invalid),
            ("inbox limit 11", "/inbox", "alice", {"room": "one", "agent": "alice", "after": 0, "limit": 11}, 400, invalid),
            ("bool cursor", "/inbox", "alice", {"room": "one", "agent": "alice", "after": True}, 400, invalid),
        ]
        for label, route, who, data, expected, body in cases:
            with self.subTest(label):
                status, payload, _ = self.post(route, who, data)
                self.assertEqual((status, payload), (expected, body))

    def test_denied_response_is_not_lost_to_reset(self):
        # Regression: a 403 sent before the body was read used to race with the
        # client's body write and could surface as BrokenPipe/ConnectionReset.
        body = json.dumps({"room": "one", "pad": "x" * 500000}).encode()
        for _ in range(10):
            status, payload, _ = self.post("/agents", None, None, raw=body)
            self.assertEqual((status, payload), (403, {"error": "Access denied"}))

    def test_malformed_http(self):
        ok = {"room": "one"}
        cases = [
            ("invalid JSON", dict(raw=b"{not-json"), 400),
            ("invalid UTF-8", dict(raw=b'{"room":"\xff"}'), 400),
            ("lone surrogate", dict(raw=b'{"room":"one","sender":"alice","recipient":"bob","body":"\\ud800"}', route="/send"), 400),
            ("chunked", dict(headers={"Transfer-Encoding": "chunked"}), 400),
            ("zero length", dict(raw=b"", headers={"Content-Length": "0"}), 400),
            ("bad length", dict(headers={"Content-Length": "abc"}), 400),
            ("oversize declared", dict(raw=b"", headers={"Content-Length": str(MAX_REQUEST_BYTES + 1)}), 413),
        ]
        for label, opts, expected in cases:
            with self.subTest(label):
                status, payload, _ = self.post(opts.pop("route", "/agents"), "alice", ok, **opts)
                self.assertEqual(status, expected)
                self.assertEqual(set(payload), {"error"})
        status, _, _ = self.post("/agents", "alice", ok, method="GET")
        self.assertEqual(status, 501)

    def test_authentication_precedes_size_check(self):
        status, payload, _ = self.post("/agents", "Bearer " + "0"*64, None, raw=b"", headers={"Content-Length": str(10**9)})
        self.assertEqual((status, payload), (403, {"error": "Access denied"}))

    def test_revocation_and_rotation(self):
        self.assertEqual(self.post("/agents", "alice", {"room": "one"})[0], 200)
        old = self.tokens["alice"]
        self.issue("one", "alice")  # rotation replaces the old token
        self.assertEqual(self.post("/agents", "Bearer " + old, {"room": "one"})[0], 403)
        self.assertEqual(self.post("/agents", "alice", {"room": "one"})[0], 200)
        self.revoke("alice")
        self.assertEqual(self.post("/agents", "alice", {"room": "one"})[0], 403)

    def test_guessing_blocks_the_account_even_for_a_correct_token(self):
        codes = {}
        for _ in range(1000):  # 1000 guessed tokens from this account
            status, _, _ = self.post("/agents", "Bearer " + secrets.token_hex(32), {"room": "one"})
            codes[status] = codes.get(status, 0) + 1
        self.assertEqual(codes[403], 10)    # 10 wrong answers, then the account is blocked
        self.assertEqual(codes[429], 990)
        status, _, headers = self.post("/agents", "alice", {"room": "one"})
        self.assertEqual(status, 429)       # a correct token does not help while blocked
        self.assertGreaterEqual(self.api.guard.status()["blocks"], 1)

    def test_revoked_token_retrying_does_not_lock_out_the_account(self):
        alice = hashlib.sha256(self.tokens["alice"].encode()).hexdigest()
        self.reg.write_text(json.dumps({"version": 2, "tokens": self.records, "revoked": {
            "one/alice": {"room": "one", "agent": "alice", "revoked_at": 1}}}))
        for _ in range(30):  # a forgotten worker polling with its revoked token
            self.assertEqual(self.post("/agents", "alice", {"room": "one"})[0], 403)
        self.assertIn(alice, self.records)
        self.assertEqual(self.post("/agents", "bob", {"room": "one"})[0], 200)

    def test_copied_token_from_another_account_is_burned(self):
        auth = "Bearer " + self.tokens["bob"]
        owner = os.getuid()  # bob registered through the real socket in setUp: this account owns it
        self.assertEqual(self.api.admit(auth, (1, owner, owner)).agent, "bob")
        from secure_broker import Denied
        with self.assertRaises(Denied):
            self.api.admit(auth, (2, owner + 1, owner + 1))   # same token, other account: refused
        with self.assertRaises(Denied):
            self.api.admit(auth, (3, owner, owner))           # and burned for the owner too
        self.assertEqual(self.post("/agents", "bob", {"room": "one"})[0], 403)
        digest = hashlib.sha256(self.tokens["bob"].encode()).hexdigest()
        self.assertTrue(self.api.pins.report()[digest]["compromised"])
        self.issue("one", "bob")  # operator rotates the token (same epoch): the new token works
        self.assertEqual(self.post("/agents", "bob", {"room": "one"})[0], 200)

    def test_persistence_with_same_key(self):
        self.send("alice", "bob", "survives restart")
        self.stop()
        self.start()
        status, rows, _ = self.post("/inbox", "bob", {"room": "one", "agent": "bob"})
        self.assertEqual((status, [r["body"] for r in rows]), (200, ["survives restart"]))
        with self.assertRaises(Exception):
            EncryptedStore(self.db, secrets.token_bytes(32))

    def test_corrupt_row_is_flagged_not_fatal(self):
        first = self.send("alice", "bob", "first")[1]["seq"]
        second = self.send("alice", "bob", "second")[1]["seq"]
        import sqlite3
        with contextlib.closing(sqlite3.connect(self.db)) as c, c:
            data = c.execute("SELECT body FROM messages WHERE seq=?", (first,)).fetchone()[0]
            c.execute("UPDATE messages SET body=? WHERE seq=?", (data[:-1] + bytes([data[-1] ^ 1]), first))
        status, rows, _ = self.post("/inbox", "bob", {"room": "one", "agent": "bob"})
        self.assertEqual(status, 200)
        self.assertEqual(rows[0], {**rows[0], "seq": first, "body": None, "unreadable": True})
        self.assertEqual((rows[1]["seq"], rows[1]["body"]), (second, "second"))
        self.assertNotIn("unreadable", rows[1])
        status, rows, _ = self.post("/inbox", "bob", {"room": "one", "agent": "bob", "after": second})
        self.assertEqual((status, rows), (200, []))

    def test_socket_mode(self):
        self.assertEqual(stat.S_IMODE(os.stat(self.sock).st_mode), 0o600)
        other = str(self.tmp/"group.sock")
        server = self.make_server(other, self.api, socket_mode=0o660)
        try:
            self.assertEqual(stat.S_IMODE(os.stat(other).st_mode), 0o660)
        finally:
            server.server_close()
        with self.assertRaises(ValueError):
            self.make_server(str(self.tmp/"bad.sock"), self.api, socket_mode=0o666)

class AuditLogTests(BrokerFixture):
    """A7: JSON-lines audit records without secrets."""
    def start(self):
        from secure_broker import AuditLog
        if not hasattr(self, "audit_path"):
            self.audit_path = self.tmp/"audit.log"
            self.audit = AuditLog.to_file(self.audit_path, max_bytes=4096, backups=2)
            self.addCleanup(self.audit.close)
        self.server_options = {"audit": self.audit}
        super().start()

    def audit_records(self):
        lines = []
        for path in sorted(self.tmp.glob("audit.log*"), reverse=True):
            lines += path.read_text().splitlines()
        return [json.loads(l) for l in lines]

    def test_records_fields_and_never_secrets(self):
        canary = "CANARY-body-%s" % secrets.token_hex(8)
        seq = self.send("alice", "bob", canary)[1]["seq"]
        self.post("/inbox", "bob", {"room": "one", "agent": "bob"})
        bogus = secrets.token_hex(32)
        self.post("/agents", "Bearer " + bogus, {"room": "one"})
        self.post("/agents", "alice", {"room": "two"})
        self.post("/../etc/" + canary, "alice", {"room": "one"})
        self.post("/send", "alice", {"room": "one", "sender": "alice", "recipient": "zed", "body": canary})
        self.server.shutdown()  # ensure every handler has finished writing
        self.thread.join(3)
        text = "".join(p.read_text() for p in self.tmp.glob("audit.log*"))
        secrets_seen = [canary, bogus] + list(self.tokens.values())
        secrets_seen += [hashlib.sha256(t.encode()).hexdigest() for t in [bogus] + list(self.tokens.values())]
        for secret in secrets_seen:
            self.assertNotIn(secret, text)
        self.assertNotIn("capabilities", text)
        recs = [r for r in self.audit_records() if r["event"] == "request"]
        send = [r for r in recs if r["route"] == "/send" and r["status"] == 200][0]
        self.assertEqual((send["room"], send["agent"], send["seq"]), ("one", "alice", seq))
        self.assertGreater(send["bytes"], len(canary))
        self.assertIsInstance(send["ms"], float)
        inbox = [r for r in recs if r["route"] == "/inbox"][0]
        self.assertEqual((inbox["agent"], inbox["count"]), ("bob", 1))
        denied = [r for r in recs if r.get("error") == "UnknownToken" and "agent" not in r]
        self.assertEqual(denied[0]["status"], 403, "failed auth is recorded without identity")
        cross = [r for r in recs if r["route"] == "/agents" and r.get("agent") == "alice" and r["status"] == 403]
        self.assertEqual(cross[0]["room"], "one", "room comes from the token, not from request data")
        self.assertTrue(any(r["route"] == "other" for r in recs))
        self.assertTrue(any(r["route"] == "/send" and r["status"] == 400 and r["error"] == "ValueError" for r in recs))
        for r in recs:
            self.assertLessEqual(set(r), {"ts", "event", "route", "room", "agent", "status", "seq", "count",
                                          "bytes", "ms", "error"})

    def test_rotation_bounds_size(self):
        for i in range(60):
            self.post("/agents", "alice", {"room": "one"})
        self.server.shutdown()
        self.thread.join(3)
        files = sorted(p.name for p in self.tmp.glob("audit.log*"))
        self.assertEqual(files, ["audit.log", "audit.log.1", "audit.log.2"])
        self.assertTrue(all((self.tmp/f).stat().st_size <= 4096 for f in files))
        self.assertEqual(stat.S_IMODE((self.tmp/"audit.log").stat().st_mode) & 0o077, 0)

    def test_disk_full_maps_to_507(self):
        import sqlite3
        with unittest.mock.patch.object(self.store, "send", side_effect=sqlite3.OperationalError("database or disk is full")):
            status, payload, _ = self.send("alice", "bob", "x")
        self.assertEqual((status, payload), (507, {"error": "Storage quota exceeded"}))
        status, _, _ = self.post("/agents", "alice", raw=b"[" * 100000 + b"]" * 100000, data=None)
        self.assertEqual(status, 400, "deep JSON nesting is a client error, not a 500")

class TunnelFixture(BrokerFixture):
    """The unchanged legacy BrokerClient (mcp_bridge.py) through a TCP->Unix tunnel."""
    def setUp(self):
        super().setUp()
        self.tunnel = TunnelForwarder(self.sock)
        self.addCleanup(self.tunnel.stop)

    def client(self, agent, token=None, room="one"):
        return BrokerClient(room, agent, token or self.tokens[agent], self.tunnel.port)

class TunnelBridgeTests(TunnelFixture):

    def test_bridge_round_trip(self):
        alice, bob = self.client("alice"), self.client("bob")
        self.assertEqual(alice.join(["review"]), {"registered": "alice"})
        bob.join(["code"])
        self.assertEqual({a["id"]: a["capabilities"] for a in alice.agents()["agents"]}, {"alice": ["review"], "bob": ["code"]})
        seq = alice.send("bob", "Olá, revisão pronta")["seq"]
        got = bob.inbox()
        self.assertEqual([(m["seq"], m["body"]) for m in got["messages"]], [(seq, "Olá, revisão pronta")])
        self.assertEqual(bob.inbox(got["next_cursor"])["messages"], [])
        alice.send("all", "broadcast")
        self.assertEqual(bob.inbox(got["next_cursor"])["messages"][0]["body"], "broadcast")

    def test_bridge_denials(self):
        for label, client in [("unknown token", self.client("alice", secrets.token_hex(32))),
                              ("impersonation", self.client("bob", self.tokens["alice"])),
                              ("cross-room", self.client("charlie", room="one"))]:
            with self.subTest(label), self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                client.send("alice", "x")
        self.revoke("alice")
        with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
            self.client("alice").agents()

class SizeLimitTests(TunnelFixture):
    """A13: one limit, in UTF-8 bytes of the body, for any JSON escaping."""

    def test_limit_is_bytes_and_survives_bridge_escaping(self):
        alice = self.client("alice")
        accepted = {"ascii": "a" * MAX_BODY_BYTES,
                    "accented (2 bytes, sent as \\uXXXX)": "ã" * (MAX_BODY_BYTES // 2),
                    "emoji (4 bytes, sent as surrogate pair)": "\U0001F600" * (MAX_BODY_BYTES // 4),
                    "control chars (worst-case escaping)": "x" + "\x01" * (MAX_BODY_BYTES - 1)}
        for label, body in accepted.items():
            with self.subTest(label):
                self.assertEqual(len(body.encode()), MAX_BODY_BYTES)
                self.assertLessEqual(len(json.dumps({"room": "one", "sender": "alice", "recipient": "bob", "body": body})), MAX_REQUEST_BYTES)
                self.assertIn("seq", alice.send("bob", body))
        for label, body in {"ascii": "a" * (MAX_BODY_BYTES + 1), "accented": "ã" * (MAX_BODY_BYTES // 2 + 1)}.items():
            with self.subTest("over " + label), self.assertRaisesRegex(RuntimeError, "HTTP 413"):
                alice.send("bob", body)
        self.assertEqual(len(body_text("ã" * 10)), 20)
        received = self.client("bob").inbox()["messages"]
        self.assertEqual(received[1]["body"], accepted["accented (2 bytes, sent as \\uXXXX)"])

class SlowClientTests(BrokerFixture):
    """A2: a dripping or idle unauthenticated connection must not block others."""
    server_options = {"deadline": 2, "max_connections": 3}

    def open_raw(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(self.sock)
        self.addCleanup(s.close)
        return s

    def wait_closed(self, s, limit):
        """First data the server sends: b"" means it closed without answering."""
        s.settimeout(limit)
        try:
            return s.recv(4096)
        except ConnectionResetError:
            return b""

    def test_slow_drip_does_not_block_and_is_dropped(self):
        slow = self.open_raw()
        started = time.monotonic()
        slow.sendall(b"POST /agents HTTP/1.1\r\n")
        stop = threading.Event()
        def drip():
            while not stop.is_set():
                try:
                    slow.sendall(b"X-Drip: 1\r\n")
                except OSError:
                    return
                time.sleep(0.2)
        dripper = threading.Thread(target=drip, daemon=True)
        dripper.start()
        self.addCleanup(stop.set)
        time.sleep(0.3)
        t0 = time.monotonic()
        status, _, _ = self.post("/agents", "alice", {"room": "one"})
        self.assertEqual(status, 200)
        self.assertLess(time.monotonic() - t0, 1.5, "legitimate request was blocked")
        self.assertEqual(self.wait_closed(slow, 6), b"", "server answered a request that never finished")
        elapsed = time.monotonic() - started
        self.assertGreaterEqual(elapsed, 1.5)
        self.assertLess(elapsed, 4.5, "drip connection outlived the request deadline")

    def test_partial_body_is_cut_by_deadline(self):
        slow = self.open_raw()
        started = time.monotonic()
        slow.sendall(("POST /agents HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Length: 100\r\n\r\n{\"room\"" % self.tokens["alice"]).encode())
        self.assertEqual(self.post("/agents", "bob", {"room": "one"})[0], 200)
        self.assertEqual(self.wait_closed(slow, 6), b"")
        self.assertLess(time.monotonic() - started, 4.5)

    def test_connection_cap_returns_busy_then_recovers(self):
        idle = [self.open_raw() for _ in range(3)]
        time.sleep(0.3)
        status, payload, _ = self.post("/agents", "alice", {"room": "one"})
        self.assertEqual((status, payload), (503, {"error": "Broker busy"}))
        for s in idle:
            self.assertEqual(self.wait_closed(s, 6), b"")
        time.sleep(0.2)
        self.assertEqual(self.post("/agents", "alice", {"room": "one"})[0], 200)

class RoomQuotaTests(BrokerFixture):
    store_options = {"max_room_messages": 3}
    def test_room_message_cap(self):
        for i in range(3):
            self.assertEqual(self.send("alice", "bob", "m%d" % i)[0], 200)
        status, payload, _ = self.send("alice", "bob", "one too many")
        self.assertEqual((status, payload), (507, {"error": "Storage quota exceeded"}))
        self.assertEqual(len(self.post("/inbox", "bob", {"room": "one", "agent": "bob"})[1]), 3)
        self.assertEqual(self.post("/send", "charlie", {"room": "two", "sender": "charlie", "recipient": "all", "body": "other room"})[0], 200)

class DatabaseQuotaTests(BrokerFixture):
    def setUp(self):
        super().setUp()
        self.stop()
        self.store_options = {"max_db_bytes": self.db.stat().st_size + 45_000}
        self.start()
    def test_db_size_cap(self):
        self.assertEqual(self.send("alice", "bob", "a" * 30_000)[0], 200)
        status, payload, _ = self.send("alice", "bob", "b" * 30_000)
        self.assertEqual((status, payload), (507, {"error": "Storage quota exceeded"}))
        self.assertEqual(self.send("alice", "bob", "small")[0], 200)

class RateLimitTests(BrokerFixture):
    api_options = {"send_rate": 2, "send_window": 60}
    def test_send_rate_per_agent(self):
        self.assertEqual(self.send("alice", "bob", "1")[0], 200)
        self.assertEqual(self.send("alice", "bob", "2")[0], 200)
        status, payload, headers = self.send("alice", "bob", "3")
        self.assertEqual((status, payload), (429, {"error": "Rate limit exceeded"}))
        self.assertTrue(1 <= int(headers["Retry-After"]) <= 60)
        self.assertEqual(self.send("bob", "alice", "unaffected")[0], 200)
        self.assertEqual(self.post("/inbox", "bob", {"room": "one", "agent": "bob"})[0], 200)

class RegisterThrottleTests(BrokerFixture):
    def test_register_is_throttled_per_identity(self):
        statuses = [self.post("/register", "alice", {"room": "one", "agent": "alice", "capabilities": []})[0]
                    for _ in range(10)]
        self.assertEqual(statuses[:9], [200] * 9)  # setUp already registered once
        self.assertEqual(statuses[9], 429)
        self.assertEqual(self.post("/register", "bob", {"room": "one", "agent": "bob", "capabilities": []})[0], 200)

class LimitUnitTests(unittest.TestCase):
    def test_rate_limiter_window(self):
        now = [100.0]
        limiter = RateLimiter(2, 10, clock=lambda: now[0])
        limiter.check("a"); limiter.check("a"); limiter.check("b")
        with self.assertRaises(RateLimited) as ctx:
            limiter.check("a")
        self.assertEqual(ctx.exception.retry_after, 10)
        now[0] += 10
        limiter.check("a")

    def test_settings_from_env(self):
        defaults = settings_from_env({})
        self.assertEqual(defaults["socket_mode"], 0o600)
        self.assertEqual(defaults["max_connections"], 8)
        cfg = settings_from_env({"OC_MAX_DB_BYTES": "1048576", "OC_SEND_RATE": "5", "OC_SOCKET_MODE": "0660"})
        self.assertEqual((cfg["max_db_bytes"], cfg["send_rate"], cfg["socket_mode"]), (1048576, 5, 0o660))
        for bad in ({"OC_MAX_CONNECTIONS": "0"}, {"OC_SEND_RATE": "ten"}, {"OC_SOCKET_MODE": "0666"}, {"OC_REQUEST_DEADLINE": "-1"}):
            with self.subTest(bad), self.assertRaises(SystemExit):
                settings_from_env(bad)

def _extra_group(primary_gid, root):
    """A named group other than the primary one that the (test) user can chown to."""
    import grp
    candidates = [g.gr_gid for g in grp.getgrall()] if root else os.getgroups()
    for gid in candidates:
        if gid not in (0, primary_gid):
            try:
                return grp.getgrgid(gid).gr_name, gid
            except KeyError:
                pass
    return None

@posix_only
class SecurityAdminTests(unittest.TestCase):
    """deploy/security-admin.py refuses root. As root (e.g. a sandbox) it is run as an
    unprivileged user via setpriv (OC_TEST_USER, default 'nobody'); otherwise directly."""
    def setUp(self):
        import pwd
        self.tmp = Path(tempfile.mkdtemp(prefix="oc-admin-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = self.tmp/"home"
        self.home.mkdir(mode=0o700)
        self.script = self.home/"security-admin.py"
        shutil.copy(ROOT/"deploy/security-admin.py", self.script)
        self.root = os.geteuid() == 0
        if self.root:
            setpriv = shutil.which("setpriv")
            try:
                pw = pwd.getpwnam(os.environ.get("OC_TEST_USER", "nobody"))
            except KeyError:
                pw = None
            if not setpriv or pw is None or pw.pw_uid == 0:
                self.skipTest("running as root without setpriv or an unprivileged OC_TEST_USER")
            self.uid, self.gid = pw.pw_uid, pw.pw_gid
            self.extra = _extra_group(self.gid, True)
            groups = "--groups=%d" % self.extra[1] if self.extra else "--clear-groups"
            self.prefix = [setpriv, "--reuid=%d" % self.uid, "--regid=%d" % self.gid, groups]
            os.chown(self.tmp, self.uid, self.gid)
            os.chown(self.home, self.uid, self.gid)
            os.chown(self.script, self.uid, self.gid)
        else:
            self.uid, self.gid = os.getuid(), os.getgid()
            self.extra = _extra_group(self.gid, False)
            self.prefix = []
        self.python = None
        for py in (sys.executable, getattr(sys, "_base_executable", None), shutil.which("python3")):
            probe = py and subprocess.run(self.prefix + [py, "-c", "pass"], capture_output=True)
            if probe and probe.returncode == 0 and not probe.stderr:
                self.python = py
                break
        if not self.python:
            self.skipTest("no Python interpreter usable by the unprivileged test user")
        self.vault = self.home/".openconsensus-vault"

    def admin(self, *args, prefix=None):
        env = {"HOME": str(self.home), "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C.UTF-8"}
        return subprocess.run((self.prefix if prefix is None else prefix) + [self.python, str(self.script), *args],
                              capture_output=True, text=True, env=env, timeout=30)

    def mode(self, rel):
        st = (self.vault/rel).lstat() if rel else self.vault.lstat()
        return stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid

    def registry(self, part="tokens"):
        data = json.loads((self.vault/"secrets/agents.json").read_text())
        self.assertEqual(data["version"], 2)
        return data[part]

    def test_refuses_root(self):
        if not self.root:
            self.skipTest("not running as root here; root refusal cannot be exercised")
        result = self.admin("init", prefix=[])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Dedicated non-root account required", result.stderr)
        self.assertFalse(self.vault.exists())

    def test_init_issue_rotate_revoke(self):
        self.assertEqual(self.admin("issue", "--room", "demo", "--agent", "claude").returncode, 1)  # before init
        result = self.admin("init")
        self.assertEqual(result.returncode, 0, result.stderr)
        for rel in ("", "secrets", "state", "channel"):
            self.assertEqual(self.mode(rel)[:2], (0o700, self.uid), rel)
        for rel in ("secrets/data.key", "secrets/agents.json"):
            self.assertEqual(self.mode(rel)[:2], (0o600, self.uid), rel)
        self.assertEqual(len((self.vault/"secrets/data.key").read_bytes()), 32)
        key = (self.vault/"secrets/data.key").read_bytes()
        self.assertEqual(self.admin("init").returncode, 0)
        self.assertEqual((self.vault/"secrets/data.key").read_bytes(), key, "init must not replace the key")

        def issue(agent):
            r = self.admin("issue", "--room", "demo", "--agent", agent)
            self.assertEqual(r.returncode, 0, r.stderr)
            token = r.stdout.strip().splitlines()[-1]
            self.assertRegex(token, r"^[0-9a-f]{64}$")
            return token
        api = ScopedAPI(None, self.vault/"secrets/agents.json")
        first = issue("claude")
        codex = issue("codex")
        self.assertEqual(api.identity("Bearer " + first), ("demo", "claude"))
        second = issue("claude")
        self.assertEqual(api.identity("Bearer " + second), ("demo", "claude"))
        with self.assertRaises(Denied):
            api.identity("Bearer " + first)
        self.assertEqual(sorted(i["agent"] for i in self.registry().values()), ["claude", "codex"])
        self.assertEqual(self.mode("secrets/agents.json")[:2], (0o600, self.uid))
        r = self.admin("revoke", "--room", "demo", "--agent", "claude")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "Revoked"))
        with self.assertRaises(Denied):
            api.identity("Bearer " + second)
        self.assertEqual(api.identity("Bearer " + codex), ("demo", "codex"))
        for bad in (("--room", "demo", "--agent", "all"), ("--room", "../x", "--agent", "a"), ("--room", "demo")):
            with self.subTest(bad):
                self.assertNotEqual(self.admin("issue", *bad).returncode, 0)
        self.assertEqual([(i["room"], i["agent"]) for i in self.registry().values()], [("demo", "codex")])
        self.assertEqual([(i["room"], i["agent"]) for i in self.registry("revoked").values()], [("demo", "claude")])

    def test_loosened_permissions_are_refused(self):
        self.assertEqual(self.admin("init").returncode, 0)
        os.chmod(self.vault/"channel", 0o755)
        r = self.admin("issue", "--room", "demo", "--agent", "claude")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Unexpected vault permissions", r.stderr)
        os.chmod(self.vault/"secrets", 0o755)
        self.assertEqual(self.admin("init").returncode, 0)
        self.assertEqual(self.mode("secrets")[0], 0o700)
        self.assertEqual(self.mode("channel")[0], 0o700)

    def test_tunnel_group_layout(self):
        if not self.extra:
            self.skipTest("test user has no supplementary group to use as tunnel group")
        import grp
        name, gid = self.extra
        r = self.admin("init", "--tunnel-group", name)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.mode(""), (0o710, self.uid, gid))
        self.assertEqual(self.mode("channel"), (0o2750, self.uid, gid))
        self.assertEqual(self.mode("secrets")[:2], (0o700, self.uid))
        self.assertEqual(self.mode("state")[:2], (0o700, self.uid))
        r = self.admin("issue", "--room", "demo", "--agent", "claude")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.mode("channel")[0], 0o2750, "issue must not reset the opt-in")
        self.assertNotEqual(self.admin("issue", "--room", "demo", "--agent", "x", "--tunnel-group", name).returncode, 0)
        self.assertIn("Unknown tunnel group", self.admin("init", "--tunnel-group", "no-such-group-oc").stderr)
        self.assertIn("primary group", self.admin("init", "--tunnel-group", grp.getgrgid(self.gid).gr_name).stderr)
        self.assertEqual(self.admin("init").returncode, 0)
        self.assertEqual(self.mode("")[0], 0o700)
        self.assertEqual(self.mode("channel")[0], 0o700)

@posix_only
class VerifyIsolationPermissionTests(unittest.TestCase):
    """Only the vault-permission part of deploy/verify-isolation.py (the rest needs Podman)."""
    def setUp(self):
        spec = importlib.util.spec_from_file_location("verify_isolation", ROOT/"deploy/verify-isolation.py")
        self.verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.verify)
        self.base = Path(tempfile.mkdtemp(prefix="oc-v-"))
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        for d in ("secrets", "state", "channel"):
            (self.base/d).mkdir(mode=0o700)
        for f in ("secrets/data.key", "secrets/agents.json"):
            (self.base/f).write_bytes(b"x")
            os.chmod(self.base/f, 0o600)
        os.chmod(self.base, 0o700)
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(self.listener.close)
        self.listener.bind(str(self.base/"channel/broker.sock"))
        os.chmod(self.base/"channel/broker.sock", 0o600)

    def check(self, group=""):
        env = dict(os.environ, OC_TUNNEL_GROUP=group)
        with unittest.mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(io.StringIO()):
            self.verify.check_vault_permissions(self.base)

    def test_owner_only(self):
        self.check()
        os.chmod(self.base/"channel/broker.sock", 0o660)
        with self.assertRaises(SystemExit):
            self.check()

    def test_tunnel_group(self):
        extra = _extra_group(os.getgid(), os.geteuid() == 0)
        if not extra:
            self.skipTest("no supplementary group available")
        name, gid = extra
        with self.assertRaises(SystemExit):
            self.check(name)  # still owner-only
        for path, mode in ((self.base, 0o710), (self.base/"channel", 0o2750), (self.base/"channel/broker.sock", 0o660)):
            os.chown(path, -1, gid)
            os.chmod(path, mode)
        self.check(name)
        os.chmod(self.base/"state", 0o750)
        with self.assertRaises(SystemExit):
            self.check(name)

if __name__ == "__main__":
    unittest.main()
