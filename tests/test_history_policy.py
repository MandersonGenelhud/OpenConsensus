"""History visibility, revocation and retention policy of the secure broker."""
import contextlib
import hashlib
import importlib.util
import json
import secrets
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from secure_broker import Denied, EncryptedStore, Retention, ScopedAPI, settings_from_env

ROOT = Path(__file__).resolve().parents[1]

def load_admin():
    spec = importlib.util.spec_from_file_location("security_admin", ROOT/"deploy/security-admin.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

class PolicyFixture(unittest.TestCase):
    def setUp(self):
        self.admin = load_admin()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.db = self.dir/"secure.sqlite3"
        self.reg = self.dir/"agents.json"
        self.reg.write_text("{}")
        self.key = secrets.token_bytes(32)
        self.store = EncryptedStore(self.db, self.key)
        self.api = ScopedAPI(self.store, self.reg)
        self.tokens = {}
        for agent in ("alice", "bob"):
            self.issue(agent)
            self.call(agent, "/register", agent=agent, capabilities=[])

    def issue(self, agent, **options):
        token, epoch, _ = self.admin.issue(self.reg, "one", agent, **options)
        self.tokens[agent] = token
        return epoch

    def call(self, who, route, **fields):
        return self.api.call(route, "Bearer " + self.tokens[who], {"room": "one", **fields})

    def send(self, sender, recipient, body):
        return self.call(sender, "/send", sender=sender, recipient=recipient, body=body)["seq"]

    def bodies(self, agent, after=0):
        return [m["body"] for m in self.call(agent, "/inbox", agent=agent, after=after)]

class HistoryVisibilityTests(PolicyFixture):
    def test_new_agent_sees_only_messages_after_first_registration(self):
        self.send("alice", "all", "before-broadcast")
        self.send("alice", "bob", "before-direct")
        self.issue("dave")
        self.call("dave", "/register", agent="dave", capabilities=[])
        self.assertEqual(self.bodies("dave"), [])
        self.send("alice", "all", "after-broadcast")
        self.send("bob", "dave", "after-direct")
        self.assertEqual(self.bodies("dave"), ["after-broadcast", "after-direct"])
        # Members registered earlier still see everything addressed to them.
        self.assertEqual(self.bodies("bob"), ["before-broadcast", "before-direct", "after-broadcast"])

    def test_re_registration_never_moves_visibility(self):
        self.issue("dave")
        self.call("dave", "/register", agent="dave", capabilities=[])
        self.send("alice", "all", "m1")
        self.call("dave", "/register", agent="dave", capabilities=["review"])
        self.send("alice", "all", "m2")
        self.assertEqual(self.bodies("dave"), ["m1", "m2"])

    def test_rotation_keeps_history_unless_reset(self):
        self.send("alice", "bob", "old")
        old = self.tokens["bob"]
        self.assertEqual(self.issue("bob"), 0)
        with self.assertRaises(Denied):
            self.api.call("/agents", "Bearer " + old, {"room": "one"})
        self.assertEqual(self.bodies("bob"), ["old"], "plain rotation keeps history access")
        self.assertEqual(self.issue("bob", reset_history=True), 1)
        self.assertEqual(self.bodies("bob"), [], "reset applies on the next request")
        self.send("alice", "bob", "new")
        self.assertEqual(self.bodies("bob"), ["new"])
        self.assertEqual(self.issue("bob"), 1, "later rotations keep the epoch")
        self.assertEqual(self.bodies("bob"), ["new"])

    def test_cursor_below_floor_is_raised(self):
        self.send("alice", "all", "a")
        self.issue("dave")
        self.call("dave", "/register", agent="dave", capabilities=[])
        floor = self.store.visible_from("one", "dave")
        self.assertGreater(floor, 0)
        self.assertEqual(self.bodies("dave", after=0), [])

    def test_existing_databases_keep_full_history_for_existing_agents(self):
        self.send("alice", "bob", "pre-upgrade")
        with contextlib.closing(sqlite3.connect(self.db)) as c, c:
            c.execute("DROP TABLE agent_state")  # as created by the previous release
        store = EncryptedStore(self.db, self.key)
        self.assertEqual(store.visible_from("one", "bob"), 0)
        self.assertEqual([m["body"] for m in store.inbox("one", "bob")], ["pre-upgrade"])

class RevocationTests(PolicyFixture):
    def test_revoked_agent_is_hidden_unreachable_and_denied(self):
        self.send("alice", "bob", "for bob")
        bob = self.tokens["bob"]
        self.admin.revoke(self.reg, "one", "bob")
        with self.assertRaises(Denied):
            self.api.call("/agents", "Bearer " + bob, {"room": "one"})
        self.assertEqual([a["id"] for a in self.call("alice", "/agents")], ["alice"])
        with self.assertRaisesRegex(ValueError, "revoked"):
            self.send("alice", "bob", "after revoke")
        self.send("alice", "all", "broadcast still fine")
        data = json.loads(self.reg.read_text())
        self.assertEqual(list(data["revoked"]), ["one/bob"])
        self.assertFalse([t for t in data["tokens"].values() if t["agent"] == "bob"])

    def test_revocation_mark_denies_even_a_listed_token(self):
        # Crash safety: a revoked identity is refused even if a token survived.
        data = json.loads(self.reg.read_text())
        data["revoked"] = {"one/bob": {"room": "one", "agent": "bob"}}
        self.reg.write_text(json.dumps(data))
        with self.assertRaises(Denied):
            self.call("bob", "/agents")

    def test_reissue_after_revoke_resets_history_by_default(self):
        self.send("alice", "bob", "before")
        self.admin.revoke(self.reg, "one", "bob")
        self.assertEqual(self.issue("bob"), 1)
        self.assertEqual(self.bodies("bob"), [])
        self.assertEqual([a["id"] for a in self.call("alice", "/agents")], ["alice", "bob"])
        self.admin.revoke(self.reg, "one", "bob")
        self.assertEqual(self.issue("bob", keep_history=True), 1)
        self.send("alice", "bob", "after")
        self.assertEqual(self.bodies("bob"), ["after"], "keep_history keeps the current floor")

    def test_v1_flat_registry_still_accepted(self):
        token = secrets.token_hex(32)
        self.reg.write_text(json.dumps({hashlib.sha256(token.encode()).hexdigest(): {"room": "one", "agent": "alice"}}))
        self.assertEqual(self.api.identity("Bearer " + token), ("one", "alice"))
        for bad in ({"version": 2, "tokens": []}, {"version": 2, "tokens": {}, "revoked": {"x": {"room": "../a", "agent": "b"}}}):
            self.reg.write_text(json.dumps(bad))
            with self.assertRaises(ValueError):
                self.api.identity("Bearer " + token)

class RetentionTests(PolicyFixture):
    def age(self, seq, seconds):
        with contextlib.closing(sqlite3.connect(self.db)) as c, c:
            c.execute("UPDATE messages SET created=created-? WHERE seq=?", (seconds, seq))

    def test_purge_older_than_and_room_filter(self):
        old = self.send("alice", "bob", "old")
        new = self.send("alice", "bob", "new")
        self.age(old, 10 * 86400)
        self.assertEqual(self.store.purge_older_than(time.time() - 5 * 86400, room="other"), 0)
        self.assertEqual(self.store.purge_older_than(time.time() - 5 * 86400), 1)
        rows = self.call("bob", "/inbox", agent="bob")
        self.assertEqual([(m["seq"], m["body"]) for m in rows], [(new, "new")])
        self.assertGreater(self.send("alice", "bob", "next"), new, "sequence numbers are never reused")

    def test_retention_worker_and_freed_space_counts_again(self):
        store = EncryptedStore(self.db, self.key, max_db_bytes=self.db.stat().st_size + 300_000)
        api = ScopedAPI(store, self.reg)
        call = lambda body: api.call("/send", "Bearer " + self.tokens["alice"],
                                     {"room": "one", "sender": "alice", "recipient": "bob", "body": body})
        seqs = []
        with self.assertRaises(Exception) as ctx:
            for i in range(20):
                seqs.append(call("x" * 60_000)["seq"])
        self.assertEqual(type(ctx.exception).__name__, "QuotaExceeded")
        for seq in seqs:
            self.age(seq, 40 * 86400)
        purged = []
        worker = Retention(store, 30, 3600, on_purge=lambda n, error=None: purged.append((n, error)))
        self.assertEqual(worker.run_once(), len(seqs))
        self.assertEqual(purged, [(len(seqs), None)])
        self.assertIn("seq", call("x" * 60_000), "freelist pages are reusable, so the quota frees up")
        worker.start()
        worker.stop()
        worker.join(5)
        self.assertFalse(worker.is_alive())

    def test_hard_page_ceiling_and_retention_above_a_lowered_cap(self):
        from secure_broker import QuotaExceeded
        store = EncryptedStore(self.db, self.key, max_db_bytes=self.db.stat().st_size + 200_000)
        with contextlib.closing(store.db()) as c:
            page_size = c.execute("PRAGMA page_size").fetchone()[0]
            self.assertEqual(c.execute("PRAGMA max_page_count").fetchone()[0], store.max_db_bytes // page_size)
            with self.assertRaises(sqlite3.OperationalError) as ctx, c:  # any statement hits the ceiling
                c.execute("CREATE TABLE filler(x BLOB)")
                for _ in range(100):
                    c.execute("INSERT INTO filler VALUES(?)", (b"x" * 50_000,))
            self.assertIn("full", str(ctx.exception))
        old = self.send("alice", "bob", "old " + "y" * 50_000)
        self.age(old, 40 * 86400)
        tiny = EncryptedStore.__new__(EncryptedStore)
        tiny.__dict__.update(store.__dict__, max_db_bytes=4096)  # cap lowered below the file size
        with self.assertRaises(QuotaExceeded):
            tiny.db()
        self.assertEqual(tiny.purge_older_than(time.time() - 30 * 86400), 1, "retention still works")

    def test_settings(self):
        self.assertEqual(settings_from_env({})["retention_days"], 0)
        cfg = settings_from_env({"OC_RETENTION_DAYS": "30", "OC_RETENTION_INTERVAL": "600"})
        self.assertEqual((cfg["retention_days"], cfg["retention_interval"]), (30, 600))
        for bad in ({"OC_RETENTION_DAYS": "-1"}, {"OC_RETENTION_DAYS": "x"}, {"OC_RETENTION_INTERVAL": "0"}):
            with self.subTest(bad), self.assertRaises(SystemExit):
                settings_from_env(bad)

if __name__ == "__main__":
    unittest.main()
