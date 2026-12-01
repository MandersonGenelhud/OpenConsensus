import concurrent.futures
import os
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from openconsensus import RoomStore, handler, panel
from mcp_bridge import BrokerClient

class TransportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)/"rooms.db"
        self.store = RoomStore(self.path)
        self.token = "test-only-token-01234567890123456789"
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.store, self.token))
        self.thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)
        self.port = self.http.server_port
        self.a = BrokerClient("team", "alpha", self.token, self.port)
        self.b = BrokerClient("team", "beta", self.token, self.port)
        self.a.join(["design"])
        self.b.join(["code"])

    def stop(self):
        self.http.shutdown()
        self.http.server_close()
        self.thread.join(timeout=3)

    def test_round_trip_and_persistence(self):
        self.a.send("beta", "Olá")
        received = self.b.inbox()
        self.assertEqual(received["messages"][0]["body"], "Olá")
        self.b.send("alpha", "Resposta")
        self.assertEqual(self.a.inbox()["messages"][0]["body"], "Resposta")
        self.assertEqual(self.b.inbox(received["next_cursor"])["messages"], [])
        self.assertEqual(RoomStore(self.path).inbox("team", "beta")[0]["body"], "Olá")

    def test_bad_token(self):
        bad = BrokerClient("team", "alpha", "x"*32, self.port)
        with self.assertRaisesRegex(RuntimeError, "401"):
            bad.agents()

    def test_parallel_sends_and_pagination(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda i: self.a.send("beta", str(i)), range(16)))
        first = self.b.inbox()
        second = self.b.inbox(first["next_cursor"])
        self.assertEqual(len(first["messages"]), 10)
        self.assertEqual(len(second["messages"]), 6)
        self.assertEqual(len({m["seq"] for m in first["messages"]+second["messages"]}), 16)

    def test_command_rounds_share_peer_replies(self):
        specs = [{"id":a,"type":"command","argv":[sys.executable,"-c", "import sys; s=sys.stdin.read(); print('peer-seen' if 'FIRST_PROPOSAL' in s else 'FIRST_PROPOSAL')"]} for a in ("a","b")]
        result = panel("test", specs, 2)
        self.assertTrue(all(x["text"] == "FIRST_PROPOSAL" for x in result["rounds"][0]["replies"]))
        self.assertTrue(all(x["text"] == "peer-seen" for x in result["rounds"][1]["replies"]))

if __name__ == "__main__":
    unittest.main()
