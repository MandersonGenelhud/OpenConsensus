import tempfile
import unittest
from pathlib import Path
from openconsensus import RoomStore, panel

class CoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = RoomStore(Path(self.temp.name)/"rooms.db")
        for a in ("alpha","beta","gamma"):
            self.store.register("room",a,["review"])
    def test_direct_and_broadcast(self):
        seq = self.store.send("room","alpha","beta","Hello")["seq"]
        self.store.send("room","beta","all","Reply")
        self.assertEqual(len(self.store.inbox("room","alpha")),1)
        self.assertEqual(self.store.inbox("room","beta")[0]["body"],"Hello")
        self.assertEqual(len(self.store.inbox("room","gamma")),1)
        self.assertEqual(self.store.inbox("room","beta",seq),[])
    def test_room_separation(self):
        self.store.register("other","beta",[])
        self.store.send("room","alpha","beta","Private to room")
        self.assertEqual(self.store.inbox("other","beta"),[])
    def test_unknown_recipient(self):
        with self.assertRaises(ValueError):
            self.store.send("room","alpha","unknown","Hello")
    def test_rounds_and_filter(self):
        agents = [{"id":"a","type":"demo","capabilities":["review"]},{"id":"b","type":"demo","capabilities":["code"]}]
        report = panel("Test",agents,2,"review")
        self.assertEqual(len(report["rounds"]),2)
        self.assertEqual(report["simulated_agents"],["a"])
        self.assertEqual(report["status"],"human_review_required")
    def test_failure_is_reported(self):
        report = panel("Test",[{"id":"a","type":"unknown"}],1)
        self.assertEqual(report["rounds"][0]["replies"][0]["status"],"error")
    def test_round_limit(self):
        with self.assertRaises(ValueError):
            panel("Test",[{"id":"a","type":"demo"}],6)

if __name__ == "__main__":
    unittest.main()
