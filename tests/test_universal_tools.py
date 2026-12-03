import unittest
from universal_tools.catalog import PolicyDenied, discover, plan


class ToolPolicyTests(unittest.TestCase):
    def setUp(self):
        self.grants = {("demo", "alice"): {"demo.text.stats", "demo.text.transform"},
                       ("demo", "bob"): {"demo.text.stats"}}

    def test_discovery_scoped_to_room_and_agent(self):
        self.assertEqual([t["id"] for t in discover("demo", "bob", self.grants)],
                         ["demo.text.stats"])
        self.assertEqual(discover("other", "alice", self.grants), [])

    def test_preview_never_executes(self):
        result = plan("demo", "alice", "demo.text.stats", {"text": "Olá"}, self.grants)
        self.assertEqual(result["status"], "validated_preview")
        self.assertIs(result["executed"], False)

    def test_default_deny(self):
        for room, agent, tool in [("other", "alice", "demo.text.stats"),
                                   ("demo", "unknown", "demo.text.stats"),
                                   ("demo", "alice", "shell.exec"),
                                   ("demo", "all", "demo.text.stats")]:
            with self.subTest(room=room, agent=agent, tool=tool):
                with self.assertRaises(PolicyDenied):
                    plan(room, agent, tool, {"text": "test"}, self.grants)

    def test_no_extra_fields_or_wrong_types(self):
        for args in [{"text": "x", "command": "anything"}, {"text": 1},
                     {"text": "x", "approved": True}, {}, []]:
            with self.subTest(args=args):
                with self.assertRaises(PolicyDenied):
                    plan("demo", "alice", "demo.text.stats", args, self.grants)

    def test_utf8_limit_and_invalid_text(self):
        for value in ["é" * 2049, "\x00", "\ud800"]:
            with self.assertRaises(PolicyDenied):
                plan("demo", "alice", "demo.text.stats", {"text": value}, self.grants)

    def test_mutation_requires_approval_and_never_executes(self):
        args = {"artifact": "artifact:sha256:" + "a"*64, "operation": "upper"}
        result = plan("demo", "alice", "demo.text.transform", args, self.grants)
        self.assertEqual(result["status"], "approval_required")
        self.assertIs(result["executed"], False)
        with self.assertRaises(PolicyDenied):
            plan("demo", "bob", "demo.text.transform", args, self.grants)

    def test_artifact_is_not_a_filesystem_path(self):
        for value in ["/etc/passwd", "../outside", "artifact:sha256:" + "x"*64]:
            with self.assertRaises(PolicyDenied):
                plan("demo", "alice", "demo.text.transform",
                     {"artifact": value, "operation": "upper"}, self.grants)

    def test_operation_must_match_enum(self):
        with self.assertRaises(PolicyDenied):
            plan("demo", "alice", "demo.text.transform",
                 {"artifact": "artifact:sha256:" + "a"*64, "operation": "--help"}, self.grants)


if __name__ == "__main__":
    unittest.main()
