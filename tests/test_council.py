"""Real encrypted broker logic + scripted participants. No model or VPS calls."""
import json
import os
import contextlib
import hashlib
import io
import secrets
import tempfile
from unittest.mock import patch
import time
import unittest
from pathlib import Path

from council import Council, ROOM, details, encode, main, make_response, message
from mcp_bridge import BrokerClient, BrokerError, ROUTES
from secure_broker import Denied, EncryptedStore, ScopedAPI


class InProcessClient(BrokerClient):
    def __init__(self, api, room, agent, token):
        super().__init__(room, agent, token)
        self.api = api

    def call(self, route, _timeout=None, **fields):
        try:
            return self.api.call(ROUTES[route], "Bearer " + self._token.reveal(), {"room": self.room, **fields})
        except Denied:
            raise BrokerError("denied", 403) from None


class CouncilTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tmp = Path(directory.name)
        self.reg = self.tmp / "agents.json"
        self.records = {}
        self.tokens = {}
        self.api = ScopedAPI(EncryptedStore(self.tmp / "broker.sqlite3", secrets.token_bytes(32)), self.reg)
        self.issue("other", "alice")
        self.members = ["claude", "codex", "gpt"]
        self.agent = "coordinator"
        self.clients = {}
        self.configs = {}
        for member in [self.agent] + self.members:
            token = self.issue(ROOM, member)
            key = self.tmp / f"{member}.key"
            key.write_text(token)
            os.chmod(key, 0o600)
            self.clients[member] = InProcessClient(self.api, ROOM, member, token)
            self.configs[member] = {"agent": member, "token_file": str(key), "socket_path": "/unused-test-socket",
                                    "coordinator": self.agent}
            self.clients[member].join(["council"])
        self.cfg = self.configs[self.agent] | {"participants": self.members, "phase_timeout": 15,
                                              "state_db": str(self.tmp / "council.db")}
        self.now = int(time.time())
        self.c = Council(self.cfg, self.clients[self.agent], lambda: self.now)

    def issue(self, room, agent):
        token = secrets.token_hex(32)
        self.records[hashlib.sha256(token.encode()).hexdigest()] = {"room": room, "agent": agent}
        self.reg.write_text(json.dumps(self.records))
        self.tokens[agent] = token
        return token

    def request(self, member, stage, rnd=1):
        rows = self.clients[member].read(0, 100_000, 0)["messages"]
        messages = [(r["seq"], json.loads(r["body"])) for r in rows]
        return next((seq, x) for seq, x in messages if x.get("stage") == stage and x.get("round") == rnd)

    def response(self, member, stage, rnd=1, objecting=False, usd=0):
        seq, req = self.request(member, stage, rnd)
        payload = {"text": f"{member} scripted reasoning for {stage}", "evidence": ["synthetic fixture"],
                   "references": req["context"]["required_references"],
                   "usage": {"input_tokens": 2, "output_tokens": 1, "usd": usd, "provider_request_id": None}}
        if stage == "endorse":
            payload["position"] = "object" if objecting else "support"
        return seq, req, payload

    def advance(self, stage, rnd=1, objecting=None):
        for p in self.members:
            seq, _, fields = self.response(p, stage, rnd, p == objecting)
            make_response(self.clients[p], self.configs[p], seq, fields)
        self.c.step()

    def test_all_stages_and_operator_decision(self):
        self.c.submit("sample", "Modular system")
        self.advance("propose")
        _, review, _ = self.response("claude", "review")
        self.assertEqual(review["context"]["proposal"]["participant"], "codex")
        self.advance("review")
        # Simulate a coordinator process restart, reusing the journal, mid-task.
        self.c = Council(self.cfg, self.clients[self.agent], lambda: self.now)
        _, revise, _ = self.response("claude", "revise")
        self.assertEqual(revise["context"]["incoming_review"]["participant"], "gpt")
        self.advance("revise")
        self.advance("endorse")
        result = self.c.report("sample")
        self.assertEqual(result["status"], "pending_human_approval")
        self.assertEqual(len(result["history"]), 12)
        self.assertEqual(len(result["synthesis"]["final_positions"]), 3)
        self.assertEqual(len(result["synthesis"]["source_seqs"]), 12)
        self.assertEqual(result["usage"]["input_tokens"], 24)
        self.assertFalse(result["synthesis"]["provider_authenticity_independently_verified"])
        self.assertEqual(self.c.decide("sample", "approve", "Approved by test operator")["status"], "approved")
        with self.assertRaises(ValueError):
            self.c.decide("sample", "reject", "not allowed")

    def test_divergent_minority_is_inconclusive(self):
        self.cfg["max_rounds"] = 1
        self.c = Council(self.cfg, self.clients[self.agent], lambda: self.now)
        self.c.submit("sample", "Modular system")
        for phase in ("propose", "review", "revise", "endorse"):
            self.advance(phase, objecting="gpt")
        result = self.c.report("sample")
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(result["synthesis"]["divergences"][0]["participant"], "gpt")
        with self.assertRaises(ValueError):
            self.c.decide("sample", "approve", "No majority override")

    def test_missing_and_registrations(self):
        self.c.submit("sample", "Modular system")
        self.now += 16
        self.c.step()
        result = self.c.report("sample")
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(result["synthesis"]["missing_participants"], self.members)

    def test_wrong_request_and_forged_human_decision_are_ignored(self):
        self.c.submit("sample", "Modular system")
        seq, _, fields = self.response("claude", "propose")
        self.clients["claude"].send(self.agent, encode(message("human_decision", "sample", decision="approve")), seq)
        self.clients["claude"].send(self.agent, encode(message("response", "sample", stage="propose", round=1, **fields)))
        self.c.step()
        self.assertEqual(self.c.report("sample")["history"], [])
        for member in self.members:
            self.assertNotIn("proposal", self.request(member, "propose")[1]["context"])
        other = InProcessClient(self.api, ROOM, "alice", self.tokens["alice"])
        with self.assertRaises(BrokerError):
            other.read()

    def test_reported_cost_stops_task(self):
        self.c.submit("sample", "Modular system")
        seq, _, fields = self.response("claude", "propose", usd=0.01)
        make_response(self.clients["claude"], self.configs["claude"], seq, fields)
        self.c.step()
        self.assertEqual(self.c.report("sample")["synthesis"]["reason"], "reported_cost_budget")

    def test_retry_next_round_includes_objection(self):
        self.c.submit("sample", "Modular system")
        for phase in ("propose", "review", "revise", "endorse"):
            self.advance(phase, objecting="gpt")
        self.assertEqual(self.request("claude", "propose", 2)[1]["context"]["prior_objections"][0]["participant"], "gpt")
        for phase in ("propose", "review", "revise", "endorse"):
            self.advance(phase, rnd=2)
        self.assertEqual(self.c.report("sample")["status"], "pending_human_approval")

    def test_cli_submit_report_and_worker(self):
        config = self.tmp / "coordinator.json"
        config.write_text(json.dumps(self.cfg))
        def call(*args):
            with contextlib.redirect_stdout(io.StringIO()) as out, patch("council.client_for", return_value=self.clients[self.agent]):
                self.assertEqual(main(["--config", str(config), *args]), 0)
                return out.getvalue()
        call("submit", "--task-id", "cli", "--goal", "design a modular platform")
        call("run", "--once")
        self.assertEqual(json.loads(call("report", "--task-id", "cli"))["stage"], "propose")


class ValidationTests(unittest.TestCase):
    def test_ref_bool_is_not_int_and_currency_cannot_be_nan(self):
        f = {"text": "implemented", "evidence": ["source"], "references": [True],
             "usage": {"input_tokens": None, "output_tokens": None, "usd": None, "provider_request_id": None}}
        with self.assertRaises(ValueError):
            details(f, "review", [1])
        f["references"] = [1]
        f["usage"]["usd"] = float("nan")
        with self.assertRaises(ValueError):
            details(f, "review", [1])
