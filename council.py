"""Private, provider-neutral decision protocol; never runs commands or model calls."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
import stat
import re
import sqlite3
import sys
import time
import uuid
from pathlib import Path

from mcp_bridge import BrokerClient, BrokerError, TokenError, read_token_file

ROOM = "conselho-geral"
PROTOCOL = "oc.council/1"
STAGES = ("propose", "review", "revise", "endorse")
USAGE = {"input_tokens", "output_tokens", "usd", "provider_request_id"}


def encode(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", value) or value == "all":
        raise ValueError("Invalid identity or task id")
    return value


def integer(v, low, high):
    if type(v) is not int or not low <= v <= high:
        raise ValueError("Invalid numeric bound")
    return v


def string(v, limit):
    if not isinstance(v, str) or not v.strip() or len(v) > limit:
        raise ValueError("Invalid text")
    return v


def money(v):
    if type(v) not in (float, int) or not 0 <= v <= 1000:
        raise ValueError("Invalid USD value")
    return v


def details(fields, stage, references):
    required = {"text", "evidence", "usage", "references"} | ({"position"} if stage == "endorse" else set())
    if not isinstance(fields, dict) or set(fields) != required:
        raise ValueError("Unexpected contribution fields")
    if stage == "endorse" and fields["position"] not in ("support", "object"):
        raise ValueError("Invalid position")
    string(fields["text"], 2200)
    refs = fields["references"]
    if not isinstance(refs, list) or any(type(r) is not int or r < 1 for r in refs) or refs != references:
        raise ValueError("Contribution must cite all required broker sequence IDs")
    evidence = fields["evidence"]
    if not isinstance(evidence, list) or not 1 <= len(evidence) <= 5:
        raise ValueError("At least one evidence citation is required")
    for item in evidence:
        string(item, 300)
    usage = fields["usage"]
    if not isinstance(usage, dict) or set(usage) != USAGE:
        raise ValueError("Invalid usage fields (use null if unavailable)")
    for k in ("input_tokens", "output_tokens"):
        if usage[k] is not None:
            integer(usage[k], 0, 10_000_000)
    if usage["usd"] is not None:
        money(usage["usd"])
    if usage["provider_request_id"] is not None:
        string(usage["provider_request_id"], 200)
    return fields


def message(kind, task, **fields):
    return {"protocol": PROTOCOL, "kind": kind, "task_id": task, **fields}


def client_for(cfg):
    return BrokerClient(ROOM, name(cfg["agent"]), read_token_file(cfg["token_file"]),
                        port=cfg.get("broker_port", 8765), socket_path=cfg.get("socket_path"))


def private_database(path):
    """Require a private directory; never chmod an existing arbitrary path."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.parent.is_symlink():
        raise ValueError("Journal directory cannot be a symbolic link")
    if os.name == "posix":
        st = path.parent.stat()
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise ValueError("Journal directory must be owned by operator and mode 0700")
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        st = os.fstat(fd)
        if path.is_symlink() or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("Journal must be a regular private file")
        if os.name == "posix" and (st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077):
            raise ValueError("Journal must be owned by operator and mode 0600")
    finally:
        os.close(fd)


def client_id(*parts):
    return hashlib.sha256(encode(parts).encode()).hexdigest()


class Council:
    """Single SQLite journal with idempotent broker delivery, not a model runner."""
    def __init__(self, cfg, client, clock=time.time):
        self.cfg, self.client, self.clock = cfg, client, clock
        self.agent = name(cfg["agent"])
        self.members = [name(p) for p in cfg["participants"]]
        if not 2 <= len(self.members) <= 8 or len(set(self.members)) != len(self.members) or self.agent in self.members:
            raise ValueError("Require 2–8 distinct participant identities, excluding the coordinator")
        self.timeout = integer(cfg.get("phase_timeout", 900), 15, 86400)
        self.max_rounds = integer(cfg.get("max_rounds", 2), 1, 5)
        self.max_chars = integer(cfg.get("max_chars", 500_000), 1000, 5_000_000)
        self.max_tokens = integer(cfg.get("max_tokens", 20_000), 1, 10_000_000)
        self.max_usd = money(cfg.get("max_usd", 0))
        self.path = Path(cfg["state_db"]).expanduser()
        private_database(self.path)
        with self.transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS council_meta (key TEXT PRIMARY KEY,value TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS council_tasks (id TEXT PRIMARY KEY,state TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS council_outbox (id TEXT PRIMARY KEY,task TEXT NOT NULL,recipient TEXT NOT NULL,body TEXT NOT NULL,seq INTEGER)")
            scope = self._meta(db, "scope")
            if scope is not None and scope != [ROOM, self.agent]:
                raise ValueError("Journal belongs to a different room or coordinator")
            self._meta(db, "scope", [ROOM, self.agent])

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path, timeout=30)
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _meta(db, key, value=None):
        if value is not None:
            db.execute("INSERT OR REPLACE INTO council_meta VALUES (?,?)", (key, encode(value)))
        row = db.execute("SELECT value FROM council_meta WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def _save(db, task):
        db.execute("INSERT OR REPLACE INTO council_tasks VALUES (?,?)", (task["id"], encode(task)))

    @staticmethod
    def _task(db, task_id):
        row = db.execute("SELECT state FROM council_tasks WHERE id=?", (task_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def _queue(self, db, task, recipient, body, label):
        key = client_id(task["id"], recipient, label)
        db.execute("INSERT OR IGNORE INTO council_outbox (id,task,recipient,body) VALUES (?,?,?,?)",
                   (key, task["id"], recipient, encode(body)))
        return key

    def _flush(self):
        # Broker v2 deduplicates an already sent message after a local crash.
        while True:
            with self.transaction() as db:
                row = db.execute("SELECT id,recipient,body FROM council_outbox WHERE seq IS NULL ORDER BY rowid LIMIT 1").fetchone()
                if not row:
                    return
                key, recipient, body = row
                result = self.client.send(recipient, body, None, key)
                db.execute("UPDATE council_outbox SET seq=? WHERE id=?", (result["seq"], key))

    def _dispatch(self, db, task, stage, contexts):
        task["stage"] = stage
        task["deadline"] = int(self.clock()) + task["limits"]["phase_timeout"]
        task["requests"] = {}
        for member in task["members"]:
            context = contexts.get(member, {"required_references": []})
            body = message("request", task["id"], stage=stage, round=task["round"], goal=task["goal"],
                           context=context, deadline=task["deadline"], limits=task["limits"])
            payload = encode(body)
            task["usage"]["chars"] += len(payload)
            if len(payload.encode()) > 95_000 or task["usage"]["chars"] > task["limits"]["max_chars"]:
                db.execute("DELETE FROM council_outbox WHERE task=? AND seq IS NULL", (task["id"],))
                return self._finish(db, task, "character_budget")
            key = self._queue(db, task, member, body, [task["round"], stage])
            task["requests"][member] = {"id": key, "references": context["required_references"]}
        self._save(db, task)

    def submit(self, task_id, goal):
        name(task_id)
        string(goal, 2000)
        # Validate registration; a registered agent may still be offline.
        self.client.join(["council"])
        known = {a["id"] for a in self.client.agents()["agents"]}
        missing = set(self.members) - known
        if missing:
            raise ValueError("Participants not registered: " + ", ".join(sorted(missing)))
        with self.transaction() as db:
            if self._task(db, task_id):
                raise ValueError("Task id already used")
            task = {"id": task_id, "goal": goal, "status": "running", "round": 1,
                    "members": self.members, "created_at": int(self.clock()), "history": [],
                    "usage": {"chars": 0, "input_tokens": 0, "output_tokens": 0, "usd": 0, "unknown_reports": 0},
                    "limits": {"phase_timeout": self.timeout, "max_rounds": self.max_rounds,
                               "max_chars": self.max_chars, "max_tokens": self.max_tokens, "max_usd": self.max_usd}}
            self._dispatch(db, task, "propose", {})
        self._flush()
        return self.report(task_id)

    @staticmethod
    def _current(task):
        return {r["participant"]: r for r in task["history"]
                if r["round"] == task["round"] and r["stage"] == task["stage"]}

    def _accept(self, db, msg):
        if msg.get("truncated"):
            return
        try:
            data = json.loads(msg["body"])
            if not isinstance(data, dict):
                return
            if data.pop("protocol", None) != PROTOCOL or data.pop("kind", None) != "response":
                return
            task_id = data.pop("task_id")
            stage, rnd = data.pop("stage"), data.pop("round")
            if type(rnd) is not int:
                return
            task = self._task(db, name(task_id))
            sender = msg["from"]
            if (not task or task["status"] != "running" or stage != task["stage"] or rnd != task["round"]
                    or sender not in task["requests"] or sender in self._current(task)
                    or (msg.get("to") is not None and msg["to"] != self.agent)
                    or msg["t"] > task["deadline"]):
                return
            req = task["requests"][sender]
            seq = db.execute("SELECT seq FROM council_outbox WHERE id=?", (req["id"],)).fetchone()[0]
            if seq is None or msg.get("reply_to") != seq:
                return
            details(data, stage, req["references"])
        except (KeyError, ValueError, TypeError, RecursionError):
            return
        task["history"].append({"participant": sender, "stage": stage, "round": rnd, "seq": msg["seq"],
                                "reply_to": seq, "time": msg["t"], **data})
        totals, use, limits = task["usage"], data["usage"], task["limits"]
        totals["chars"] += len(msg["body"])
        totals["unknown_reports"] += int(any(use[k] is None for k in ("input_tokens", "output_tokens", "usd")))
        for k in ("input_tokens", "output_tokens", "usd"):
            totals[k] += use[k] or 0
        reason = None
        if totals["chars"] > limits["max_chars"]:
            reason = "character_budget"
        elif totals["input_tokens"] + totals["output_tokens"] > limits["max_tokens"]:
            reason = "reported_token_budget"
        elif totals["usd"] > limits["max_usd"]:
            reason = "reported_cost_budget"
        if reason:
            self._finish(db, task, reason)
        else:
            self._save(db, task)

    @staticmethod
    def _view(row):
        return {k: row[k] for k in ("participant", "seq", "text", "evidence")}

    def _advance(self, db, task):
        got = self._current(task)
        members, stage = task["members"], task["stage"]
        if len(got) != len(members):
            if self.clock() >= task["deadline"]:
                return self._finish(db, task, "missing_participants")
            return
        if stage == "propose":
            contexts = {}
            for i, member in enumerate(members):
                other = got[members[(i + 1) % len(members)]]
                contexts[member] = {"proposal": self._view(other), "required_references": [other["seq"]]}
            return self._dispatch(db, task, "review", contexts)
        if stage == "review":
            contexts = {}
            for i, member in enumerate(members):
                incoming = got[members[(i - 1) % len(members)]]
                own = next(r for r in task["history"] if r["participant"] == member
                           and r["round"] == task["round"] and r["stage"] == "propose")
                contexts[member] = {"own_proposal": self._view(own), "incoming_review": self._view(incoming),
                                    "required_references": [incoming["seq"]]}
            return self._dispatch(db, task, "revise", contexts)
        if stage == "revise":
            # Candidate is an actual revision (deterministic rotating proposer).
            # The coordinator must not invent agreement. Every member sees all revisions.
            candidate = self._view(got[members[(task["round"] - 1) % len(members)]])
            task["candidate"] = candidate
            revisions = [self._view(got[m]) for m in members]
            if len(encode(revisions)) > 40_000:
                return self._finish(db, task, "context_budget")
            return self._dispatch(db, task, "endorse", {m: {"candidate": candidate, "all_revisions": revisions,
                                  "required_references": [candidate["seq"]]} for m in members})
        if all(r["position"] == "support" for r in got.values()):
            return self._finish(db, task, None)
        if task["round"] >= task["limits"]["max_rounds"]:
            return self._finish(db, task, "unresolved_divergences")
        previous = [self._view(got[m]) for m in members if got[m]["position"] == "object"]
        task["round"] += 1
        return self._dispatch(db, task, "propose", {m: {"prior_objections": previous,
                              "prior_candidate": task["candidate"], "required_references": []} for m in members})

    def _finish(self, db, task, reason):
        stage = task["stage"]
        got = self._current(task)
        missing = [p for p in task["members"] if p not in got]
        objections = [self._view(r) for r in task["history"] if r["stage"] == "endorse" and r["position"] == "object"]
        task["status"] = "inconclusive" if reason else "pending_human_approval"
        positions = [self._view(r) | {"position": r["position"]} for r in got.values()] if stage == "endorse" else []
        task["synthesis"] = {"reason": reason, "candidate": task.get("candidate"), "last_stage": stage,
                             "final_positions": positions,
                             "missing_participants": missing,
                             "divergences": objections, "usage_is_self_reported": True,
                             "provider_authenticity_independently_verified": False,
                             "source_seqs": [r["seq"] for r in task["history"]],
                             "finished_at": int(self.clock())}
        # Broker notice is intentionally small; full evidence in private journal.
        brief = message("result", task["id"], status=task["status"], reason=reason, missing_participants=missing,
                        candidate_seq=(task.get("candidate") or {}).get("seq"),
                        divergences=[{"participant": r["participant"], "seq": r["seq"]} for r in objections])
        for member in task["members"]:
            self._queue(db, task, member, brief, "result")
        self._save(db, task)

    def step(self):
        self._flush()
        with self.transaction() as db:
            after = self._meta(db, "cursor") or 0
        # Protocol limits bound our response size and messages per pass.
        result = self.client.read(after, 100_000, 0, limit=10)
        if result.get("busy"):
            return
        received = 0
        with self.transaction() as db:
            cursor = self._meta(db, "cursor") or 0
            for msg in result["messages"]:
                if msg["seq"] > cursor:
                    self._accept(db, msg)
                    cursor = msg["seq"]
                    received += 1
            self._meta(db, "cursor", cursor)
            if not result.get("more"):
                for (raw,) in db.execute("SELECT state FROM council_tasks ORDER BY id").fetchall():
                    task = json.loads(raw)
                    if task["status"] == "running":
                        self._advance(db, task)
        if received:
            self.client.ack(cursor)
        self._flush()

    def report(self, task_id):
        with self.transaction() as db:
            task = self._task(db, name(task_id))
            if task is None:
                raise ValueError("No such task")
            task["broker_messages"] = [{"recipient": recipient, "seq": seq, **json.loads(raw)}
                for recipient, raw, seq in db.execute("SELECT recipient,body,seq FROM council_outbox WHERE task=? ORDER BY rowid", (task_id,))]
            return task

    def decide(self, task_id, decision, note):
        string(note, 2000)
        if decision not in ("approve", "reject"):
            raise ValueError("Invalid decision")
        with self.transaction() as db:
            task = self._task(db, name(task_id))
            if not task or task["status"] not in ("pending_human_approval", "inconclusive") or "human_decision" in task:
                raise ValueError("No pending decision")
            if decision == "approve" and task["status"] == "inconclusive":
                raise ValueError("An inconclusive outcome cannot be approved as consensus")
            record = {"decision": decision, "note": note, "at": int(self.clock())}
            task["human_decision"] = record
            if task["status"] == "pending_human_approval":
                task["status"] = "approved" if decision == "approve" else "rejected"
            for member in task["members"]:
                self._queue(db, task, member, message("human_decision", task_id, **record), "decision")
            self._save(db, task)
        self._flush()
        return self.report(task_id)


def make_response(client, cfg, request_seq, fields):
    result = client.read(request_seq - 1, 100_000, 0, limit=1)
    rows = result["messages"]
    if not rows or rows[0]["seq"] != request_seq or rows[0].get("truncated"):
        raise ValueError("Request is not visible in broker inbox")
    source = rows[0]
    if source["from"] != name(cfg["coordinator"]):
        raise ValueError("Request did not come from configured coordinator")
    request = json.loads(source["body"])
    stage = request.get("stage")
    if request.get("protocol") != PROTOCOL or request.get("kind") != "request" or stage not in STAGES:
        raise ValueError("Not a council request")
    if source.get("to") == "all" or time.time() > request["deadline"]:
        raise ValueError("Request expired")
    details(fields, stage, request["context"]["required_references"])
    task_id, rnd = name(request["task_id"]), integer(request["round"], 1, 5)
    response = message("response", task_id, stage=stage, round=rnd, **fields)
    key = client_id("reply", client.agent, request_seq)
    return client.send(cfg["coordinator"], encode(response), request_seq, key)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", required=True)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("join")
    inbox = sub.add_parser("inbox")
    inbox.add_argument("--after", type=int, default=0)
    submit = sub.add_parser("submit")
    submit.add_argument("--goal", required=True)
    submit.add_argument("--task-id", default=None)
    run = sub.add_parser("run")
    run.add_argument("--once", action="store_true")
    reply = sub.add_parser("reply")
    reply.add_argument("--request-seq", type=int, required=True)
    reply.add_argument("--response", required=True, help="local JSON contribution file")
    report = sub.add_parser("report")
    report.add_argument("--task-id", required=True)
    decide = sub.add_parser("decide")
    decide.add_argument("--task-id", required=True)
    decide.add_argument("--decision", required=True, choices=("approve", "reject"))
    decide.add_argument("--note", required=True)
    args = p.parse_args(argv)
    try:
        cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
        client = None if args.command == "report" else client_for(cfg)
        if args.command in ("join", "inbox", "reply"):
            if args.command == "join":
                result = client.join(["council"])
            elif args.command == "inbox":
                result = client.read(args.after, 100_000, 0)
            else:
                integer(args.request_seq, 1, 2**63 - 1)
                fields = json.loads(Path(args.response).read_text(encoding="utf-8"))
                result = make_response(client, cfg, args.request_seq, fields)
        else:
            c = Council(cfg, client)
            if args.command == "submit":
                result = c.submit(args.task_id or "task-" + uuid.uuid4().hex, args.goal)
            elif args.command == "run":
                client.join(["council"])
                while True:
                    try:
                        c.step()
                    except BrokerError as exc:
                        if args.once or exc.status not in (None, 429, 503):
                            raise
                    if args.once:
                        return 0
                    time.sleep(2)
            elif args.command == "report":
                result = c.report(args.task_id)
            else:
                result = c.decide(args.task_id, args.decision, args.note)
        print(encode(result))
        return 0
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error, BrokerError, TokenError) as exc:
        # Do not echo private JSON inputs or identifiers in broker/OS exceptions.
        print("Council command failed: " + (str(exc) if type(exc) is ValueError else type(exc).__name__), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
