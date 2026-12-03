"""Persistent production orchestrator (projects, scenes, tasks, agents, reviews).

State lives in one SQLite file under a private home (mode 0700) together with
content-addressed artifacts. Nothing here talks to a provider: agents (AI
workers, executors, humans) authenticate with their own token, claim tasks that
match their declared capabilities, deliver artifacts and review each other.

Task life cycle::

    blocked ──deps approved──▶ ready ──claim──▶ leased ──complete──▶ review ──all approve──▶ approved
       ▲                         ▲   └─lease expired / fail (attempts left)─┘        │
       │                         └───────────── new version (feedback) ◀── reject ───┘
    held (human: budget, import, real footage, decision)        dead (attempts exhausted)

Rules enforced here, outside any model:
* a task with an estimated cost is only handed out while the project budget
  (default 0 USD) covers it; otherwise it is held with reason "budget";
* the producer of a deliverable never reviews it; a review must carry technical
  evidence (not only text), and any rejection reopens only that task, as a new
  version, invalidating what was built on top of it;
* agents get only the context of the task they hold (FrameChain references).
"""
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path

from . import media

TASK_STATES = ("blocked", "ready", "leased", "review", "approved", "held", "dead", "superseded")
LEASE_S = 900

# kind -> capability needed to produce it, review capabilities, deliverable media
KINDS = {
    "art_direction": {"cap": "art_direction", "reviews": ("narrative_review",), "media": "application/json"},
    "keyframes": {"cap": "image_generation", "reviews": ("continuity_review",), "media": "image"},
    "import_broll": {"cap": "human_import", "reviews": (), "media": "image|video"},
    "import_screen": {"cap": "human_import", "reviews": (), "media": "image|video"},
    "record_footage": {"cap": "human_import", "reviews": (), "media": "video"},
    "motion_manifest": {"cap": "motion_engineering", "reviews": ("pipeline_review",), "media": "application/json"},
    "motion_render": {"cap": "render", "reviews": ("technical_qa",), "media": "video"},
    "narration": {"cap": "tts", "reviews": ("narrative_review",), "media": "audio"},
    "assemble": {"cap": "render_ffmpeg", "reviews": ("technical_qa",), "media": "video"},
    "council_review": {"cap": "human_approval", "reviews": (), "media": "application/json"},
}
COUNCIL = ("visual_review", "narrative_review", "pipeline_review", "continuity_review", "technical_qa")
HELD_SOURCES = {
    "archive_broll": ("import_broll", "aguardando B-roll do acervo (importação manual)"),
    "screen_capture": ("import_screen", "aguardando gravação de tela com dados fictícios"),
    "real_person": ("record_footage", "GRAVAR: pessoa real com termo de imagem assinado"),
}
# Rough per-task ceilings (USD) used only by the budget gate until real costs are measured.
# Images: about 0.025 per image (OpenAI docs calculator, Dec 2026) x 2 frames x retries.
DEFAULT_COSTS = {"art_direction": 0.50, "keyframes": 0.15, "motion_manifest": 0.05, "narration": 0.30}
EVIDENCE_KEYS = ("ffprobe", "sha256", "checks", "measurements", "frames")

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (id TEXT PRIMARY KEY, number INTEGER, title TEXT, status TEXT,
  budget_usd REAL DEFAULT 0, spent_usd REAL DEFAULT 0, data TEXT, created REAL);
CREATE TABLE IF NOT EXISTS scenes (id TEXT PRIMARY KEY, project_id TEXT, idx INTEGER, start_s REAL,
  end_s REAL, source TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS tasks (id TEXT PRIMARY KEY, project_id TEXT, scene_id TEXT, kind TEXT,
  capability TEXT, status TEXT, version INTEGER DEFAULT 1, attempts INTEGER DEFAULT 0,
  max_attempts INTEGER DEFAULT 3, depends_on TEXT, lease_agent TEXT, lease_until REAL,
  held_reason TEXT, payload TEXT, outputs TEXT, result TEXT, producer TEXT,
  cost_estimate_usd REAL DEFAULT 0, cost_actual_usd REAL DEFAULT 0, created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS agents (id TEXT PRIMARY KEY, kind TEXT, provider TEXT, capabilities TEXT,
  token_sha256 TEXT, first_contact REAL, last_contact REAL, notes TEXT);
CREATE TABLE IF NOT EXISTS artifacts (sha256 TEXT, project_id TEXT, media TEXT, bytes INTEGER,
  info TEXT, origin TEXT, created REAL, PRIMARY KEY (sha256, project_id));
CREATE TABLE IF NOT EXISTS reviews (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT, version INTEGER,
  capability TEXT, reviewer TEXT, verdict TEXT, reasons TEXT, evidence TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS continuity (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT, kind TEXT,
  name TEXT, data TEXT, artifact TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, project_id TEXT,
  task_id TEXT, actor TEXT, type TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS tasks_status ON tasks (status, capability);
"""


class Refused(Exception):
    """The orchestrator refused an operation (permission, state or validation)."""


TOKEN_TTL_DAYS = 90  # tokens expire: a leaked token stops working by itself
# Token protection (added to existing databases on open): status active|revoked|compromised,
# bound_uid = the only account allowed to use the token (set at registration or on first use).
AGENT_SECURITY_COLUMNS = (("status", "TEXT DEFAULT 'active'"), ("status_reason", "TEXT"),
                          ("expires", "REAL"), ("bound_uid", "INTEGER"), ("last_uid", "INTEGER"),
                          ("last_pid", "INTEGER"), ("uses", "INTEGER DEFAULT 0"))
MAX_REPORTED_COST = 50.0       # USD per single call: anything above is a bug or a forgery
MAX_PROJECT_BYTES = 4 << 30    # artifact quota per project (agents cannot fill the disk)


def _cost(value):
    """Costs reported by agents: finite, never negative (a negative cost would unlock the budget gate)."""
    try:
        usd = float(value or 0)
    except (TypeError, ValueError):
        raise Refused("cost must be a number") from None
    if not (0.0 <= usd <= MAX_REPORTED_COST):  # also false for NaN and inf
        raise Refused("cost out of range (0..%g USD)" % MAX_REPORTED_COST)
    return usd


def _j(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True)


def _u(text, default=None):
    return json.loads(text) if text else default


class Studio:
    def __init__(self, home, clock=time.time):
        self.home = Path(home)
        self.home.mkdir(parents=True, exist_ok=True)
        os.chmod(self.home, 0o700)
        (self.home / "artifacts").mkdir(exist_ok=True, mode=0o700)
        self.clock = clock
        self.lock = threading.RLock()
        self.db = sqlite3.connect(str(self.home / "studio.db"), check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        have = {r[1] for r in self.db.execute("PRAGMA table_info(agents)")}
        for col, decl in AGENT_SECURITY_COLUMNS:
            if col not in have:
                self.db.execute("ALTER TABLE agents ADD COLUMN %s %s" % (col, decl))
        os.chmod(self.home / "studio.db", 0o600)

    # ------------------------------------------------------------------ utils
    def close(self):
        self.db.close()

    def event(self, project, task, actor, type_, detail=None):
        self.db.execute("INSERT INTO events (ts, project_id, task_id, actor, type, detail) VALUES (?,?,?,?,?,?)",
                        (self.clock(), project, task, actor, type_, _j(detail or {})))

    def _task(self, task_id):
        row = self.db.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if row is None:
            raise Refused("unknown task")
        return row

    def task(self, task_id):
        row = self._task(task_id)
        out = dict(row)
        for key in ("depends_on", "payload", "outputs", "result"):
            out[key] = _u(out[key], None)
        return out

    def tasks(self, project=None, status=None):
        sql, args = "SELECT id FROM tasks WHERE 1=1", []
        if project:
            sql, args = sql + " AND project_id=?", args + [project]
        if status:
            sql, args = sql + " AND status=?", args + [status]
        return [self.task(r["id"]) for r in self.db.execute(sql + " ORDER BY created, rowid", args)]

    # --------------------------------------------------------------- agents
    def register_agent(self, agent_id, kind, provider, capabilities, notes="", bind_uid=None,
                       ttl_days=TOKEN_TTL_DAYS):
        """Returns a fresh token (shown once). kind: ai | executor | human.

        Registering an agent again issues a new token: the old one stops working at once
        (this is also how a token is rotated after a suspected leak)."""
        if kind not in ("ai", "executor", "human"):
            raise Refused("agent kind must be ai, executor or human")
        if not 0 < float(ttl_days) <= 366:
            raise Refused("token lifetime must be between 1 and 366 days")
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        expires = self.clock() + float(ttl_days) * 86400
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO agents (id, kind, provider, capabilities, token_sha256, notes, "
                            "status, expires, bound_uid, uses) VALUES (?,?,?,?,?,?,'active',?,?,0)",
                            (agent_id, kind, provider, _j(sorted(capabilities)), digest, notes, expires,
                             None if bind_uid is None else int(bind_uid)))
            self.event(None, None, "operator", "agent.registered", {"agent": agent_id, "kind": kind,
                                                                    "capabilities": sorted(capabilities),
                                                                    "bound_uid": bind_uid, "ttl_days": ttl_days})
        return token

    def authenticate(self, token):
        return self.admit(token, None)[0]

    def admit(self, token, peer):
        """(agent, None) or (None, reason). peer = (pid, uid, gid) from the kernel (SO_PEERCRED).

        reason "unknown" means a guess (counted by the brute-force guard); "revoked", "expired",
        "compromised" and "foreign_account" are known tokens that are refused."""
        if not isinstance(token, str) or not 24 <= len(token) <= 512:
            return None, "unknown"
        digest = hashlib.sha256(token.encode()).hexdigest()
        with self.lock:
            row = self.db.execute("SELECT * FROM agents WHERE token_sha256=?", (digest,)).fetchone()
            if row is None:
                return None, "unknown"
            now = self.clock()
            if row["status"] in ("revoked", "compromised"):
                return None, row["status"]
            if row["expires"] is not None and now > row["expires"]:
                return None, "expired"
            if peer is not None:
                pid, uid = int(peer[0]), int(peer[1])
                if row["bound_uid"] is None:  # trust on first use: this account now owns the token
                    self.db.execute("UPDATE agents SET bound_uid=? WHERE id=?", (uid, row["id"]))
                    self.event(None, None, "guard", "security.token_bound", {"agent": row["id"], "uid": uid})
                elif row["bound_uid"] != uid:
                    reason = "used from account %d (pid %d); owner is account %d" % (uid, pid, row["bound_uid"])
                    self.db.execute("UPDATE agents SET status='compromised', status_reason=? WHERE id=?",
                                    (reason, row["id"]))
                    self.event(None, None, "guard", "security.token_misuse", {"agent": row["id"], "uid": uid,
                                                                              "pid": pid,
                                                                              "owner_uid": row["bound_uid"]})
                    return None, "foreign_account"
                self.db.execute("UPDATE agents SET last_uid=?, last_pid=? WHERE id=?", (uid, pid, row["id"]))
            self.db.execute("UPDATE agents SET last_contact=?, first_contact=COALESCE(first_contact, ?), "
                            "uses=COALESCE(uses, 0)+1 WHERE id=?", (now, now, row["id"]))
        return {"id": row["id"], "kind": row["kind"], "provider": row["provider"],
                "capabilities": _u(row["capabilities"], [])}, None

    def revoke_agent(self, agent_id, reason):
        with self.lock:
            if not self.db.execute("UPDATE agents SET status='revoked', status_reason=? WHERE id=?",
                                   (reason, agent_id)).rowcount:
                raise Refused("unknown agent")
            self.db.execute("UPDATE tasks SET status='ready', lease_agent=NULL, lease_until=NULL "
                            "WHERE status='leased' AND lease_agent=?", (agent_id,))
            self.event(None, None, "operator", "security.agent_revoked", {"agent": agent_id, "reason": reason})

    def revoke_all(self, reason):
        """Emergency stop: every token stops working; register agents again to resume."""
        with self.lock:
            ids = [r["id"] for r in self.db.execute("SELECT id FROM agents WHERE status='active'")]
            for agent_id in ids:
                self.revoke_agent(agent_id, reason)
            return ids

    def security_report(self, limit=50):
        now = self.clock()
        agents = []
        for a in self.agents():
            agents.append({k: a.get(k) for k in ("id", "kind", "provider", "status", "status_reason", "bound_uid",
                                                 "last_uid", "last_pid", "uses", "last_contact")} |
                          {"expires_in_days": None if a.get("expires") is None else
                           round((a["expires"] - now) / 86400, 1)})
        events = [dict(r, detail=_u(r["detail"], {})) for r in self.db.execute(
            "SELECT ts, actor, type, detail FROM events WHERE type LIKE 'security.%' ORDER BY rowid DESC LIMIT ?",
            (limit,))]
        return {"agents": agents, "events": events}

    def agents(self):
        out = []
        for row in self.db.execute("SELECT * FROM agents ORDER BY id"):
            d = dict(row)
            d.pop("token_sha256")
            d["capabilities"] = _u(d["capabilities"], [])
            d["connected"] = d["first_contact"] is not None
            out.append(d)
        return out

    # ------------------------------------------------------------- projects
    def import_project(self, proj):
        with self.lock:
            if self.db.execute("SELECT 1 FROM projects WHERE id=?", (proj["id"],)).fetchone():
                return False
            now = self.clock()
            self.db.execute("INSERT INTO projects (id, number, title, status, data, created) VALUES (?,?,?,?,?,?)",
                            (proj["id"], proj["number"], proj["hook"], "imported", _j(proj), now))
            for s in proj["scenes"]:
                self.db.execute("INSERT INTO scenes (id, project_id, idx, start_s, end_s, source, data) "
                                "VALUES (?,?,?,?,?,?,?)", (s["id"], proj["id"], s["index"], s["start_s"],
                                                           s["end_s"], s["source"], _j(s)))
            self.event(proj["id"], None, "operator", "project.imported",
                       {"scenes": len(proj["scenes"]), "section_sha256": proj["section_sha256"]})
        return True

    def project(self, pid):
        row = self.db.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
        if row is None:
            raise Refused("unknown project")
        d = dict(row)
        d["data"] = _u(d["data"], {})
        return d

    def projects(self):
        return [self.project(r["id"]) for r in self.db.execute("SELECT id FROM projects ORDER BY number")]

    def scenes(self, pid):
        out = []
        for row in self.db.execute("SELECT * FROM scenes WHERE project_id=? ORDER BY idx", (pid,)):
            d = _u(row["data"], {})
            d["source"] = row["source"]
            out.append(d)
        return out

    def set_scene_source(self, scene_id, source, actor="operator"):
        """Human decision, e.g. replace archive B-roll by a generic generated illustration."""
        if source not in ("motion_graphics", "archive_broll", "screen_capture", "real_person", "generated"):
            raise Refused("unknown source")
        with self.lock:
            row = self.db.execute("SELECT * FROM scenes WHERE id=?", (scene_id,)).fetchone()
            if row is None:
                raise Refused("unknown scene")
            if self.db.execute("SELECT 1 FROM tasks WHERE scene_id=?", (scene_id,)).fetchone():
                raise Refused("scene already planned; change it before planning")
            from .roteiro import SOURCE_RULES
            data = _u(row["data"], {})
            data["source"], data["source_rule"] = source, SOURCE_RULES[source]
            data.setdefault("decisions", []).append("human decision: picture source changed from %s to %s"
                                                    % (row["source"], source))
            self.db.execute("UPDATE scenes SET source=?, data=? WHERE id=?", (source, _j(data), scene_id))
            self.event(row["project_id"], None, actor, "scene.source", {"scene": scene_id, "from": row["source"],
                                                                        "to": source})

    def note_scene(self, scene_id, note, actor="operator"):
        """Records a human decision on a scene and refreshes the scene copy in its open tasks."""
        with self.lock:
            row = self.db.execute("SELECT * FROM scenes WHERE id=?", (scene_id,)).fetchone()
            if row is None:
                raise Refused("unknown scene")
            data = _u(row["data"], {})
            if note:
                data.setdefault("decisions", []).append("human decision: " + note)
            self.db.execute("UPDATE scenes SET data=? WHERE id=?", (_j(data), scene_id))
            scene = dict(data, source=row["source"])
            for t in self.db.execute("SELECT * FROM tasks WHERE scene_id=? AND status NOT IN ('approved','dead')",
                                     (scene_id,)).fetchall():
                payload = _u(t["payload"], {})
                payload["scene"] = scene
                self.db.execute("UPDATE tasks SET payload=? WHERE id=?", (_j(payload), t["id"]))
            self.event(row["project_id"], None, actor, "scene.note", {"scene": scene_id, "note": note[:300]})

    def set_budget(self, pid, usd, actor="operator"):
        if usd < 0:
            raise Refused("budget must be >= 0")
        with self.lock:
            self.project(pid)
            self.db.execute("UPDATE projects SET budget_usd=? WHERE id=?", (float(usd), pid))
            self.event(pid, None, actor, "budget.set", {"usd": usd})
            self.tick()

    # ------------------------------------------------------------- planning
    def _add_task(self, pid, scene, kind, deps=(), payload=None, cost=0.0, held=None):
        tid = "T-" + secrets.token_hex(5)
        now = self.clock()
        status = "held" if held else ("blocked" if deps else "ready")
        self.db.execute("INSERT INTO tasks (id, project_id, scene_id, kind, capability, status, depends_on, "
                        "held_reason, payload, cost_estimate_usd, created, updated) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                        (tid, pid, scene, kind, KINDS[kind]["cap"], status, _j(list(deps)), held,
                         _j(payload or {}), float(cost), now, now))
        return tid

    def plan(self, pid, costs=None, narration=True):
        """Creates the task graph of a project from its scenes. Idempotent per project."""
        costs = dict(DEFAULT_COSTS, **(costs or {}))
        with self.lock:
            proj = self.project(pid)
            if self.db.execute("SELECT 1 FROM tasks WHERE project_id=?", (pid,)).fetchone():
                raise Refused("project already planned")
            scenes = self.scenes(pid)
            art = self._add_task(pid, None, "art_direction", payload={
                "project": {"hook": proj["data"]["hook"], "scenes": [
                    {k: s.get(k) for k in ("id", "start_s", "end_s", "source", "visual", "narration", "screen_text")}
                    for s in scenes]},
                "deliver": ["concept", "storyboard", "character_sheets", "environments", "palette", "lighting",
                            "framing", "motion_prompts"],
                "rules": ["9:16 vertical", "one image per file, no collage", "no text inside images",
                          "the official logo is composited at montage from the original file, never redrawn",
                          "no real person, employee, client, shop or office depicted as real"]},
                cost=costs.get("art_direction", 0))
            renders = []
            for s in scenes:
                visual = None
                if s["source"] == "generated":
                    visual = self._add_task(pid, s["id"], "keyframes", deps=[art], payload={
                        "frames": ["start", "end"], "size": [1080, 1920], "scene": s},
                        cost=costs.get("keyframes", 0))
                elif s["source"] in HELD_SOURCES:
                    kind, reason = HELD_SOURCES[s["source"]]
                    visual = self._add_task(pid, s["id"], kind, payload={"scene": s}, held=reason)
                deps = [art] + ([visual] if visual else [])
                manifest = self._add_task(pid, s["id"], "motion_manifest", deps=deps, payload={"scene": s},
                                          cost=costs.get("motion_manifest", 0))
                render = self._add_task(pid, s["id"], "motion_render", deps=[manifest], payload={"scene": s})
                renders.append(render)
            deps = list(renders)
            if narration:
                deps.append(self._add_task(pid, None, "narration", deps=[art], payload={
                    "lines": [s["narration"] for s in scenes], "language": "pt-BR",
                    "rules": ["licensed voice only", "no cloning of real people without written authorization"]},
                    cost=costs.get("narration", 0)))
            final = self._add_task(pid, None, "assemble", deps=deps, payload={"size": [1080, 1920], "fps": 30,
                                                                                "duration_s": proj["data"]["duration_s"]})
            self._add_task(pid, None, "council_review", deps=[final], payload={"council": list(COUNCIL)})
            self.db.execute("UPDATE projects SET status='planned' WHERE id=?", (pid,))
            self.event(pid, None, "operator", "project.planned", {"tasks": self.db.execute(
                "SELECT COUNT(*) FROM tasks WHERE project_id=?", (pid,)).fetchone()[0]})
            self.tick()

    # ---------------------------------------------------------------- engine
    def tick(self):
        """Promotes blocked tasks, expires leases, applies the budget gate."""
        with self.lock:
            now = self.clock()
            for row in self.db.execute("SELECT * FROM tasks WHERE status='leased' AND lease_until<?", (now,)).fetchall():
                self._retry(row, "lease expired", actor="orchestrator")
            for row in self.db.execute("SELECT * FROM tasks WHERE status='blocked'").fetchall():
                deps = _u(row["depends_on"], [])
                states = [self.db.execute("SELECT status FROM tasks WHERE id=?", (d,)).fetchone()[0] for d in deps]
                if all(s == "approved" for s in states):
                    self._set(row["id"], "ready")
            for row in self.db.execute("SELECT * FROM tasks WHERE status IN ('ready','held') AND "
                                       "cost_estimate_usd>0").fetchall():
                proj = self.project(row["project_id"])
                fits = proj["spent_usd"] + self._committed(row["project_id"], exclude=row["id"]) + \
                    row["cost_estimate_usd"] <= proj["budget_usd"] + 1e-9
                if row["status"] == "ready" and not fits:
                    self._set(row["id"], "held", held_reason="budget")
                elif row["status"] == "held" and row["held_reason"] == "budget" and fits:
                    self._set(row["id"], "ready", held_reason=None)

    def _committed(self, pid, exclude=None):
        row = self.db.execute("SELECT COALESCE(SUM(cost_estimate_usd),0) FROM tasks WHERE project_id=? AND "
                              "status='leased' AND id!=?", (pid, exclude or "")).fetchone()
        return row[0]

    def _set(self, tid, status, **fields):
        fields["status"], fields["updated"] = status, self.clock()
        cols = ", ".join("%s=?" % k for k in fields)
        self.db.execute("UPDATE tasks SET %s WHERE id=?" % cols, list(fields.values()) + [tid])
        row = self._task(tid)
        self.event(row["project_id"], tid, "orchestrator", "task." + status,
                   {"kind": row["kind"], "reason": fields.get("held_reason")})

    def _retry(self, row, reason, actor):
        attempts = row["attempts"] + 1
        if attempts >= row["max_attempts"]:
            self._set(row["id"], "dead", attempts=attempts, lease_agent=None, lease_until=None)
        else:
            self._set(row["id"], "ready", attempts=attempts, lease_agent=None, lease_until=None)
        self.event(row["project_id"], row["id"], actor, "task.retry", {"reason": reason, "attempts": attempts})

    def claim(self, agent, kinds=None):
        """Hands the oldest ready task matching the agent's capabilities (or None)."""
        with self.lock:
            self.tick()
            for row in self.db.execute("SELECT * FROM tasks WHERE status='ready' ORDER BY created, rowid").fetchall():
                if row["capability"] not in agent["capabilities"] or (kinds and row["kind"] not in kinds):
                    continue
                self._set(row["id"], "leased", lease_agent=agent["id"], lease_until=self.clock() + LEASE_S)
                return self.context(row["id"])
            return None

    def heartbeat(self, agent, tid):
        with self.lock:
            row = self._own(agent, tid)
            self.db.execute("UPDATE tasks SET lease_until=? WHERE id=?", (self.clock() + LEASE_S, row["id"]))

    def _own(self, agent, tid):
        row = self._task(tid)
        if row["status"] != "leased" or row["lease_agent"] != agent["id"]:
            raise Refused("task not leased by this agent")
        return row

    def context(self, tid):
        """What the agent holding a task may see: the task, its scene, approved inputs, FrameChain refs."""
        t = self.task(tid)
        ctx = {"task": {k: t[k] for k in ("id", "project_id", "scene_id", "kind", "version", "payload")}}
        approved, ordered = {}, []
        for dep in t["depends_on"] or []:
            d = self.task(dep)
            entry = {"kind": d["kind"], "task": d["id"], "scene_id": d["scene_id"], "outputs": d["outputs"],
                     "result": d["result"]}
            approved[d["kind"]] = entry
            ordered.append(entry)
        ctx["inputs"], ctx["inputs_list"] = approved, ordered
        if t["scene_id"]:
            ctx["framechain"] = self.framechain_refs(t["project_id"], t["scene_id"])
        ctx["continuity"] = self.continuity(t["project_id"])
        return ctx

    def fail(self, agent, tid, error):
        with self.lock:
            row = self._own(agent, tid)
            self._retry(row, str(error)[:300], actor=agent["id"])

    # ------------------------------------------------------------ artifacts
    def put_artifact(self, pid, path, origin):
        used = self.db.execute("SELECT COALESCE(SUM(bytes), 0) FROM artifacts WHERE project_id=?", (pid,)).fetchone()[0]
        if used + os.path.getsize(path) > MAX_PROJECT_BYTES:
            raise Refused("artifact quota of this project reached")
        info = media.probe(path)
        digest = info["sha256"]
        dest = self.home / "artifacts" / digest[:2] / digest
        dest.parent.mkdir(exist_ok=True, mode=0o700)
        if not dest.exists():
            tmp = dest.with_suffix(".tmp")
            with open(path, "rb") as src, open(os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600),
                                                "wb") as out:
                while True:
                    chunk = src.read(1 << 20)
                    if not chunk:
                        break
                    out.write(chunk)
            os.replace(tmp, dest)
        self.db.execute("INSERT OR IGNORE INTO artifacts (sha256, project_id, media, bytes, info, origin, created) "
                        "VALUES (?,?,?,?,?,?,?)", (digest, pid, info["media"], info["bytes"], _j(info), origin,
                                                   self.clock()))
        return info

    def artifact(self, pid, digest):
        row = self.db.execute("SELECT * FROM artifacts WHERE sha256=? AND project_id=?", (digest, pid)).fetchone()
        if row is None:
            raise Refused("artifact not in this project")
        d = dict(row)
        d["info"] = _u(d["info"], {})
        d["path"] = str(self.home / "artifacts" / digest[:2] / digest)
        return d

    # ----------------------------------------------------------- deliveries
    def complete(self, agent, tid, outputs, result=None, cost_actual_usd=0.0):
        """outputs: {role: artifact sha256}. Validates media, then opens the reviews."""
        with self.lock:
            row = self._own(agent, tid)
            self._accept(row, agent["id"], outputs, result, _cost(cost_actual_usd))

    def _accept(self, row, actor, outputs, result, cost):
        spec = KINDS[row["kind"]]
        if not isinstance(outputs, dict):
            raise Refused("outputs must map roles to artifacts")
        for role, digest in outputs.items():
            art = self.artifact(row["project_id"], digest)
            if not media.matches(art["media"], spec["media"]):
                raise Refused("output %s is %s, expected %s" % (role, art["media"], spec["media"]))
            if row["kind"] in ("keyframes", "motion_render", "assemble"):
                problem = media.check_vertical(art["info"])
                if problem:
                    raise Refused("output %s: %s" % (role, problem))
        if row["kind"] == "motion_manifest":
            from .motion import validate_manifest
            scene = _u(row["payload"], {}).get("scene", {})
            errors = validate_manifest(result, scene)
            if errors:
                raise Refused("invalid motion manifest: " + "; ".join(errors))
        self.db.execute("UPDATE projects SET spent_usd=spent_usd+? WHERE id=?", (float(cost or 0), row["project_id"]))
        reviews = spec["reviews"]
        status = "review" if reviews else "approved"
        self._set(row["id"], status, outputs=_j(outputs), result=_j(result), producer=actor,
                  cost_actual_usd=float(cost or 0), lease_agent=None, lease_until=None)
        self.event(row["project_id"], row["id"], actor, "task.delivered", {"outputs": outputs, "cost_usd": cost})
        if not reviews:
            self.tick()

    def pending_reviews(self, agent):
        """Deliveries waiting for a review this agent may give (never its own)."""
        out = []
        for row in self.db.execute("SELECT * FROM tasks WHERE status='review' ORDER BY created, rowid").fetchall():
            caps = [c for c in KINDS[row["kind"]]["reviews"] if c in agent["capabilities"]]
            if not caps or row["producer"] == agent["id"]:
                continue
            done = {r["capability"] for r in self.db.execute(
                "SELECT capability FROM reviews WHERE task_id=? AND version=?", (row["id"], row["version"]))}
            caps = [c for c in caps if c not in done]
            if caps:
                ctx = self.context(row["id"])
                ctx["task"]["outputs"] = _u(row["outputs"], {})
                ctx["task"]["result"] = _u(row["result"], None)
                ctx["review_capabilities"] = caps
                out.append(ctx)
        return out

    def pending_council(self, agent):
        out = []
        for row in self.db.execute("SELECT * FROM tasks WHERE kind='council_review' AND status='ready'").fetchall():
            done = {r["capability"] for r in self.db.execute(
                "SELECT capability FROM reviews WHERE task_id=? AND version=? AND reviewer=?",
                (row["id"], row["version"], agent["id"]))}
            caps = [c for c in COUNCIL if c in agent["capabilities"] and c not in done]
            if caps:
                ctx = self.context(row["id"])
                ctx["council_capabilities"] = caps
                out.append(ctx)
        return out

    def may_read(self, agent, tid, digest):
        """An agent reads an artifact only through a task it holds or may review/evaluate."""
        row = self._task(tid)
        allowed = row["lease_agent"] == agent["id"] and row["status"] == "leased"
        allowed = allowed or (row["status"] == "review" and any(
            c in agent["capabilities"] for c in KINDS[row["kind"]]["reviews"]))
        allowed = allowed or (row["kind"] == "council_review" and row["status"] == "ready" and any(
            c in agent["capabilities"] for c in COUNCIL))
        if not allowed:
            raise Refused("no access to artifacts of this task")
        return self.artifact(row["project_id"], digest)

    def council_note(self, agent, tid, capability, verdict, reasons, evidence, cost_usd=0.0):
        """One council member's evaluation of the final video (recorded, divergences kept)."""
        cost_usd = _cost(cost_usd)
        with self.lock:
            row = self._task(tid)
            if row["kind"] != "council_review" or row["status"] != "ready":
                raise Refused("no final video waiting for the council")
            if capability not in COUNCIL or capability not in agent["capabilities"]:
                raise Refused("not a council role of this agent")
            if verdict not in ("approve", "reject") or not reasons or not isinstance(evidence, dict) or \
                    not any(k in evidence for k in EVIDENCE_KEYS):
                raise Refused("a council evaluation needs a verdict, reasons and technical evidence")
            self.db.execute("INSERT INTO reviews (task_id, version, capability, reviewer, verdict, reasons, evidence, "
                            "ts) VALUES (?,?,?,?,?,?,?,?)", (tid, row["version"], capability, agent["id"], verdict,
                                                             reasons, _j(evidence), self.clock()))
            self.db.execute("UPDATE projects SET spent_usd=spent_usd+? WHERE id=?", (float(cost_usd or 0),
                                                                                       row["project_id"]))
            self.event(row["project_id"], tid, agent["id"], "council." + verdict,
                       {"capability": capability, "reasons": reasons[:500], "cost_usd": cost_usd})

    def final_decision(self, tid, verdict, note="", actor="operator"):
        """Human decision on the finished video, after the council evaluations."""
        with self.lock:
            row = self._task(tid)
            if row["kind"] != "council_review" or row["status"] != "ready":
                raise Refused("no final video waiting for a decision")
            notes = [r for r in self.reviews(tid) if r["version"] == row["version"]]
            if verdict == "approve" and not notes:
                raise Refused("the council has not evaluated this video yet")
            self.event(row["project_id"], tid, actor, "final." + verdict, {"note": note[:500],
                                                                           "council": len(notes)})
            if verdict == "approve":
                self._set(tid, "approved", producer=actor)
                self.db.execute("UPDATE projects SET status='approved' WHERE id=?", (row["project_id"],))
            else:
                self._set(tid, "held", held_reason="change requested: " + note[:200])

    def review(self, agent, tid, capability, verdict, reasons, evidence, cost_usd=0.0):
        """A reviewer's decision. Evidence must hold technical facts, not only text."""
        cost_usd = _cost(cost_usd)
        with self.lock:
            row = self._task(tid)
            if row["status"] != "review":
                raise Refused("task is not waiting for review")
            needed = KINDS[row["kind"]]["reviews"]
            if capability not in needed or capability not in agent["capabilities"]:
                raise Refused("reviewer lacks the required review capability")
            if agent["id"] == row["producer"]:
                raise Refused("the producer cannot review its own delivery")
            if verdict not in ("approve", "reject"):
                raise Refused("verdict must be approve or reject")
            if not reasons or not isinstance(evidence, dict) or not any(k in evidence for k in EVIDENCE_KEYS):
                raise Refused("a review needs reasons and technical evidence (%s)" % ", ".join(EVIDENCE_KEYS))
            self.db.execute("INSERT INTO reviews (task_id, version, capability, reviewer, verdict, reasons, evidence, "
                            "ts) VALUES (?,?,?,?,?,?,?,?)", (tid, row["version"], capability, agent["id"], verdict,
                                                             reasons, _j(evidence), self.clock()))
            self.db.execute("UPDATE projects SET spent_usd=spent_usd+? WHERE id=?", (float(cost_usd or 0),
                                                                                       row["project_id"]))
            self.event(row["project_id"], tid, agent["id"], "review." + verdict, {"capability": capability,
                                                                                 "reasons": reasons[:500],
                                                                                 "cost_usd": cost_usd})
            if verdict == "reject":
                self._reopen(row, reasons, agent["id"])
                return "rejected"
            got = {r["capability"] for r in self.db.execute(
                "SELECT capability FROM reviews WHERE task_id=? AND version=? AND verdict='approve'",
                (tid, row["version"]))}
            if set(needed) <= got:
                self._set(tid, "approved")
                self.tick()
                return "approved"
            return "pending"

    def _reopen(self, row, feedback, actor):
        """Rejected: same task id, next version, feedback attached; dependants are invalidated."""
        payload = _u(row["payload"], {})
        payload.setdefault("feedback", []).append({"version": row["version"], "by": actor, "text": feedback})
        self._set(row["id"], "ready", version=row["version"] + 1, payload=_j(payload), outputs=None, result=None,
                  producer=None)
        self._invalidate(row["id"])

    def _invalidate(self, tid):
        for dep in self.db.execute("SELECT * FROM tasks WHERE depends_on LIKE ?", ('%"' + tid + '"%',)).fetchall():
            if dep["status"] in ("ready", "leased", "review", "approved"):
                # a new version, so earlier reviews and council notes no longer count for it
                bump = dep["status"] in ("review", "approved") or dep["kind"] == "council_review"
                self._set(dep["id"], "blocked", lease_agent=None, lease_until=None,
                          version=dep["version"] + (1 if bump else 0))
                self._invalidate(dep["id"])

    def change_request(self, tid, feedback, actor="operator"):
        """Human (or council outcome) asks to redo one approved delivery; only its dependants are redone."""
        with self.lock:
            row = self._task(tid)
            if row["status"] != "approved" or row["kind"] == "council_review":
                raise Refused("only an approved delivery can be sent back")
            if not feedback:
                raise Refused("say what must change")
            self.event(row["project_id"], tid, actor, "change.request", {"feedback": feedback[:500]})
            self._reopen(row, feedback, actor)
            self.tick()

    # ---------------------------------------------------------- human queue
    def human_queue(self, pid=None):
        return [t for t in self.tasks(pid) if t["status"] == "held"]

    def import_file(self, tid, role, path, actor="operator", note=""):
        """Manual import queue: a human supplies the file a held/ready task waits for."""
        with self.lock:
            row = self._task(tid)
            if row["status"] not in ("held", "ready") or row["kind"] not in (
                    "keyframes", "import_broll", "import_screen", "record_footage", "narration"):
                raise Refused("this task does not accept imports now")
            if row["status"] == "held" and row["held_reason"] == "budget":
                raise Refused("held for budget; raise the budget or import into a free task")
            info = self.put_artifact(row["project_id"], path, origin="import:" + actor)
            outputs = _u(row["outputs"], {}) or {}
            outputs[role] = info["sha256"]
            self.event(row["project_id"], tid, actor, "import.file", {"role": role, "sha256": info["sha256"],
                                                                      "media": info["media"], "note": note[:200]})
            self.db.execute("UPDATE tasks SET outputs=? WHERE id=?", (_j(outputs), tid))
            return info

    def finish_import(self, tid, actor="operator", note=""):
        with self.lock:
            row = self._task(tid)
            outputs = _u(row["outputs"], {}) or {}
            if not outputs:
                raise Refused("nothing imported yet")
            self._accept(row, actor, outputs, {"imported_by": actor, "note": note}, 0)

    def release(self, tid, actor="operator"):
        with self.lock:
            row = self._task(tid)
            if row["status"] != "held" or row["held_reason"] == "budget":
                raise Refused("only non-budget holds can be released")
            deps = _u(row["depends_on"], [])
            self._set(tid, "blocked" if deps else "ready", held_reason=None)
            self.tick()

    def retry(self, tid, actor="operator"):
        """Operator gives a dead task a fresh set of attempts (e.g. after topping up a provider)."""
        with self.lock:
            row = self._task(tid)
            if row["status"] != "dead":
                raise Refused("only dead tasks can be retried")
            self._set(tid, "ready", attempts=0)
            self.event(row["project_id"], tid, actor, "task.retry_by_operator", {})
            self.tick()

    def hold(self, tid, reason, actor="operator"):
        with self.lock:
            row = self._task(tid)
            if row["status"] in ("approved", "dead"):
                raise Refused("task already finished")
            self._set(tid, "held", held_reason=reason, lease_agent=None, lease_until=None)
            self.event(row["project_id"], tid, actor, "task.hold", {"reason": reason})

    # ----------------------------------------------------------- FrameChain
    def add_continuity(self, pid, kind, name, data, artifact=None, actor="operator"):
        if kind not in ("character", "environment", "object", "palette", "lighting", "camera", "logo"):
            raise Refused("unknown continuity kind")
        if artifact:
            self.artifact(pid, artifact)
        with self.lock:
            self.db.execute("INSERT INTO continuity (project_id, kind, name, data, artifact, ts) VALUES (?,?,?,?,?,?)",
                            (pid, kind, name, _j(data), artifact, self.clock()))
            self.event(pid, None, actor, "continuity.add", {"kind": kind, "name": name})

    def continuity(self, pid):
        return [{"kind": r["kind"], "name": r["name"], "data": _u(r["data"], {}), "artifact": r["artifact"]}
                for r in self.db.execute("SELECT * FROM continuity WHERE project_id=? ORDER BY id", (pid,))]

    def framechain_refs(self, pid, scene_id):
        """Approved frames of the previous scene (its end frame first) become references for this one."""
        scene = self.db.execute("SELECT idx FROM scenes WHERE id=?", (scene_id,)).fetchone()
        refs = {"previous_scene": None, "previous_frames": {}}
        if scene is None or scene["idx"] <= 1:
            return refs
        prev = self.db.execute("SELECT id FROM scenes WHERE project_id=? AND idx=?",
                               (pid, scene["idx"] - 1)).fetchone()
        refs["previous_scene"] = prev["id"]
        for row in self.db.execute("SELECT * FROM tasks WHERE scene_id=? AND status='approved' AND kind IN "
                                   "('keyframes','import_broll','import_screen','record_footage','motion_render')",
                                   (prev["id"],)):
            for role, digest in (_u(row["outputs"], {}) or {}).items():
                refs["previous_frames"]["%s.%s" % (row["kind"], role)] = digest
        return refs

    # -------------------------------------------------------------- reports
    def costs(self):
        rows = self.db.execute("SELECT t.project_id, t.producer, a.provider, SUM(t.cost_actual_usd) AS usd, "
                               "COUNT(*) AS n FROM tasks t LEFT JOIN agents a ON a.id=t.producer "
                               "WHERE t.producer IS NOT NULL GROUP BY t.project_id, t.producer").fetchall()
        return [dict(r) for r in rows]

    def events(self, pid=None, limit=200):
        sql, args = "SELECT * FROM events", []
        if pid:
            sql, args = sql + " WHERE project_id=?", [pid]
        rows = self.db.execute(sql + " ORDER BY id DESC LIMIT ?", args + [limit]).fetchall()
        return [dict(r, detail=_u(r["detail"], {})) for r in rows]

    def reviews(self, tid=None):
        sql, args = "SELECT * FROM reviews", []
        if tid:
            sql, args = sql + " WHERE task_id=?", [tid]
        return [dict(r, evidence=_u(r["evidence"], {})) for r in self.db.execute(sql + " ORDER BY id", args)]
