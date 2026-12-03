"""Durable state of the tools gateway: artifacts, jobs, approvals, usage, audit.

One SQLite file plus a content-addressed artifact directory, all under an
operator-owned home (mode 0700). Artifacts are scoped to a room: an agent can
only use an artifact that belongs to its own room. The audit log is JSONL with
identifiers, hashes and statuses only - never parameter text, file contents,
credentials or backend output.
"""
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path

SHA_RE_LEN = 64
MEDIA_EXT = {"image/png": "png", "image/jpeg": "jpg", "image/gif": "gif", "image/webp": "webp",
             "image/svg+xml": "svg", "video/mp4": "mp4", "video/webm": "webm", "video/x-matroska": "mkv",
             "audio/wav": "wav", "audio/mpeg": "mp3", "audio/ogg": "ogg", "audio/flac": "flac",
             "application/pdf": "pdf", "application/json": "json", "text/plain": "txt",
             "application/vnd.oasis.opendocument.text": "odt", "application/octet-stream": "bin",
             "model/gltf-binary": "glb", "application/x-blender": "blend", "image/x-xcf": "xcf"}


def sniff(path, limit=64):
    """Small, dependency-free content sniffer; returns a media type or octet-stream."""
    with open(path, "rb") as handle:
        head = handle.read(limit)
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "audio/wav"
    if head[4:8] == b"ftyp":
        return "video/mp4"
    if head.startswith(b"\x1a\x45\xdf\xa3"):
        return "video/webm" if b"webm" in head else "video/x-matroska"
    if head.startswith(b"OggS"):
        return "audio/ogg"
    if head.startswith(b"fLaC"):
        return "audio/flac"
    if head.startswith(b"ID3") or head[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
        return "audio/mpeg"
    if head.startswith(b"%PDF-"):
        return "application/pdf"
    if head.startswith(b"glTF"):
        return "model/gltf-binary"
    if head.startswith(b"BLENDER"):
        return "application/x-blender"
    if head.startswith(b"gimp xcf"):
        return "image/x-xcf"
    if head.startswith(b"PK\x03\x04") and b"mimetypeapplication/vnd.oasis.opendocument.text" in head:
        return "application/vnd.oasis.opendocument.text"
    stripped = head.lstrip()
    if stripped.startswith(b"<?xml") or stripped.startswith(b"<svg"):
        return "image/svg+xml"
    if stripped[:1] in (b"{", b"["):
        return "application/json"
    return "application/octet-stream"


def media_matches(declared, actual):
    if declared.endswith("/*"):
        return actual.startswith(declared[:-1])
    return declared == actual


class Store:
    def __init__(self, home, max_artifact_bytes=512 << 20, room_quota_bytes=2 << 30):
        self.home = Path(home)
        self.home.mkdir(parents=True, exist_ok=True)
        (self.home / "artifacts").mkdir(exist_ok=True)
        (self.home / "work").mkdir(exist_ok=True)
        (self.home / "state").mkdir(exist_ok=True)
        if os.name == "posix":
            # Home and work/ are traverse-only (0711) so a sandboxed job running as an
            # unprivileged uid can reach its own workspace; nothing here is listable or
            # readable by it. Artifacts, the database and the audit log stay 0700/0600.
            os.chmod(self.home, 0o711)
            os.chmod(self.home / "work", 0o711)
            os.chmod(self.home / "artifacts", 0o700)
            os.chmod(self.home / "state", 0o700)  # database (+WAL files) and audit log
        self.max_artifact_bytes, self.room_quota_bytes = max_artifact_bytes, room_quota_bytes
        self.lock = threading.RLock()
        self.db = sqlite3.connect(str(self.home / "state" / "tools.db"), check_same_thread=False, isolation_level=None)
        if os.name == "posix":
            os.chmod(self.home / "state" / "tools.db", 0o600)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS artifacts(room TEXT, sha256 TEXT, media TEXT, bytes INTEGER, owner TEXT,
            source TEXT, created REAL, PRIMARY KEY(room, sha256));
        CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, room TEXT, agent TEXT, tool TEXT, op TEXT,
            request TEXT, intent_hash TEXT, manifest_sha TEXT, status TEXT, created REAL, updated REAL,
            result TEXT, usage TEXT, client_id TEXT, error TEXT);
        CREATE UNIQUE INDEX IF NOT EXISTS jobs_client ON jobs(room, agent, client_id) WHERE client_id IS NOT NULL;
        CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, job_id TEXT, intent_hash TEXT, nonce TEXT,
            status TEXT, created REAL, expires REAL, decided_by TEXT, decided_at REAL, reason TEXT);
        CREATE TABLE IF NOT EXISTS usage(room TEXT, agent TEXT, day TEXT, jobs INTEGER, cpu_ms INTEGER,
            wall_ms INTEGER, out_bytes INTEGER, result_chars INTEGER, PRIMARY KEY(room, agent, day));
        """)
        self.audit_path = self.home / "state" / "audit.log"

    def close(self):
        self.db.close()

    # ------------------------------------------------------------ audit
    def audit(self, event, **fields):
        record = {"t": int(time.time()), "event": event, **fields}
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        with self.lock:
            fd = os.open(str(self.audit_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, (line + "\n").encode())
            finally:
                os.close(fd)

    def audit_tail(self, n=100):
        if not self.audit_path.exists():
            return []
        lines = self.audit_path.read_text(encoding="utf-8").splitlines()[-n:]
        return [json.loads(x) for x in lines]

    # ------------------------------------------------------------ artifacts
    def artifact_path(self, sha):
        return self.home / "artifacts" / sha[:2] / sha

    def put_file(self, room, owner, src_path, source="import", declared_media=None):
        """Copy a regular file into the store (never a link); returns the artifact record."""
        src = Path(src_path)
        st = os.lstat(src)
        import stat as _stat
        if not _stat.S_ISREG(st.st_mode):
            raise ValueError("artifact source must be a regular file")
        if st.st_size > self.max_artifact_bytes:
            raise ValueError("artifact too large")
        h = hashlib.sha256()
        with open(src, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                h.update(chunk)
        sha = h.hexdigest()
        media = sniff(src)
        if declared_media and not media_matches(declared_media, media):
            raise ValueError("artifact content does not match declared media")
        with self.lock:
            used = self.db.execute("SELECT COALESCE(SUM(bytes),0) FROM artifacts WHERE room=?", (room,)).fetchone()[0]
            exists = self.db.execute("SELECT 1 FROM artifacts WHERE room=? AND sha256=?", (room, sha)).fetchone()
            if not exists and used + st.st_size > self.room_quota_bytes:
                raise ValueError("room artifact quota exceeded")
            dest = self.artifact_path(sha)
            if not dest.exists():
                dest.parent.mkdir(exist_ok=True)
                tmp = dest.with_suffix(".tmp" + secrets.token_hex(4))
                with open(src, "rb") as fin, open(tmp, "wb") as fout:
                    for chunk in iter(lambda: fin.read(1 << 20), b""):
                        fout.write(chunk)
                os.replace(tmp, dest)
                if os.name == "posix":
                    os.chmod(dest, 0o600)
            if not exists:
                self.db.execute("INSERT INTO artifacts VALUES(?,?,?,?,?,?,?)",
                                (room, sha, media, st.st_size, owner, source, time.time()))
        return {"ref": "artifact:sha256:" + sha, "sha256": sha, "media": media, "bytes": st.st_size}

    def put_bytes(self, room, owner, data, source="inline"):
        tmp = self.home / "work" / ("inline-" + secrets.token_hex(8))
        try:
            tmp.write_bytes(data)
            return self.put_file(room, owner, tmp, source)
        finally:
            tmp.unlink(missing_ok=True)

    def get_artifact(self, room, ref):
        sha = parse_ref(ref)
        row = self.db.execute("SELECT media, bytes FROM artifacts WHERE room=? AND sha256=?", (room, sha)).fetchone()
        if not row:
            raise LookupError("unknown artifact")
        return {"ref": "artifact:sha256:" + sha, "sha256": sha, "media": row[0], "bytes": row[1],
                "path": self.artifact_path(sha)}

    def list_artifacts(self, room=None, limit=100):
        q = "SELECT room, sha256, media, bytes, owner, source, created FROM artifacts"
        args = ()
        if room:
            q, args = q + " WHERE room=?", (room,)
        rows = self.db.execute(q + " ORDER BY created DESC LIMIT ?", args + (limit,)).fetchall()
        return [dict(zip(("room", "sha256", "media", "bytes", "owner", "source", "created"), r)) for r in rows]

    # ------------------------------------------------------------ jobs
    JOB_COLS = ("id", "room", "agent", "tool", "op", "request", "intent_hash", "manifest_sha", "status",
                "created", "updated", "result", "usage", "client_id", "error")

    def create_job(self, room, agent, tool, op, request, intent_hash, manifest_sha, status, client_id=None):
        job_id = "job_" + secrets.token_hex(8)
        now = time.time()
        with self.lock:
            if client_id is not None:
                row = self.db.execute("SELECT id FROM jobs WHERE room=? AND agent=? AND client_id=?",
                                      (room, agent, client_id)).fetchone()
                if row:
                    return self.job(row[0]), False
            self.db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (job_id, room, agent, tool, op, json.dumps(request, sort_keys=True), intent_hash,
                             manifest_sha, status, now, now, None, None, client_id, None))
        return self.job(job_id), True

    def job(self, job_id):
        row = self.db.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        if not row:
            raise LookupError("unknown job")
        job = dict(zip(self.JOB_COLS, row))
        for key in ("request", "result", "usage"):
            job[key] = json.loads(job[key]) if job[key] else None
        return job

    def update_job(self, job_id, **fields):
        for key in ("result", "usage"):
            if key in fields and fields[key] is not None:
                fields[key] = json.dumps(fields[key], sort_keys=True, ensure_ascii=False)
        fields["updated"] = time.time()
        cols = ", ".join("%s=?" % k for k in fields)
        with self.lock:
            self.db.execute("UPDATE jobs SET %s WHERE id=?" % cols, tuple(fields.values()) + (job_id,))

    def claim_job(self, job_id, from_status, to_status):
        """Atomic status transition (single execution even with concurrent approvals)."""
        with self.lock:
            cur = self.db.execute("UPDATE jobs SET status=?, updated=? WHERE id=? AND status=?",
                                  (to_status, time.time(), job_id, from_status))
            return cur.rowcount == 1

    def list_jobs(self, room=None, agent=None, status=None, limit=100):
        q, args, conds = "SELECT id FROM jobs", [], []
        for col, val in (("room", room), ("agent", agent), ("status", status)):
            if val:
                conds.append(col + "=?")
                args.append(val)
        if conds:
            q += " WHERE " + " AND ".join(conds)
        rows = self.db.execute(q + " ORDER BY created DESC LIMIT ?", args + [limit]).fetchall()
        return [self.job(r[0]) for r in rows]

    def running_jobs(self, room, agent):
        return self.db.execute("SELECT COUNT(*) FROM jobs WHERE room=? AND agent=? AND status='running'",
                               (room, agent)).fetchone()[0]

    # ------------------------------------------------------------ approvals
    def create_approval(self, job_id, intent_hash, ttl):
        approval_id = "apr_" + secrets.token_hex(8)
        nonce = secrets.token_urlsafe(16)
        now = time.time()
        with self.lock:
            self.db.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?,?)",
                            (approval_id, job_id, intent_hash, nonce, "pending", now, now + ttl, None, None, None))
        return approval_id

    APR_COLS = ("id", "job_id", "intent_hash", "nonce", "status", "created", "expires", "decided_by",
                "decided_at", "reason")

    def approval(self, approval_id):
        row = self.db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        if not row:
            raise LookupError("unknown approval")
        return dict(zip(self.APR_COLS, row))

    def approval_for_job(self, job_id):
        row = self.db.execute("SELECT id FROM approvals WHERE job_id=? ORDER BY created DESC LIMIT 1",
                              (job_id,)).fetchone()
        return self.approval(row[0]) if row else None

    def list_approvals(self, status="pending"):
        rows = self.db.execute("SELECT id FROM approvals WHERE status=? ORDER BY created", (status,)).fetchall()
        return [self.approval(r[0]) for r in rows]

    def decide_approval(self, approval_id, nonce, decision, actor, reason=""):
        """Single use: only a pending, unexpired approval with the right nonce can be decided."""
        with self.lock:
            apr = self.approval(approval_id)
            if apr["status"] != "pending":
                raise PermissionError("approval already decided")
            if time.time() > apr["expires"]:
                self.db.execute("UPDATE approvals SET status='expired' WHERE id=?", (approval_id,))
                raise PermissionError("approval expired")
            if not secrets.compare_digest(apr["nonce"], nonce):
                raise PermissionError("approval nonce mismatch")
            self.db.execute("UPDATE approvals SET status=?, decided_by=?, decided_at=?, reason=? WHERE id=? "
                            "AND status='pending'", (decision, actor, time.time(), reason[:200], approval_id))
        return self.approval(approval_id)

    # ------------------------------------------------------------ usage
    def usage_today(self, room, agent):
        day = time.strftime("%Y-%m-%d", time.gmtime())
        row = self.db.execute("SELECT jobs, cpu_ms, wall_ms, out_bytes, result_chars FROM usage "
                              "WHERE room=? AND agent=? AND day=?", (room, agent, day)).fetchone()
        return dict(zip(("jobs", "cpu_ms", "wall_ms", "out_bytes", "result_chars"), row or (0, 0, 0, 0, 0)))

    def add_usage(self, room, agent, jobs=0, cpu_ms=0, wall_ms=0, out_bytes=0, result_chars=0):
        day = time.strftime("%Y-%m-%d", time.gmtime())
        with self.lock:
            self.db.execute("INSERT INTO usage VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(room, agent, day) DO UPDATE SET "
                            "jobs=jobs+excluded.jobs, cpu_ms=cpu_ms+excluded.cpu_ms, wall_ms=wall_ms+excluded.wall_ms, "
                            "out_bytes=out_bytes+excluded.out_bytes, result_chars=result_chars+excluded.result_chars",
                            (room, agent, day, jobs, cpu_ms, wall_ms, out_bytes, result_chars))

    def all_usage(self):
        rows = self.db.execute("SELECT room, agent, day, jobs, cpu_ms, wall_ms, out_bytes, result_chars FROM usage "
                               "ORDER BY day DESC, room, agent LIMIT 200").fetchall()
        return [dict(zip(("room", "agent", "day", "jobs", "cpu_ms", "wall_ms", "out_bytes", "result_chars"), r))
                for r in rows]


def parse_ref(ref):
    if not isinstance(ref, str) or not ref.startswith("artifact:sha256:"):
        raise ValueError("invalid artifact reference")
    sha = ref[len("artifact:sha256:"):]
    if len(sha) != SHA_RE_LEN or any(c not in "0123456789abcdef" for c in sha):
        raise ValueError("invalid artifact reference")
    return sha
