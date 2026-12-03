"""Agent endpoint of the orchestrator: HTTP over a Unix socket, one bearer token per agent.

Identity comes only from the token (stored as sha256). Agents can: whoami,
claim, heartbeat, context, put an artifact into the project of a task they hold,
complete, fail and review. Budgets, imports, holds, sources and final approval
are operator-only (CLI). No TCP port is opened.
"""
import base64
import json
import os
import stat
import tempfile
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import oc_guard
from universal_tools.service import UnixServer

from .studio import Refused

MAX_CONNECTIONS = 32   # concurrent connections; extra ones are closed at once
HEADER_TIMEOUT_S = 30  # a client that stalls before sending its request is dropped
MAX_REQUEST = 48 << 20  # replies (artifact/get) may be larger: they carry one artifact
ROUTES = ("/whoami", "/claim", "/heartbeat", "/context", "/artifact/put", "/artifact/get", "/complete", "/fail",
          "/review", "/reviews/pending", "/council", "/council/pending")


def make_guard(studio):
    """Brute-force guard whose alerts land in the studio's security events."""
    def alert(kind, **detail):
        with studio.lock:
            studio.event(None, None, "guard", "security." + kind, detail)
    return oc_guard.AuthGuard(alert=alert)


def make_handler(studio, guard=None):
    guard = guard or make_guard(studio)

    class Handler(BaseHTTPRequestHandler):
        server_version = "oc-framechain"
        timeout = HEADER_TIMEOUT_S  # applied by StreamRequestHandler.setup(), before headers are read
        sys_version = ""

        def log_message(self, *args):
            pass

        def reply(self, status, obj):
            body = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            self.connection.settimeout(60)
            peer = oc_guard.peer_credentials(self.connection)
            source = oc_guard.source_of(peer)
            wait = guard.check(source)
            if wait:  # this account is blocked (guessing) or the studio is in lockdown
                self.close_connection = True
                return self.reply(429, {"error": "too many failed attempts", "retry_after_s": wait})
            auth = self.headers.get("Authorization", "")
            agent, reason = studio.admit(auth[7:], peer) if auth.startswith("Bearer ") else (None, "unknown")
            if agent is None:
                if reason == "unknown":
                    guard.failure(source)
                return self.reply(401, {"error": "unauthorized"})
            guard.success(source)
            if self.path not in ROUTES or self.headers.get("Transfer-Encoding"):
                return self.reply(404, {"error": "unknown route"})
            try:
                size = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                size = -1
            if not 0 <= size <= MAX_REQUEST:
                self.close_connection = True
                return self.reply(413, {"error": "request too large"})
            try:
                data = json.loads(self.rfile.read(size) or b"{}")
                if not isinstance(data, dict):
                    raise ValueError
            except (ValueError, RecursionError):  # RecursionError: absurdly nested JSON
                return self.reply(400, {"error": "invalid json"})
            try:
                return self.reply(200, self.route(agent, data))
            except Refused as exc:
                return self.reply(403, {"error": str(exc)})
            except (LookupError, ValueError, TypeError, RecursionError):
                return self.reply(400, {"error": "invalid request"})

        def route(self, agent, data):
            p = self.path
            if p == "/whoami":
                return agent
            if p == "/claim":
                return {"task": studio.claim(agent, data.get("kinds"))}
            if p == "/reviews/pending":
                return {"reviews": studio.pending_reviews(agent)}
            if p == "/council/pending":
                return {"council": studio.pending_council(agent)}
            tid = data.get("task")
            if p == "/artifact/get":
                art = studio.may_read(agent, tid, data.get("sha256"))
                with open(art["path"], "rb") as handle:
                    return {"sha256": art["sha256"], "media": art["media"], "info": art["info"],
                            "base64": base64.b64encode(handle.read()).decode()}
            if p == "/council":
                studio.council_note(agent, tid, data.get("capability"), data.get("verdict"), data.get("reasons", ""),
                                    data.get("evidence"), float(data.get("cost_usd") or 0))
                return {"ok": True}
            if p == "/heartbeat":
                studio.heartbeat(agent, tid)
                return {"ok": True}
            if p == "/context":
                studio._own(agent, tid)
                return studio.context(tid)
            if p == "/artifact/put":
                row = studio._own(agent, tid)
                raw = base64.b64decode(data.get("base64", ""), validate=True)
                with tempfile.NamedTemporaryFile(delete=False) as tmp:
                    tmp.write(raw)
                try:
                    return studio.put_artifact(row["project_id"], tmp.name, origin="agent:" + agent["id"])
                finally:
                    os.unlink(tmp.name)
            if p == "/complete":
                studio.complete(agent, tid, data.get("outputs") or {}, data.get("result"),
                                float(data.get("cost_actual_usd") or 0))
                return {"ok": True}
            if p == "/fail":
                studio.fail(agent, tid, data.get("error", ""))
                return {"ok": True}
            return {"status": studio.review(agent, tid, data.get("capability"), data.get("verdict"),
                                            data.get("reasons", ""), data.get("evidence"),
                                            float(data.get("cost_usd") or 0))}

    return Handler


def _bounded(server_cls):
    """Caps the number of handler threads (one per connection in ThreadingMixIn)."""
    import threading

    class Bounded(server_cls):
        slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

        def process_request(self, request, client_address):
            if not self.slots.acquire(blocking=False):
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except Exception:
                self.slots.release()
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self.slots.release()

    return Bounded


def serve(studio, socket_path, mode=0o660, guard=None):
    if UnixServer is None:
        raise RuntimeError("needs Unix domain sockets")
    path = Path(socket_path)
    if path.exists() or path.is_symlink():
        if not stat.S_ISSOCK(os.lstat(path).st_mode):
            raise RuntimeError("refusing to replace a non-socket file")
        path.unlink()
    old = os.umask(0o117)
    try:
        server = _bounded(UnixServer)(str(path), make_handler(studio, guard))
    finally:
        os.umask(old)
    os.chmod(path, mode)
    return server
