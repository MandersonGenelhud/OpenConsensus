"""Agent-facing tools service: HTTP over a Unix socket, bearer tokens.

Same model as the broker: no TCP port, the socket is reached through an SSH
stream-local forward (or locally). Each token is stored only as its sha256 and
is bound to one (room, agent); the identity used for every decision comes from
the token, never from the request body. Agents get discover / submit / status /
result / artifact put+info. Approvals, grants and adapters are NOT reachable
here: they are admin-only (CLI and loopback panel).
"""
import base64
import hashlib
import json
import os
import secrets
import socket
import socketserver
import stat
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from .gateway import Denied

MAX_REQUEST = 12 << 20
MAX_CONNECTIONS = 8
REQUEST_READ_TIMEOUT = 10
ROUTES = ("/discover", "/submit", "/status", "/result", "/artifact/put", "/artifact/info")


def token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Tokens:
    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.Lock()

    def _load(self):
        if not self.path.exists():
            return {}
        return json.loads(self.path.read_text(encoding="utf-8"))

    def issue(self, room, agent):
        """Returns the token once; only its digest is written (file mode 0600)."""
        token = secrets.token_urlsafe(32)
        with self.lock:
            data = self._load()
            data[token_digest(token)] = {"room": room, "agent": agent}
            tmp = self.path.with_suffix(".tmp")
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=1, sort_keys=True)
            os.replace(tmp, self.path)
        return token

    def revoke(self, room, agent):
        with self.lock:
            data = {k: v for k, v in self._load().items() if (v["room"], v["agent"]) != (room, agent)}
            self.path.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")

    def lookup(self, token):
        if not isinstance(token, str) or not 24 <= len(token) <= 512:
            return None
        entry = self._load().get(token_digest(token))
        return (entry["room"], entry["agent"]) if entry else None


def make_handler(gateway, tokens):
    class Handler(BaseHTTPRequestHandler):
        server_version = "oc-tools"
        sys_version = ""

        def setup(self):
            super().setup()
            # Deadline includes request line, headers and body, not job execution.
            self.connection.settimeout(self.server.read_timeout)
            self.read_deadline = threading.Timer(self.server.read_timeout, self._expire_read)
            self.read_deadline.daemon = True
            self.read_deadline.start()

        def _expire_read(self):
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        def finish(self):
            self.read_deadline.cancel()
            super().finish()

        def log_message(self, *args):  # no request logging (bodies/tokens never logged)
            pass

        def reply(self, status, obj):
            body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            auth = self.headers.get("Authorization", "")
            principal = tokens.lookup(auth[7:]) if auth.startswith("Bearer ") else None
            if principal is None:
                return self.reply(401, {"error": "unauthorized"})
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
                raw = self.rfile.read(size)
                if len(raw) != size:
                    return self.reply(400, {"error": "incomplete request"})
                self.read_deadline.cancel()
                data = json.loads(raw or b"{}")
                if not isinstance(data, dict):
                    raise ValueError
            except (ValueError, RecursionError):
                return self.reply(400, {"error": "invalid json"})
            except (TimeoutError, OSError):
                self.close_connection = True
                return
            room, agent = principal
            try:
                if self.path == "/discover":
                    out = {"tools": gateway.discover(room, agent)}
                elif self.path == "/submit":
                    out = gateway.submit(room, agent, data.get("tool"), data.get("op"), data.get("params") or {},
                                         data.get("inputs") or {}, data.get("client_id"))
                elif self.path == "/status":
                    out = gateway.status(room, agent, data.get("job"))
                elif self.path == "/result":
                    out = {"text": gateway.result(room, agent, data.get("job"), data.get("max_chars", 1500))}
                elif self.path == "/artifact/put":
                    try:
                        raw = base64.b64decode(data.get("base64", ""), validate=True)
                    except ValueError:
                        return self.reply(400, {"error": "invalid base64"})
                    out = gateway.put_artifact(room, agent, raw)
                else:
                    art = gateway.store.get_artifact(room, data.get("ref"))
                    out = {k: art[k] for k in ("ref", "media", "bytes")}
            except Denied as exc:
                return self.reply(403, {"error": str(exc)})
            except (LookupError, ValueError, TypeError):
                return self.reply(404, {"error": "not found or invalid"})
            return self.reply(200, out)

    return Handler


if hasattr(socketserver, "UnixStreamServer"):  # not on Windows: the service is POSIX-only
    class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True
        request_queue_size = MAX_CONNECTIONS

        def __init__(self, address, handler, *, max_connections=MAX_CONNECTIONS,
                     read_timeout=REQUEST_READ_TIMEOUT):
            if not 1 <= max_connections <= 64 or not 0 < read_timeout <= 60:
                raise ValueError("invalid service limits")
            self.slots = threading.BoundedSemaphore(max_connections)
            self.read_timeout = read_timeout
            super().__init__(address, handler)

        def process_request(self, request, client_address):
            if not self.slots.acquire(blocking=False):
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                self.slots.release()
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self.slots.release()

        def get_request(self):
            sock, _ = super().get_request()
            return sock, ("unix", 0)
else:
    UnixServer = None


def serve(gateway, tokens, socket_path, group_mode=0o660, *,
          max_connections=MAX_CONNECTIONS, read_timeout=REQUEST_READ_TIMEOUT):
    if UnixServer is None:
        raise RuntimeError("the tools service needs Unix domain sockets (Linux/macOS)")
    path = Path(socket_path)
    if path.exists() or path.is_symlink():
        if not stat.S_ISSOCK(os.lstat(path).st_mode):
            raise RuntimeError("refusing to replace a non-socket file")
        path.unlink()
    old = os.umask(0o117)
    try:
        server = UnixServer(str(path), make_handler(gateway, tokens),
                            max_connections=max_connections, read_timeout=read_timeout)
    finally:
        os.umask(old)
    os.chmod(path, group_mode)
    return server
