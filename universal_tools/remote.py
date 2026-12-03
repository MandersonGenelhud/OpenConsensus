"""Executors for API/OpenAPI and MCP adapters.

ApiExecutor: one fixed base URL per manifest (https, or http on loopback for
local services such as ComfyUI), fixed method and path per operation, typed
parameters mapped to path/query/JSON fields, no redirects followed, bounded
response, credentials read by the operator from a file and never returned.

McpExecutor: starts the operator-fixed MCP server command (stdio JSON-RPC),
checks that the tool's input schema still matches the sha256 pinned in the
manifest (a changed tool is refused), calls it and returns bounded text.
"""
import hashlib
import http.client
import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlencode, urlparse

from . import manifest as mf
from .executor import SAFE_PATH, ExecutorUnavailable

MAX_RESPONSE = 2 << 20


class ApiExecutor:
    def __init__(self, credentials_dir=None, timeout=30):
        self.credentials_dir = Path(credentials_dir) if credentials_dir else None
        self.timeout = timeout

    def _target(self, tool):
        base = tool.get("api", {}).get("base_url", "")
        u = urlparse(base)
        if u.scheme not in ("https", "http") or not u.hostname or u.username or u.password:
            raise ExecutorUnavailable("bad base_url")
        if u.scheme == "http" and u.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ExecutorUnavailable("plain http is only allowed on loopback")
        return u

    def run(self, tool, op_id, params, input_paths=None):
        op = tool["operations"][op_id]
        req = op["request"]
        u = self._target(tool)
        path, query, body = req["path"], {}, {}
        for name, value in params.items():
            where, key = req.get("fields", {}).get(name, ["query", name])
            if where == "path":
                path = path.replace("{%s}" % key, quote(mf.render_scalar(value), safe=""))
            elif where == "query":
                query[key] = mf.render_scalar(value)
            else:
                body[key] = value
        for name, field in req.get("body_from_inputs", {}).items():
            raw = Path(input_paths[name]).read_bytes()
            body[field] = json.loads(raw.decode("utf-8"))
        if "{" in path:
            raise ExecutorUnavailable("unfilled path parameter")
        full = (u.path.rstrip("/") + path) + ("?" + urlencode(query) if query else "")
        headers = {"Accept": "application/json", "User-Agent": "openconsensus-tools/1"}
        cred = tool.get("api", {}).get("credential")
        if cred:
            if not self.credentials_dir:
                raise ExecutorUnavailable("credential required but no credentials directory configured")
            secret = (self.credentials_dir / (tool["id"] + ".token")).read_text(encoding="utf-8").strip()
            headers[cred.get("header", "Authorization")] = cred.get("prefix", "Bearer ") + secret
        data = None
        if body or req["method"] in ("POST", "PUT", "PATCH"):
            data = json.dumps(body, ensure_ascii=False).encode()
            headers["Content-Type"] = "application/json"
        conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(u.hostname, u.port, timeout=self.timeout)
        start = time.monotonic()
        try:
            conn.request(req["method"], full, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(MAX_RESPONSE + 1)
            status = resp.status
        except (OSError, http.client.HTTPException) as exc:
            return {"ok": False, "error": "request failed: " + type(exc).__name__}, \
                {"wall_ms": int((time.monotonic() - start) * 1000), "cpu_ms": 0, "out_bytes": 0}
        finally:
            conn.close()
        usage = {"wall_ms": int((time.monotonic() - start) * 1000), "cpu_ms": 0, "out_bytes": 0}
        if len(raw) > MAX_RESPONSE:
            return {"ok": False, "error": "response too large", "http": status}, usage
        if 300 <= status < 400:
            return {"ok": False, "error": "redirect refused", "http": status}, usage
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else None
        except (UnicodeError, ValueError):
            payload = {"text": raw[:2000].decode("utf-8", "replace")}
        return {"ok": 200 <= status < 300, "http": status, "data": payload,
                **({} if 200 <= status < 300 else {"error": "http %d" % status})}, usage


class McpExecutor:
    def __init__(self, timeout=30):
        self.timeout = timeout

    def run(self, tool, op_id, params, input_paths=None):
        op = tool["operations"][op_id]
        cfg = tool["mcp"]
        program = shutil.which(cfg["command"][0], path=SAFE_PATH + os.pathsep + os.path.dirname(os.sys.executable))
        if not program:
            raise ExecutorUnavailable("MCP server program not installed")
        argv = [program] + list(cfg["command"][1:])
        env = {"PATH": SAFE_PATH, "LANG": "C.UTF-8"}
        start = time.monotonic()
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=env, start_new_session=(os.name == "posix"))
        timer = threading.Timer(self.timeout, proc.kill)
        timer.start()
        try:
            rpc = _Rpc(proc)
            rpc.call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "openconsensus-tools", "version": "1"}})
            rpc.notify("notifications/initialized")
            listed = rpc.call("tools/list", {}).get("tools", [])
            found = {t.get("name"): t for t in listed}
            name = op["tool"]
            if name not in found:
                return {"ok": False, "error": "tool no longer offered by the server"}, self._usage(start)
            sha = hashlib.sha256(mf.canonical(found[name].get("inputSchema") or {}).encode()).hexdigest()
            if sha != cfg.get("pins", {}).get(name):
                return {"ok": False, "error": "tool schema changed since review (pin mismatch)"}, self._usage(start)
            result = rpc.call("tools/call", {"name": name, "arguments": params})
            texts = [c.get("text", "") for c in result.get("content", []) if c.get("type") == "text"]
            text = "\n".join(texts)[:8000]
            return {"ok": not result.get("isError"), "data": {"text": text},
                    **({"error": "tool reported an error"} if result.get("isError") else {})}, self._usage(start)
        except (OSError, ValueError, KeyError) as exc:
            return {"ok": False, "error": "mcp failure: " + type(exc).__name__}, self._usage(start)
        finally:
            timer.cancel()
            proc.kill()
            proc.wait()

    @staticmethod
    def _usage(start):
        return {"wall_ms": int((time.monotonic() - start) * 1000), "cpu_ms": 0, "out_bytes": 0}


class _Rpc:
    def __init__(self, proc):
        self.proc, self.next_id = proc, 1

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()

    def call(self, method, params):
        rid = self.next_id
        self.next_id += 1
        self.proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
                               + "\n").encode())
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline(MAX_RESPONSE)
            if not line:
                raise ValueError("server closed")
            msg = json.loads(line)
            if msg.get("id") == rid:
                if "error" in msg:
                    raise ValueError("rpc error")
                return msg.get("result") or {}
