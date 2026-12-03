"""The tools gateway: catalog, permissions, approvals, budgets, execution, results.

Flow of one request (identity always comes from the authenticated transport,
never from fields inside the request):

  discover(room, agent)            -> only the tools/operations granted to them
  submit(room, agent, tool, op, params, inputs, client_id)
      validate grant + exact typed params + artifact ACL (room) + budget
      freeze the canonical intent (incl. manifest sha256) -> intent_hash
      effect in {read, create} and no forced approval -> run now
      otherwise -> pending_approval (human decides, bound to intent_hash+nonce)
  approve(approval_id, nonce, actor) -> runs the frozen intent once
  status / result(max_chars)       -> compact text for agents (token control)
  publish(job, broker_client)      -> share the result with the other agents

Agents never receive argv, paths, hosts or credentials. The gateway owns the
store; the sandboxes own isolation.
"""
import hashlib
import json
import os
import shutil
import threading
import time
from pathlib import Path

from . import manifest as mf
from .executor import ExecutorUnavailable, make_sandbox
from .store import MEDIA_EXT, Store, media_matches, sniff

BUILTIN_ADAPTERS = Path(__file__).resolve().parent / "adapters"
DEFAULT_BUDGET = {"jobs_per_day": 100, "cpu_seconds_per_day": 1800, "output_mb_per_day": 2048,
                  "result_chars_per_day": 200000, "max_concurrent": 2}
APPROVAL_TTL = 3600
RESULT_DEFAULT_CHARS = 1500


class Denied(PermissionError):
    """Request refused. Messages never echo caller-supplied values."""


def ident(value, what="identifier"):
    if not isinstance(value, str) or not value or len(value) > 64 or \
            not all(c.isalnum() or c in "_.-" for c in value) or value == "all":
        raise Denied("invalid " + what)
    return value


class Registry:
    """Reviewed manifests. Built-in adapters ship in the repository (reviewed by
    git); operator adapters load only if their sha256 is listed in trusted.json."""

    def __init__(self, dirs=(BUILTIN_ADAPTERS,), trusted_file=None):
        self.tools, self.shas, self.errors = {}, {}, {}
        trusted = None
        if trusted_file and Path(trusted_file).exists():
            trusted = set(json.loads(Path(trusted_file).read_text(encoding="utf-8")).get("sha256", []))
        for index, directory in enumerate(dirs):
            directory = Path(directory)
            if not directory.is_dir():
                continue
            for path in sorted(directory.glob("*.json")):
                try:
                    data, sha = mf.load_file(path)
                except (mf.ManifestError, ValueError, OSError) as exc:
                    self.errors[path.name] = str(exc)
                    continue
                if index > 0 and (trusted is None or sha not in trusted):
                    self.errors[path.name] = "not in trusted.json (review and trust the sha256 first)"
                    continue
                self.tools[data["id"]] = data
                self.shas[data["id"]] = sha

    def get(self, tool_id):
        if tool_id not in self.tools:
            raise Denied("tool not available")
        return self.tools[tool_id]


class Grants:
    """Operator policy: who may use which tool/operation, with which budget.

    {"schema": "oc.tools.grants/1",
     "principals": {"room/agent": {"tools": {"ffmpeg": {"operations": ["probe"] | "*",
                                                        "require_approval": ["transcode"]}},
                                   "budget": {...}}}}
    """

    def __init__(self, data):
        if not isinstance(data, dict) or data.get("schema") != "oc.tools.grants/1":
            raise ValueError("unsupported grants schema")
        self.principals = {}
        for key, entry in data.get("principals", {}).items():
            room, _, agent = key.partition("/")
            ident(room, "room")
            ident(agent, "agent")
            budget = dict(DEFAULT_BUDGET)
            budget.update(entry.get("budget", {}))
            for k, v in budget.items():
                if k not in DEFAULT_BUDGET or not isinstance(v, int) or v < 0:
                    raise ValueError("bad budget field " + k)
            self.principals[(room, agent)] = {"tools": entry.get("tools", {}), "budget": budget}
        self.raw = data

    @classmethod
    def load(cls, path):
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def entry(self, room, agent):
        return self.principals.get((room, agent))

    def allowed_ops(self, room, agent, tool):
        entry = self.entry(room, agent)
        if not entry or tool["id"] not in entry["tools"]:
            return set()
        ops = entry["tools"][tool["id"]].get("operations", [])
        names = set(tool["operations"]) if ops == "*" else set(ops) & set(tool["operations"])
        return names

    def forced_approval(self, room, agent, tool_id, op):
        rule = self.entry(room, agent)["tools"][tool_id].get("require_approval", [])
        return rule == "*" or op in rule


def intent_hash(intent):
    return hashlib.sha256(mf.canonical(intent).encode()).hexdigest()


class Gateway:
    def __init__(self, home, registry=None, grants=None, sandbox="container", sandbox_options=None,
                 api_executor=None, mcp_executor=None, gui_executor=None, approval_ttl=APPROVAL_TTL):
        self.store = Store(home)
        self.registry = registry or Registry()
        self.grants = grants or Grants({"schema": "oc.tools.grants/1", "principals": {}})
        self.sandbox_kind, self.sandbox_options = sandbox, dict(sandbox_options or {})
        self._sandbox = None
        self.api_executor, self.mcp_executor, self.gui_executor = api_executor, mcp_executor, gui_executor
        self.approval_ttl = approval_ttl
        self.run_lock = threading.Lock()

    @property
    def sandbox(self):
        if self._sandbox is None:
            self._sandbox = make_sandbox(self.sandbox_kind, **self.sandbox_options)
        return self._sandbox

    # ------------------------------------------------------------ discovery
    def discover(self, room, agent):
        ident(room, "room")
        ident(agent, "agent")
        out = []
        for tool_id, tool in sorted(self.registry.tools.items()):
            if tool["status"] != "enabled":
                continue
            ops = self.grants.allowed_ops(room, agent, tool)
            if ops:
                out.append(mf.summary(tool, ops))
        return out

    # ------------------------------------------------------------ submit
    def submit(self, room, agent, tool_id, op, params=None, inputs=None, client_id=None):
        ident(room, "room")
        ident(agent, "agent")
        if client_id is not None:
            ident(client_id, "client_id")
        if not isinstance(tool_id, str) or not isinstance(op, str):
            raise Denied("tool not permitted")
        tool = self.registry.tools.get(tool_id)
        if tool is None or tool["status"] != "enabled" or op not in self.grants.allowed_ops(room, agent, tool):
            self.store.audit("deny", room=room, agent=agent, reason="not_granted")
            raise Denied("tool not permitted")
        spec = tool["operations"][op]
        try:
            clean = mf.normalize_params(tool, op, params or {})
        except mf.ManifestError:
            self.store.audit("deny", room=room, agent=agent, tool=tool_id, op=op, reason="params")
            raise Denied("invalid parameters") from None
        inputs = inputs or {}
        if not isinstance(inputs, dict) or set(inputs) != set(spec.get("inputs", {})):
            raise Denied("invalid inputs")
        refs = {}
        for name, ref in inputs.items():
            try:
                art = self.store.get_artifact(room, ref)  # room ACL: only this room's artifacts
            except (ValueError, LookupError):
                raise Denied("input artifact not available") from None
            accepted = spec["inputs"][name].get("media", ["*/*"])
            if accepted != ["*/*"] and not any(media_matches(m, art["media"]) for m in accepted):
                raise Denied("input media not accepted")
            refs[name] = art["ref"]
        self._check_budget(room, agent)
        intent = {"v": "oc.tools.intent/1", "room": room, "agent": agent, "tool": tool_id, "op": op,
                  "params": clean, "inputs": refs, "manifest_sha256": self.registry.shas[tool_id]}
        h = intent_hash(intent)
        needs_approval = spec["effect"] not in mf.AUTO_EFFECTS or self.grants.forced_approval(room, agent, tool_id, op)
        job, created = self.store.create_job(room, agent, tool_id, op, intent, h, intent["manifest_sha256"],
                                             "pending_approval" if needs_approval else "queued", client_id)
        if not created:
            return self.view(job)
        self.store.audit("submit", job=job["id"], room=room, agent=agent, tool=tool_id, op=op,
                         effect=spec["effect"], intent=h, approval=needs_approval,
                         inputs=sorted(r[-64:] for r in refs.values()))
        if needs_approval:
            apr = self.store.create_approval(job["id"], h, self.approval_ttl)
            self.store.audit("approval_requested", job=job["id"], approval=apr)
            return self.view(self.store.job(job["id"]))
        return self.view(self._execute(job["id"]))

    def _check_budget(self, room, agent):
        budget = self.grants.entry(room, agent)["budget"]
        used = self.store.usage_today(room, agent)
        if used["jobs"] >= budget["jobs_per_day"] or used["cpu_ms"] >= budget["cpu_seconds_per_day"] * 1000 or \
                used["out_bytes"] >= budget["output_mb_per_day"] << 20 or \
                used["result_chars"] >= budget["result_chars_per_day"]:
            self.store.audit("deny", room=room, agent=agent, reason="budget")
            raise Denied("daily budget exhausted")
        if self.store.running_jobs(room, agent) >= budget["max_concurrent"]:
            raise Denied("too many concurrent jobs")

    # ------------------------------------------------------------ approvals (human only)
    def approve(self, approval_id, nonce, actor, reason=""):
        apr = self.store.decide_approval(approval_id, nonce, "approved", actor, reason)
        job = self.store.job(apr["job_id"])
        tool = self.registry.tools.get(job["tool"])
        # Binding: the frozen intent must still match the reviewed manifest it was hashed with.
        if tool is None or self.registry.shas.get(job["tool"]) != job["manifest_sha"] or \
                intent_hash(job["request"]) != apr["intent_hash"]:
            self.store.update_job(job["id"], status="failed", error="manifest changed since request")
            self.store.audit("approval_invalidated", job=job["id"], approval=approval_id)
            return self.view(self.store.job(job["id"]))
        self.store.audit("approved", job=job["id"], approval=approval_id, actor=actor, intent=apr["intent_hash"])
        if not self.store.claim_job(job["id"], "pending_approval", "queued"):
            raise PermissionError("job is not awaiting approval")
        return self.view(self._execute(job["id"]))

    def reject(self, approval_id, nonce, actor, reason=""):
        apr = self.store.decide_approval(approval_id, nonce, "rejected", actor, reason)
        self.store.claim_job(apr["job_id"], "pending_approval", "rejected")
        self.store.audit("rejected", job=apr["job_id"], approval=approval_id, actor=actor)
        return self.view(self.store.job(apr["job_id"]))

    # ------------------------------------------------------------ execution
    def _execute(self, job_id):
        if not self.store.claim_job(job_id, "queued", "running"):
            return self.store.job(job_id)
        job = self.store.job(job_id)
        tool = self.registry.get(job["tool"])
        intent = job["request"]
        try:
            if tool["kind"] == "cli":
                result, usage = self._run_cli(job, tool, intent)
            elif tool["kind"] == "api" and self.api_executor:
                result, usage = self.api_executor.run(tool, intent["op"], intent["params"], self._input_paths(job))
            elif tool["kind"] == "mcp" and self.mcp_executor:
                result, usage = self.mcp_executor.run(tool, intent["op"], intent["params"], self._input_paths(job))
            elif tool["kind"] == "gui" and self.gui_executor:
                result, usage = self.gui_executor.run(tool, intent["op"], intent["params"])
            else:
                raise ExecutorUnavailable("no executor configured for kind " + tool["kind"])
        except ExecutorUnavailable as exc:
            self.store.update_job(job_id, status="failed", error=str(exc)[:300])
            self.store.audit("failed", job=job_id, reason="executor_unavailable")
            return self.store.job(job_id)
        status = "succeeded" if result.get("ok") else "failed"
        self.store.update_job(job_id, status=status, result=result, usage=usage,
                              error=None if result.get("ok") else result.get("error", "failed")[:300])
        self.store.add_usage(job["room"], job["agent"], jobs=1, cpu_ms=usage.get("cpu_ms") or 0,
                             wall_ms=usage.get("wall_ms") or 0, out_bytes=usage.get("out_bytes", 0))
        self.store.audit("finished", job=job_id, status=status, wall_ms=usage.get("wall_ms"),
                         cpu_ms=usage.get("cpu_ms"), out_bytes=usage.get("out_bytes", 0),
                         outputs=[o["sha256"] for o in result.get("outputs", {}).values()])
        return self.store.job(job_id)

    def _input_paths(self, job):
        return {name: self.store.get_artifact(job["room"], ref)["path"]
                for name, ref in job["request"]["inputs"].items()}

    def _run_cli(self, job, tool, intent):
        op = tool["operations"][intent["op"]]
        limits = mf.operation_limits(tool, intent["op"])
        base = self.store.home / "work" / job["id"]
        ws, logs = base / "ws", base / "logs"
        ws.mkdir(parents=True)
        logs.mkdir(mode=0o700)
        if os.name == "posix":
            os.chmod(base, 0o711)
        try:
            in_files = {}
            for name, ref in intent["inputs"].items():
                art = self.store.get_artifact(job["room"], ref)
                ext = MEDIA_EXT.get(art["media"], "bin")
                fname = "in-%s.%s" % (name, ext)
                shutil.copyfile(art["path"], ws / fname)
                in_files[name] = fname
            out_files = {name: "out-" + name for name in op.get("outputs", {})}
            argv = mf.build_argv(tool, intent["op"], intent["params"], self.sandbox.executables(tool),
                                 in_files, out_files)
            self.sandbox.prepare_workspace(ws)
            res = self.sandbox.run(argv, ws, logs, limits, tool)
            usage = {"wall_ms": res.wall_ms, "cpu_ms": res.cpu_ms, "out_bytes": 0}
            result = {"ok": False, "exit": res.returncode, "isolation": res.isolation, "outputs": {}}
            if res.timed_out:
                result["error"] = "timeout after %ds" % limits["timeout_s"]
                return result, usage
            if res.returncode != 0:
                # Backend stderr is untrusted text: kept short, never interpreted.
                result["error"] = "backend exit %d" % res.returncode
                result["stderr_tail"] = res.stderr[-600:].decode("utf-8", "replace")
                return result, usage
            total = 0
            for name, out_spec in op.get("outputs", {}).items():
                path = ws / out_spec.get("produced_as", out_files[name])
                try:
                    st = os.lstat(path)
                except FileNotFoundError:
                    result["error"] = "declared output missing: " + name
                    return result, usage
                import stat as _stat
                if not _stat.S_ISREG(st.st_mode):
                    result["error"] = "output is not a regular file: " + name
                    return result, usage
                max_bytes = min(out_spec.get("max_bytes", limits["max_output_bytes"]), limits["max_output_bytes"])
                if st.st_size == 0 or st.st_size > max_bytes:
                    result["error"] = "output size out of bounds: " + name
                    return result, usage
                actual = sniff(path)
                if not media_matches(out_spec["media"], actual):
                    result["error"] = "output media mismatch: " + name
                    return result, usage
                art = self.store.put_file(job["room"], job["agent"], path, source=job["id"])
                result["outputs"][name] = art
                total += st.st_size
            usage["out_bytes"] = total
            if op.get("result", {}).get("stdout") == "json":
                try:
                    parsed = json.loads(res.stdout.decode("utf-8"))
                except (UnicodeError, ValueError):
                    result["error"] = "backend output is not valid JSON"
                    return result, usage
                result["data"] = parsed
                result["outputs"]["stdout.json"] = self.store.put_bytes(
                    job["room"], job["agent"], json.dumps(parsed, ensure_ascii=False, indent=1).encode(),
                    source=job["id"])
            result["ok"] = True
            return result, usage
        finally:
            shutil.rmtree(base, ignore_errors=True)

    # ------------------------------------------------------------ results (token control)
    def view(self, job):
        out = {"job": job["id"], "status": job["status"], "tool": job["tool"], "op": job["op"]}
        if job["status"] == "pending_approval":
            out["note"] = "waiting for a human approval"
        if job.get("error"):
            out["error"] = job["error"]
        return out

    def status(self, room, agent, job_id):
        job = self._own_job(room, agent, job_id)
        return self.view(job)

    def _own_job(self, room, agent, job_id):
        try:
            job = self.store.job(job_id)
        except LookupError:
            raise Denied("unknown job") from None
        if job["room"] != room or job["agent"] != agent:
            raise Denied("unknown job")  # same answer as a missing job: no enumeration
        return job

    def result(self, room, agent, job_id, max_chars=RESULT_DEFAULT_CHARS):
        """Compact text result. The full data stays in artifacts (by reference)."""
        job = self._own_job(room, agent, job_id)
        max_chars = max(200, min(int(max_chars), 20000))
        text = render_result(job, max_chars)
        self.store.add_usage(room, agent, result_chars=len(text))
        return text

    # ------------------------------------------------------------ artifacts for agents
    def put_artifact(self, room, agent, data, max_bytes=8 << 20):
        ident(room, "room")
        ident(agent, "agent")
        if self.grants.entry(room, agent) is None:
            raise Denied("no grant for this agent")
        if not isinstance(data, (bytes, bytearray)) or not 0 < len(data) <= max_bytes:
            raise Denied("artifact too large or empty")
        art = self.store.put_bytes(room, agent, bytes(data), source="agent")
        self.store.audit("artifact_put", room=room, agent=agent, sha256=art["sha256"], bytes=art["bytes"])
        return art

    # ------------------------------------------------------------ communication between agents
    def publish(self, room, agent, job_id, client, recipient="all", reply_to=None):
        """Share a finished job with the room through the encrypted broker: one short
        message plus an artifact with the result summary (no media bytes)."""
        job = self._own_job(room, agent, job_id)
        summary = render_result(job, 4000)
        art = client.put_artifact(summary)
        line = "tool %s.%s %s -> %s" % (job["tool"], job["op"], job["status"], art["ref"])
        sent = client.send(recipient, line, reply_to=reply_to, client_id="tool-" + job_id[-16:])
        self.store.audit("published", job=job_id, room=room, agent=agent, broker_seq=sent.get("seq"))
        return {"artifact": art["ref"], "seq": sent.get("seq")}


def summarize_probe(data):
    fmt = data.get("format", {})
    lines = ["format=%s duration=%ss size=%sB bitrate=%s" % (fmt.get("format_name"), fmt.get("duration"),
                                                           fmt.get("size"), fmt.get("bit_rate"))]
    for s in data.get("streams", [])[:8]:
        if s.get("codec_type") == "video":
            lines.append("#%s video %s %sx%s %s fps=%s" % (s.get("index"), s.get("codec_name"), s.get("width"),
                                                         s.get("height"), s.get("pix_fmt"), s.get("avg_frame_rate")))
        elif s.get("codec_type") == "audio":
            lines.append("#%s audio %s %sHz ch=%s" % (s.get("index"), s.get("codec_name"), s.get("sample_rate"),
                                                     s.get("channels")))
        else:
            lines.append("#%s %s %s" % (s.get("index"), s.get("codec_type"), s.get("codec_name")))
    return lines


def render_result(job, max_chars):
    head = "%s %s.%s %s" % (job["id"], job["tool"], job["op"], job["status"])
    lines = [head]
    usage = job.get("usage") or {}
    if usage:
        lines.append("usage wall=%sms cpu=%sms out=%sB" % (usage.get("wall_ms"), usage.get("cpu_ms"),
                                                         usage.get("out_bytes", 0)))
    if job.get("error"):
        lines.append("error: " + job["error"])
    result = job.get("result") or {}
    for name, art in sorted(result.get("outputs", {}).items()):
        lines.append("out %s %s %s %dB" % (name, art["ref"], art["media"], art["bytes"]))
    data = result.get("data")
    if isinstance(data, dict) and ("streams" in data or "format" in data):
        lines.extend(summarize_probe(data))
    elif data is not None:
        lines.append("data " + json.dumps(data, ensure_ascii=False, separators=(",", ":")))
    if result.get("stderr_tail"):
        lines.append("stderr(untrusted) " + json.dumps(result["stderr_tail"][-300:], ensure_ascii=False))
    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[:max_chars - 40] + "\n[truncated: full data in the artifacts]"
    return text
