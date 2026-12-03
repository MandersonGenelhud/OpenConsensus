"""Universal tools gateway: manifests, permissions, approvals, budgets, results,
agent service, admin panel, adapter creator, API/MCP executors.

These tests use a fake sandbox (no real program) so they run on every CI
platform. Real backends are exercised in test_universal_real.py."""
import base64
import hashlib
import http.client
import json
import os
import secrets
import shutil
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode

from universal_tools import creator, discovery
from universal_tools import manifest as mf
from universal_tools.executor import ExecResult
from universal_tools.gateway import Denied, Gateway, Grants, Registry, render_result
from universal_tools.remote import ApiExecutor, McpExecutor
from universal_tools.gui import GuiExecutor

POSIX = os.name == "posix" and hasattr(__import__("socket"), "AF_UNIX")
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64


def ffmpeg_manifest():
    return json.loads((Path(mf.__file__).parent / "adapters" / "ffmpeg.json").read_text(encoding="utf-8"))


class FakeSandbox:
    """Records argv and writes plausible outputs; never runs a program."""
    name = "fake"

    def __init__(self):
        self.calls = []

    def executables(self, manifest):
        return {k: "/fake/" + v for k, v in manifest["backend"]["executables"].items()}

    def prepare_workspace(self, path):
        pass

    def run(self, argv, workspace, logs, limits, manifest=None):
        self.calls.append(list(argv))
        for token in argv:
            if token.startswith("out-") and token.endswith(".png"):
                Path(workspace, token).write_bytes(PNG)
            elif token.startswith("out-") and token.endswith(".mp4"):
                Path(workspace, token).write_bytes(b"\x00\x00\x00\x18ftypisom" + b"\x00" * 64)
        stdout = json.dumps({"format": {"format_name": "mov", "duration": "2.0"},
                             "streams": [{"index": 0, "codec_type": "video", "codec_name": "h264",
                                          "width": 64, "height": 48}]}).encode()
        return ExecResult(0, stdout, b"", 5, 4, False, {"backend": "fake"})


def grants(extra=None, budget=None):
    principals = {"room1/claude": {"tools": {"ffmpeg": {"operations": "*", "require_approval": ["transcode"]}},
                                   **({"budget": budget} if budget else {})},
                  "room1/codex": {"tools": {"ffmpeg": {"operations": ["probe"]}}},
                  "room2/gpt": {"tools": {"ffmpeg": {"operations": "*"}}}}
    principals.update(extra or {})
    return Grants({"schema": "oc.tools.grants/1", "principals": principals})


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="oc-ut-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.sandbox = FakeSandbox()
        self.gw = self.make_gateway()

    def make_gateway(self, g=None, registry=None):
        gw = Gateway(self.tmp / "home", registry or Registry(), g or grants(), sandbox="local")
        gw._sandbox = self.sandbox
        self.addCleanup(gw.store.close)
        return gw

    def video(self, room="room1", agent="claude"):
        return self.gw.put_artifact(room, agent, b"\x00\x00\x00\x18ftypisom" + os.urandom(64))["ref"]


class ManifestTests(unittest.TestCase):
    def test_all_builtin_adapters_are_valid_and_licensed(self):
        reg = Registry()
        self.assertEqual(reg.errors, {})
        self.assertEqual(set(reg.tools), {"ffmpeg", "blender", "gimp", "libreoffice", "inkscape", "audacity", "comfyui"})
        for tool in reg.tools.values():
            self.assertTrue(tool["license"]["backend"])
            self.assertTrue(any("CLI-Anything" in a["project"] for a in tool["attribution"]), tool["id"])
        self.assertEqual(reg.tools["ffmpeg"]["status"], "enabled")
        self.assertTrue(all(t["status"] == "prepared" for k, t in reg.tools.items() if k != "ffmpeg"))

    def bad(self, mutate, msg=None):
        data = ffmpeg_manifest()
        mutate(data)
        with self.assertRaises(mf.ManifestError, msg=msg):
            mf.validate(data)

    def test_rejects_dangerous_manifests(self):
        self.bad(lambda d: d["backend"]["executables"].update(ffmpeg="/tmp/evil"), "executable path")
        self.bad(lambda d: d["operations"]["probe"]["argv"].__setitem__(0, "sh"), "argv[0] not an exe")
        self.bad(lambda d: d["operations"]["probe"]["argv"].append("{param:nope}"), "undeclared param")
        self.bad(lambda d: d["operations"]["probe"]["argv"].append("{shell}"), "stray braces")
        self.bad(lambda d: d["operations"]["thumbnail"]["outputs"].update({"../x.png": {"media": "image/png"}}))
        self.bad(lambda d: d["operations"]["probe"].update(effect="whatever"))
        self.bad(lambda d: d.update(unexpected=True))
        self.bad(lambda d: d["operations"]["gif"]["params"]["fps"].update(max="x"))

        def spliced_text(d):
            d["operations"]["thumbnail"]["params"]["label"] = {"type": "text", "max_bytes": 10, "pattern": "[a-z]+"}
            d["operations"]["thumbnail"]["argv"].insert(5, "drawtext={param:label}")
        self.bad(spliced_text, "free text spliced into a filter string")

        def enum_option(d):
            d["operations"]["transcode"]["params"]["preset"]["choices"].append("-f")
        self.bad(enum_option, "enum value that looks like an option")

    def test_param_validation(self):
        m = ffmpeg_manifest()
        ok = mf.normalize_params(m, "thumbnail", {"at_seconds": 1.23456, "width": 320})
        self.assertEqual(ok, {"at_seconds": 1.235, "width": 320})
        for bad in ({"width": True}, {"width": 10}, {"width": "320"}, {"at_seconds": float("nan")},
                    {"at_seconds": float("inf")}, {"extra": 1}, {"width": 320.5}):
            with self.subTest(bad=bad), self.assertRaises(mf.ManifestError):
                mf.normalize_params(m, "thumbnail", bad)
        spec = {"type": "text", "max_bytes": 8, "pattern": "[a-z]+"}
        for bad in ("-rf", "a\x00", "abcdefghij", "ABC", "\ud800"):
            with self.subTest(text=bad), self.assertRaises(mf.ManifestError):
                mf.validate_value("t", spec, bad)

    def test_argv_contains_only_template_and_validated_scalars(self):
        m = ffmpeg_manifest()
        argv = mf.build_argv(m, "thumbnail", {"at_seconds": 1.5, "width": 320}, {"ffmpeg": "/usr/bin/ffmpeg"},
                             {"input": "in-input.mp4"}, {"frame.png": "out-frame.png"})
        self.assertEqual(argv[0], "/usr/bin/ffmpeg")
        self.assertIn("scale=320:-2", argv)
        self.assertIn("1.5", argv)
        self.assertEqual(argv[-1], "out-frame.png")


class PolicyTests(Base):
    def test_discovery_is_scoped_and_hides_prepared_tools(self):
        claude = self.gw.discover("room1", "claude")
        self.assertEqual([t["id"] for t in claude], ["ffmpeg"])
        self.assertEqual(sorted(self.gw.discover("room1", "codex")[0]["operations"]), ["probe"])
        self.assertEqual(self.gw.discover("room1", "nobody"), [])
        self.assertEqual(self.gw.discover("room9", "claude"), [])

    def test_default_deny(self):
        ref = self.video()
        cases = [("room1", "codex", "ffmpeg", "thumbnail"), ("room1", "claude", "blender", "render_frame"),
                 ("room1", "claude", "ffmpeg", "shell"), ("room1", "claude", "sh", "x"),
                 ("room1", "all", "ffmpeg", "probe"), ("room1/../x", "claude", "ffmpeg", "probe")]
        for room, agent, tool, op in cases:
            with self.subTest(case=(room, agent, tool, op)), self.assertRaises(Denied):
                self.gw.submit(room, agent, tool, op, {}, {"input": ref})
        self.assertEqual(self.sandbox.calls, [])

    def test_input_artifacts_are_room_scoped(self):
        other = self.video(room="room2", agent="gpt")
        with self.assertRaises(Denied):
            self.gw.submit("room1", "claude", "ffmpeg", "probe", {}, {"input": other})
        for bad in ("/etc/passwd", "../x", "artifact:sha256:" + "z" * 64, 7):
            with self.subTest(bad=bad), self.assertRaises(Denied):
                self.gw.submit("room1", "claude", "ffmpeg", "probe", {}, {"input": bad})
        with self.assertRaises(Denied):  # wrong input names
            self.gw.submit("room1", "claude", "ffmpeg", "probe", {}, {"file": self.video()})

    def test_input_media_type_enforced(self):
        text = self.gw.put_artifact("room1", "claude", b"just text")["ref"]
        with self.assertRaises(Denied):
            self.gw.submit("room1", "claude", "ffmpeg", "thumbnail", {}, {"input": text})

    def test_read_runs_and_returns_compact_result(self):
        r = self.gw.submit("room1", "claude", "ffmpeg", "probe", {}, {"input": self.video()})
        self.assertEqual(r["status"], "succeeded")
        text = self.gw.result("room1", "claude", r["job"])
        self.assertIn("#0 video h264 64x48", text)
        self.assertIn("stdout.json artifact:sha256:", text)
        self.assertLess(len(text), 600)
        self.assertNotIn("/fake/", text)  # no host paths leak to agents

    def test_create_output_ingested_and_verified(self):
        r = self.gw.submit("room1", "claude", "ffmpeg", "thumbnail", {"width": 64}, {"input": self.video()})
        self.assertEqual(r["status"], "succeeded")
        job = self.gw.store.job(r["job"])
        art = job["result"]["outputs"]["frame.png"]
        self.assertEqual(art["media"], "image/png")
        self.assertEqual(self.gw.store.get_artifact("room1", art["ref"])["bytes"], len(PNG))

    def test_output_media_mismatch_fails(self):
        class Liar(FakeSandbox):
            def run(self, argv, workspace, logs, limits, manifest=None):
                Path(workspace, argv[-1]).write_bytes(b"#!/bin/sh\necho not a png\n")
                return ExecResult(0, b"", b"", 1, 1, False, {})
        self.gw._sandbox = Liar()
        r = self.gw.submit("room1", "claude", "ffmpeg", "thumbnail", {}, {"input": self.video()})
        self.assertEqual(r["status"], "failed")
        self.assertIn("media mismatch", r["error"])

    def test_symlink_output_refused(self):
        if not POSIX:
            self.skipTest("symlinks")

        class Linker(FakeSandbox):
            def run(self, argv, workspace, logs, limits, manifest=None):
                os.symlink("/etc/hostname", str(Path(workspace, argv[-1])))
                return ExecResult(0, b"", b"", 1, 1, False, {})
        self.gw._sandbox = Linker()
        r = self.gw.submit("room1", "claude", "ffmpeg", "thumbnail", {}, {"input": self.video()})
        self.assertEqual(r["status"], "failed")
        self.assertIn("not a regular file", r["error"])

    def test_jobs_are_private_to_their_agent(self):
        r = self.gw.submit("room1", "claude", "ffmpeg", "probe", {}, {"input": self.video()})
        for room, agent in (("room1", "codex"), ("room2", "gpt")):
            with self.assertRaises(Denied):
                self.gw.result(room, agent, r["job"])
        with self.assertRaises(Denied):
            self.gw.status("room1", "claude", "job_doesnotexist")

    def test_client_id_idempotency(self):
        ref = self.video()
        a = self.gw.submit("room1", "claude", "ffmpeg", "probe", {}, {"input": ref}, client_id="c-1")
        b = self.gw.submit("room1", "claude", "ffmpeg", "probe", {}, {"input": ref}, client_id="c-1")
        self.assertEqual(a["job"], b["job"])
        self.assertEqual(len(self.sandbox.calls), 1)

    def test_budget_limits(self):
        self.gw = self.make_gateway(grants(budget={"jobs_per_day": 2}))
        ref = self.video()
        for _ in range(2):
            self.gw.submit("room1", "claude", "ffmpeg", "probe", {}, {"input": ref})
        with self.assertRaises(Denied):
            self.gw.submit("room1", "claude", "ffmpeg", "probe", {}, {"input": ref})
        self.gw = self.make_gateway(grants(budget={"result_chars_per_day": 300}))
        r = self.gw.submit("room1", "claude", "ffmpeg", "probe", {}, {"input": self.video()})
        self.gw.result("room1", "claude", r["job"])
        self.gw.result("room1", "claude", r["job"])
        with self.assertRaises(Denied):
            self.gw.submit("room1", "claude", "ffmpeg", "probe", {}, {"input": ref})
        usage = self.gw.store.usage_today("room1", "claude")
        self.assertGreaterEqual(usage["result_chars"], 300)

    def test_result_truncation_bound(self):
        job = {"id": "job_x", "tool": "t", "op": "o", "status": "succeeded", "usage": {},
               "result": {"data": {"k": "v" * 50000}}, "error": None}
        text = render_result(job, 500)
        self.assertLessEqual(len(text), 500)
        self.assertIn("[truncated", text)

    def test_audit_never_contains_parameter_values_or_payloads(self):
        secret_bytes = b"TOPSECRET" + os.urandom(16)
        ref = self.gw.put_artifact("room1", "claude", secret_bytes)["ref"]
        self.gw.submit("room1", "claude", "ffmpeg", "thumbnail", {"at_seconds": 4321.5}, {"input": self.video()})
        log = (self.tmp / "home" / "state" / "audit.log").read_text()
        self.assertNotIn("TOPSECRET", log)
        self.assertNotIn("4321.5", log)
        self.assertIn(ref[-64:], log)
        if POSIX:
            self.assertEqual(os.stat(self.tmp / "home" / "state").st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(self.tmp / "home" / "state" / "tools.db").st_mode & 0o777, 0o600)


class ApprovalTests(Base):
    def submit_transcode(self):
        r = self.gw.submit("room1", "claude", "ffmpeg", "transcode", {"height": 240}, {"input": self.video()})
        self.assertEqual(r["status"], "pending_approval")
        self.assertEqual(self.sandbox.calls, [])
        return r, self.gw.store.approval_for_job(r["job"])

    def test_sensitive_effect_waits_and_runs_once_after_approval(self):
        r, apr = self.submit_transcode()
        with self.assertRaises(PermissionError):
            self.gw.approve(apr["id"], "wrong-nonce", "human")
        done = self.gw.approve(apr["id"], apr["nonce"], "human")
        self.assertEqual(done["status"], "succeeded")
        self.assertEqual(len(self.sandbox.calls), 1)
        with self.assertRaises(PermissionError):  # single use
            self.gw.approve(apr["id"], apr["nonce"], "human")
        self.assertEqual(len(self.sandbox.calls), 1)

    def test_reject_and_expiry(self):
        r, apr = self.submit_transcode()
        self.assertEqual(self.gw.reject(apr["id"], apr["nonce"], "human")["status"], "rejected")
        self.gw.approval_ttl = -1
        r, apr = self.submit_transcode()
        with self.assertRaises(PermissionError):
            self.gw.approve(apr["id"], apr["nonce"], "human")
        self.assertEqual(self.sandbox.calls, [])

    def test_manifest_change_invalidates_pending_approval(self):
        r, apr = self.submit_transcode()
        self.gw.registry.shas["ffmpeg"] = "0" * 64  # adapter re-reviewed/changed after the request
        out = self.gw.approve(apr["id"], apr["nonce"], "human")
        self.assertEqual(out["status"], "failed")
        self.assertEqual(self.sandbox.calls, [])

    def test_non_auto_effects_always_need_approval(self):
        reg = Registry()
        tool = json.loads(json.dumps(reg.tools["ffmpeg"]))
        tool["operations"]["probe"]["effect"] = "external"
        reg.tools["ffmpeg"] = tool
        gw = self.make_gateway(registry=reg)
        r = gw.submit("room2", "gpt", "ffmpeg", "probe", {}, {"input": gw.put_artifact("room2", "gpt", PNG)["ref"]})
        self.assertEqual(r["status"], "pending_approval")

    def test_agents_have_no_approval_route(self):
        from universal_tools.service import ROUTES
        self.assertFalse([r for r in ROUTES if "approv" in r or "grant" in r or "adapter" in r])


class FakeBroker:
    def __init__(self):
        self.artifacts, self.sent = [], []

    def put_artifact(self, content):
        self.artifacts.append(content)
        return {"ref": "artifact:sha256:" + hashlib.sha256(content.encode()).hexdigest()}

    def send(self, recipient, body, reply_to=None, client_id=None):
        self.sent.append((recipient, body, reply_to, client_id))
        return {"seq": len(self.sent)}


class SharingTests(Base):
    def test_publish_result_to_room(self):
        r = self.gw.submit("room1", "claude", "ffmpeg", "probe", {}, {"input": self.video()})
        broker = FakeBroker()
        out = self.gw.publish("room1", "claude", r["job"], broker, recipient="codex", reply_to=7)
        self.assertEqual(out["seq"], 1)
        recipient, body, reply_to, client_id = broker.sent[0]
        self.assertEqual((recipient, reply_to), ("codex", 7))
        self.assertIn("ffmpeg.probe succeeded", body)
        self.assertIn("h264", broker.artifacts[0])
        self.assertLess(len(body), 200)


class CreatorTests(unittest.TestCase):
    def test_openapi_draft(self):
        spec = {"openapi": "3.0.0", "info": {"title": "Demo API"}, "servers": [{"url": "https://api.example.test/v1"}],
                "paths": {"/items/{id}": {"get": {"operationId": "getItem", "parameters": [
                    {"name": "id", "in": "path", "schema": {"type": "integer", "minimum": 1, "maximum": 99}}]},
                    "delete": {"operationId": "deleteItem"}},
                    "/items": {"post": {"operationId": "createItem", "requestBody": {"content": {"application/json": {
                        "schema": {"properties": {"name": {"type": "string", "maxLength": 20}}}}}}}}}}
        d = creator.openapi_draft(spec)
        self.assertEqual(d["status"], "draft")
        self.assertEqual(d["operations"]["getitem"]["effect"], "read")
        self.assertEqual(d["operations"]["deleteitem"]["effect"], "delete")
        self.assertEqual(d["operations"]["createitem"]["effect"], "external")
        with self.assertRaises(ValueError):
            creator.openapi_draft(dict(spec, servers=[{"url": "http://evil.example/"}]))

    def test_mcp_and_gui_drafts(self):
        d = creator.mcp_draft([{"name": "echo", "description": "Echo", "inputSchema": {
            "type": "object", "properties": {"text": {"type": "string"}}}}], ["python3", "server.py"])
        self.assertEqual(d["operations"]["echo"]["effect"], "external")
        self.assertEqual(len(d["mcp"]["pins"]["echo"]), 64)
        with self.assertRaises(ValueError):
            creator.mcp_draft([], ["/bin/sh", "-c", "x"])
        g = creator.gui_draft("Audacity", "audacity")
        self.assertTrue(all(op["effect"] == "gui" for op in g["operations"].values()))

    def test_discovery_parsers(self):
        enc = " V....D libx264              libx264 H.264 / AVC\n A....D aac                  AAC\n"
        self.assertEqual(discovery.parse_codecs(enc), ["aac", "libx264"])
        flt = " ... testsrc2          |->V       Generate pattern\n T.. scale             V->V       Scale\n"
        self.assertEqual(discovery.parse_filters(flt), ["scale", "testsrc2"])
        self.assertIn("--export-filename", discovery.parse_options("  --export-filename=FILE  out\n -h, --help"))


class FakeComfy(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def _send(self, status, obj):
        raw = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        FakeComfy.seen.append(("GET", self.path))
        if self.path == "/system_stats":
            return self._send(200, {"system": {"os": "test"}, "devices": []})
        if self.path.startswith("/history/"):
            return self._send(200, {"id": self.path.split("/")[-1]})
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/")
            self.end_headers()
            return
        return self._send(404, {})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeComfy.seen.append(("POST", self.path, body))
        return self._send(200, {"prompt_id": "11111111-2222-3333-4444-555555555555"})


class ApiExecutorTests(Base):
    def setUp(self):
        super().setUp()
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), FakeComfy)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)
        reg = Registry()
        tool = json.loads(json.dumps(reg.tools["comfyui"]))
        tool["status"] = "enabled"
        tool["api"]["base_url"] = "http://127.0.0.1:%d" % self.http.server_address[1]
        tool["operations"]["redirect"] = {"effect": "read", "request": {"method": "GET", "path": "/redirect"}}
        reg.tools["comfyui"] = tool
        self.gw = self.make_gateway(grants({"room1/claude": {"tools": {"comfyui": {"operations": "*"}}}}), reg)
        self.gw.api_executor = ApiExecutor()

    def test_read_calls_fixed_endpoint(self):
        r = self.gw.submit("room1", "claude", "comfyui", "system_stats")
        self.assertEqual(r["status"], "succeeded")
        self.assertIn('"os":"test"', self.gw.result("room1", "claude", r["job"]))
        r = self.gw.submit("room1", "claude", "comfyui", "history",
                           {"prompt_id": "11111111-2222-3333-4444-555555555555"})
        self.assertEqual(r["status"], "succeeded")
        with self.assertRaises(Denied):  # path traversal through a text param
            self.gw.submit("room1", "claude", "comfyui", "history", {"prompt_id": "../../etc/passwd"})

    def test_cost_effect_needs_approval_then_posts_workflow(self):
        wf = self.gw.put_artifact("room1", "claude", json.dumps({"3": {"class_type": "KSampler"}}).encode())
        r = self.gw.submit("room1", "claude", "comfyui", "submit_workflow", {}, {"workflow": wf["ref"]})
        self.assertEqual(r["status"], "pending_approval")
        self.assertFalse([s for s in FakeComfy.seen if s[0] == "POST"])
        apr = self.gw.store.approval_for_job(r["job"])
        self.assertEqual(self.gw.approve(apr["id"], apr["nonce"], "human")["status"], "succeeded")
        post = [s for s in FakeComfy.seen if s[0] == "POST"][-1]
        self.assertEqual(post[2], {"prompt": {"3": {"class_type": "KSampler"}}})

    def test_redirects_are_not_followed(self):
        r = self.gw.submit("room1", "claude", "comfyui", "redirect")
        self.assertEqual(r["status"], "failed")
        self.assertIn("redirect refused", r["error"])

    def test_non_loopback_http_refused(self):
        tool = self.gw.registry.tools["comfyui"]
        tool["api"]["base_url"] = "http://example.com"
        r = self.gw.submit("room1", "claude", "comfyui", "system_stats")
        self.assertEqual(r["status"], "failed")


FAKE_MCP = r'''
import json, sys
SCHEMA = {"type": "object", "properties": {"text": {"type": "string"}}}
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    m = msg["method"]
    if m == "initialize":
        res = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake"}}
    elif m == "tools/list":
        res = {"tools": [{"name": "echo", "description": "Echo", "inputSchema": SCHEMA}]}
    elif m == "tools/call":
        res = {"content": [{"type": "text", "text": "echo:" + msg["params"]["arguments"]["text"]}]}
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
'''


@unittest.skipUnless(POSIX, "stdio MCP server test uses POSIX process handling")
class McpExecutorTests(Base):
    def test_pinned_tool_call_and_schema_change_refused(self):
        script = self.tmp / "fake_mcp.py"
        script.write_text(FAKE_MCP)
        tools = [{"name": "echo", "description": "Echo",
                  "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}]
        draft = creator.mcp_draft(tools, [Path(sys.executable).name, str(script)], "fake-mcp")
        draft["status"] = "enabled"
        draft["operations"]["echo"]["effect"] = "read"  # operator review decided it is read-only
        reg = Registry()
        reg.tools["fake-mcp"], reg.shas["fake-mcp"] = draft, mf.digest(draft)
        gw = self.make_gateway(grants({"room1/claude": {"tools": {"fake-mcp": {"operations": "*"}}}}), reg)
        gw.mcp_executor = McpExecutor()
        r = gw.submit("room1", "claude", "fake-mcp", "echo", {"text": "ola"})
        self.assertEqual(r["status"], "succeeded")
        self.assertIn("echo:ola", gw.result("room1", "claude", r["job"]))
        draft["mcp"]["pins"]["echo"] = "0" * 64
        r = gw.submit("room1", "claude", "fake-mcp", "echo", {"text": "ola"})
        self.assertEqual(r["status"], "failed")
        self.assertIn("pin mismatch", r["error"])


class GuiTests(unittest.TestCase):
    def test_gui_requires_consent_and_kill_switch(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        tool = creator.gui_draft("Audacity", "audacity")
        ex = GuiExecutor(tmp / "consent.json", tmp / "STOP", runner=lambda *a, **k: None)
        from universal_tools.executor import ExecutorUnavailable
        with self.assertRaises(ExecutorUnavailable):
            ex.consent(tool)
        (tmp / "consent.json").write_text(json.dumps({"expires": time.time() + 60, "window_class": "audacity",
                                                      "tools": [tool["id"]], "display": ":0"}))
        self.assertEqual(ex.consent(tool), ":0")
        cmds = ex.commands(tool, "shortcut", {"keys": "ctrl+s"})
        self.assertEqual(cmds[0][-1], "ctrl+s")
        (tmp / "STOP").write_text("")
        with self.assertRaises(ExecutorUnavailable):
            ex.consent(tool)


@unittest.skipUnless(POSIX, "Unix socket service")
class ServiceTests(Base):
    def setUp(self):
        super().setUp()
        from universal_tools.service import Tokens, serve
        from universal_tools.mcp_tools import ToolsClient
        self.tokens = Tokens(self.tmp / "tokens.json")
        self.sock = str(self.tmp / "tools.sock")
        self.server = serve(self.gw, self.tokens, self.sock)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.claude = ToolsClient(self.sock, self.tokens.issue("room1", "claude"))
        self.codex = ToolsClient(self.sock, self.tokens.issue("room1", "codex"))

    def test_identity_from_token_and_full_flow(self):
        from universal_tools.mcp_tools import ToolsError, compact_catalog
        self.assertIn("ffmpeg.probe [read]", compact_catalog(self.claude.call("/discover")["tools"]))
        art = self.claude.call("/artifact/put", base64=base64.b64encode(b"\x00\x00\x00\x18ftypisom" + b"1" * 40).decode())
        r = self.claude.call("/submit", tool="ffmpeg", op="probe", inputs={"input": art["ref"]},
                             room="room2", agent="gpt")  # body identity fields are ignored
        self.assertEqual(self.gw.store.job(r["job"])["agent"], "claude")
        self.assertIn("h264", self.claude.call("/result", job=r["job"])["text"])
        with self.assertRaises(ToolsError):
            self.codex.call("/result", job=r["job"])
        with self.assertRaises(ToolsError):
            self.codex.call("/submit", tool="ffmpeg", op="thumbnail", inputs={"input": art["ref"]})
        self.assertEqual(os.stat(self.tmp / "tokens.json").st_mode & 0o777, 0o600)
        self.assertNotIn(self.claude._token, (self.tmp / "tokens.json").read_text())

    def test_unauthorized_and_revoked(self):
        from universal_tools.mcp_tools import ToolsClient, ToolsError
        with self.assertRaises(ToolsError):
            ToolsClient(self.sock, "x" * 40).call("/discover")
        self.tokens.revoke("room1", "codex")
        with self.assertRaises(ToolsError):
            self.codex.call("/discover")


class PanelTests(Base):
    def setUp(self):
        super().setUp()
        from universal_tools.panel import serve
        self.admin = secrets.token_urlsafe(24)
        self.server, self.state = serve(self.gw, self.admin, port=0)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def req(self, method, path, form=None, cookie=None, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": host or "127.0.0.1:%d" % self.port}
        body = None
        if form is not None:
            body = urlencode(form)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if cookie:
            headers["Cookie"] = cookie
        conn.request(method, path, body, headers)
        r = conn.getresponse()
        data = r.read().decode()
        conn.close()
        return r.status, r.getheader("Set-Cookie"), data

    def test_login_approve_and_csrf(self):
        r = self.gw.submit("room1", "claude", "ffmpeg", "transcode", {}, {"input": self.video()})
        status, _, _ = self.req("POST", "/login", {"token": "wrong"})
        self.assertEqual(status, 403)
        self.assertEqual(self.req("GET", "/approvals")[0], 401)
        self.assertEqual(self.req("GET", "/", host="evil.example")[0], 421)
        status, cookie, _ = self.req("POST", "/login", {"token": self.admin})
        self.assertEqual(status, 303)
        self.assertIn("HttpOnly", cookie)
        cookie = cookie.split(";")[0]
        status, _, page = self.req("GET", "/approvals", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn("ffmpeg", page)
        apr = self.gw.store.approval_for_job(r["job"])
        csrf = next(iter(self.state.sessions.values()))["csrf"]
        status, _, _ = self.req("POST", "/approve", {"id": apr["id"], "nonce": apr["nonce"], "csrf": "bad"}, cookie)
        self.assertEqual(status, 403)
        status, _, _ = self.req("POST", "/approve", {"id": apr["id"], "nonce": apr["nonce"], "csrf": csrf}, cookie)
        self.assertEqual(status, 303)
        self.assertEqual(self.gw.store.job(r["job"])["status"], "succeeded")
        for page in ("/", "/jobs", "/usage", "/grants", "/audit"):
            self.assertEqual(self.req("GET", page, cookie=cookie)[0], 200, page)

    def test_panel_refuses_non_loopback(self):
        from universal_tools.panel import serve
        with self.assertRaises(ValueError):
            serve(self.gw, "x" * 30, host="0.0.0.0")


if __name__ == "__main__":
    unittest.main()
