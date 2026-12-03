"""FrameChain studio: parser, orchestrator, reviews, import queue, agent socket, real FFmpeg render.

Only synthetic scripts are used here (invented text, no commercial material).
"""
import base64
import http.client
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from framechain import media, motion, roteiro  # noqa: E402
from framechain.studio import LEASE_S, Refused, Studio  # noqa: E402

SCRIPT = """# Synthetic test scripts

## 3. Scripts

### Dia 1 · seg 01/01 · 18:00 · Fábrica
**Objetivo:** test. **Público:** testers.
- **Gancho (0–3 s):** Did you know 100% of tests pass?
- **Cenas:**
  - 0:00–0:03 · texto grande · fala o gancho · TELA: 100% PASS?
  - 0:03–0:12 · B-roll do laboratório · "The lab runs every test." · THE LAB
  - 0:12–0:22 · bicicleta numa estrada de terra · "A bike on a dirt road." · R$ 10 · 7 DIAS
  - 0:22–0:27 · tela do painel (dados fictícios) · "The panel shows each step."
  - 0:27–0:30 · CTA · "Comment TEST."
- **Prova:** invented [site] [confirmar].
- **CTA:** Comment TEST
- **Legenda:**
  ```
  Caption line one.
  ```
- **FALTANDO:** nothing real.

### Dia 2 · ter 02/01 · 10:00 · GRAVAR (host)
- **Gancho:** A person must record this.
- **Cenas:**
  - 0:00–0:20 · close · gancho · HOST
  - 0:20–0:25 · B-roll do escritório · "Office."
- Sem documento na tela.

---
## 4. End
"""


def png(path, w, h):
    raw = b"".join(b"\x00" + b"\x80\x40\x20" * w for _ in range(h))

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(raw, 1)) + chunk(b"IEND", b""))
    return path


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class ParserTests(unittest.TestCase):
    def test_parse(self):
        ps = roteiro.parse(SCRIPT)
        self.assertEqual(len(ps), 2)
        p = ps[0]
        self.assertRegex(p["id"], r"^R01-[0-9a-f]{8}$")
        self.assertEqual(p["duration_s"], 30)
        self.assertEqual(p["warnings"], [])
        self.assertEqual([s["source"] for s in p["scenes"]],
                         ["motion_graphics", "archive_broll", "generated", "screen_capture", "motion_graphics"])
        self.assertEqual(p["scenes"][0]["narration"], "Did you know 100% of tests pass?")
        self.assertEqual(p["scenes"][0]["screen_text"], "100% PASS?")
        self.assertEqual(p["scenes"][2]["screen_text"], "R$ 10 · 7 DIAS")
        self.assertEqual(p["scenes"][4]["visual"], "CTA")
        self.assertEqual(p["caption"], "Caption line one.")
        self.assertEqual(p["missing"], ["nothing real."])
        self.assertIn("[site]".strip("[]"), p["tags"])
        self.assertFalse(p["requires_real_footage"])
        q = ps[1]
        self.assertTrue(q["requires_real_footage"])
        self.assertEqual([s["source"] for s in q["scenes"]], ["real_person", "archive_broll"])
        self.assertIn("duração total 25s (formato pede 30 s)", q["warnings"])
        self.assertEqual(q["constraints"], ["Sem documento na tela."])
        self.assertNotEqual(roteiro.parse(SCRIPT.replace("THE LAB", "LAB"))[0]["id"], p["id"])


class StudioTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.clock = Clock()
        self.st = Studio(os.path.join(self.dir, "home"), clock=self.clock)
        self.p = roteiro.parse(SCRIPT)[0]
        self.st.import_project(self.p)
        self.pid = self.p["id"]
        self.agents = {}
        for name, kind, caps in (("gpt", "ai", ["art_direction", "image_generation", "visual_review"]),
                                 ("claude", "ai", ["motion_engineering", "narrative_review"]),
                                 ("ergo", "ai", ["pipeline_review", "motion_engineering"]),
                                 ("gemini", "ai", ["continuity_review"])):
            token = self.st.register_agent(name, kind, "test", caps)
            self.agents[name] = self.st.authenticate(token)

    def tearDown(self):
        self.st.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def by_kind(self, kind, scene=None):
        return [t for t in self.st.tasks(self.pid) if t["kind"] == kind and (scene is None or
                                                                           t["scene_id"].endswith(scene))]

    def deliver_json(self, agent, task, result):
        self.st.complete(agent, task["task"]["id"], {}, result)

    def test_budget_gate_and_holds(self):
        self.st.plan(self.pid)
        art = self.by_kind("art_direction")[0]
        self.assertEqual((art["status"], art["held_reason"]), ("held", "budget"))
        held = {t["kind"] for t in self.st.human_queue(self.pid)}
        self.assertEqual(held, {"art_direction", "import_broll", "import_screen"})
        self.assertIsNone(self.st.claim(self.agents["gpt"]))
        self.st.set_budget(self.pid, 0.40)
        self.assertEqual(self.by_kind("art_direction")[0]["status"], "held")  # 0.50 > 0.40
        self.st.set_budget(self.pid, 1.0)
        self.assertEqual(self.by_kind("art_direction")[0]["status"], "ready")
        with self.assertRaises(Refused):
            self.st.plan(self.pid)

    def test_capabilities_leases_and_retries(self):
        self.st.plan(self.pid)
        self.st.set_budget(self.pid, 5)
        self.assertIsNone(self.st.claim(self.agents["claude"]))  # nothing it can do yet
        t = self.st.claim(self.agents["gpt"])
        self.assertEqual(t["task"]["kind"], "art_direction")
        with self.assertRaises(Refused):
            self.st.complete(self.agents["claude"], t["task"]["id"], {}, {})
        self.clock.t += LEASE_S + 1
        self.st.tick()
        row = self.st.task(t["task"]["id"])
        self.assertEqual((row["status"], row["attempts"]), ("ready", 1))
        for _ in range(2):
            t = self.st.claim(self.agents["gpt"])
            self.st.fail(self.agents["gpt"], t["task"]["id"], "provider error")
        self.assertEqual(self.st.task(t["task"]["id"])["status"], "dead")

    def run_art(self):
        self.st.plan(self.pid)
        self.st.set_budget(self.pid, 5)
        t = self.st.claim(self.agents["gpt"])
        self.deliver_json(self.agents["gpt"], t, {"palette": ["#123456"]})
        tid = t["task"]["id"]
        with self.assertRaises(Refused):  # producer cannot review
            self.st.review(self.agents["gpt"], tid, "narrative_review", "approve", "ok", {"checks": []})
        with self.assertRaises(Refused):  # text-only consensus is not enough
            self.st.review(self.agents["claude"], tid, "narrative_review", "approve", "looks fine", {})
        self.assertEqual(self.st.review(self.agents["claude"], tid, "narrative_review", "approve", "fits the hook",
                                        {"checks": ["palette present"]}), "approved")
        return tid

    def test_review_reject_reopens_only_that_task(self):
        art = self.run_art()
        kf = self.by_kind("keyframes", "S03")[0]
        self.assertEqual(kf["status"], "ready")
        t = self.st.claim(self.agents["gpt"], kinds=["keyframes"])
        bad = self.st.put_artifact(self.pid, png(os.path.join(self.dir, "sq.png"), 64, 64), "test")
        with self.assertRaises(Refused):  # not 9:16
            self.st.complete(self.agents["gpt"], t["task"]["id"], {"start": bad["sha256"]})
        good = self.st.put_artifact(self.pid, png(os.path.join(self.dir, "v.png"), 1080, 1920), "test")
        self.st.complete(self.agents["gpt"], t["task"]["id"], {"start": good["sha256"]}, cost_actual_usd=0.03)
        status = self.st.review(self.agents["gemini"], kf["id"], "continuity_review", "reject",
                                "bike changes colour", {"frames": ["start"], "sha256": good["sha256"]})
        self.assertEqual(status, "rejected")
        row = self.st.task(kf["id"])
        self.assertEqual((row["status"], row["version"]), ("ready", 2))
        self.assertEqual(row["payload"]["feedback"][0]["text"], "bike changes colour")
        self.assertEqual(self.st.task(art)["status"], "approved")  # upstream untouched
        self.assertEqual(self.st.project(self.pid)["spent_usd"], 0.03)
        costs = {c["producer"]: c["usd"] for c in self.st.costs()}
        self.assertEqual(costs.get("gpt"), 0.0)  # current version not yet delivered again

    def test_manifest_review_and_framechain(self):
        self.run_art()
        # scene 2 needs archive B-roll: manual import queue
        imp = self.by_kind("import_broll", "S02")[0]
        with self.assertRaises(Refused):
            self.st.finish_import(imp["id"])
        self.st.import_file(imp["id"], "start", png(os.path.join(self.dir, "b.png"), 1080, 1920), note="archive")
        self.st.finish_import(imp["id"])
        self.assertEqual(self.st.task(imp["id"])["status"], "approved")
        man = self.by_kind("motion_manifest", "S03")[0]
        self.assertEqual(man["status"], "blocked")  # waits for its keyframes
        m2 = self.by_kind("motion_manifest", "S02")[0]
        self.assertEqual(m2["status"], "ready")
        ctx = self.st.claim(self.agents["claude"], kinds=["motion_manifest"])
        self.assertEqual(ctx["task"]["id"], self.by_kind("motion_manifest", "S01")[0]["id"])
        ctx2 = self.st.claim(self.agents["claude"], kinds=["motion_manifest"])
        self.assertEqual(ctx2["task"]["id"], m2["id"])
        self.assertIn("import_broll", ctx2["inputs"])
        scene = ctx2["task"]["payload"]["scene"]
        bad = motion.draft_manifest(scene)
        bad["duration_s"] = 3
        with self.assertRaises(Refused):
            self.deliver_json(self.agents["claude"], ctx2, bad)
        good = motion.draft_manifest(scene, start_image=ctx2["inputs"]["import_broll"]["outputs"]["start"])
        self.deliver_json(self.agents["claude"], ctx2, good)
        with self.assertRaises(Refused):  # lacks the pipeline_review capability
            self.st.review(self.agents["gemini"], m2["id"], "pipeline_review", "approve", "ok", {"checks": [1]})
        self.assertEqual(self.st.review(self.agents["ergo"], m2["id"], "pipeline_review", "approve",
                                        "duration and engine consistent", {"checks": ["duration", "engine"]}),
                         "approved")
        self.assertEqual(self.by_kind("motion_render", "S02")[0]["status"], "ready")
        refs = self.st.framechain_refs(self.pid, self.p["scenes"][2]["id"])
        self.assertEqual(refs["previous_scene"], self.p["scenes"][1]["id"])
        self.assertIn("import_broll.start", refs["previous_frames"])

    def test_artifact_quota(self):
        from framechain import studio as studio_mod
        path = png(os.path.join(self.dir, "q.png"), 1080, 1920)
        old = studio_mod.MAX_PROJECT_BYTES
        studio_mod.MAX_PROJECT_BYTES = os.path.getsize(path) + 10
        try:
            self.st.put_artifact(self.pid, path, origin="test")
            with self.assertRaises(Refused):
                self.st.put_artifact(self.pid, png(os.path.join(self.dir, "q2.png"), 1080, 1921), origin="test")
        finally:
            studio_mod.MAX_PROJECT_BYTES = old

    def test_scene_source_decision(self):
        sid = self.p["scenes"][1]["id"]
        self.st.set_scene_source(sid, "generated")
        self.st.plan(self.pid)
        self.assertEqual(len(self.by_kind("keyframes")), 2)
        with self.assertRaises(Refused):
            self.st.set_scene_source(sid, "archive_broll")

    def test_manifest_rules(self):
        scene = dict(self.p["scenes"][2], source="generated")
        m = motion.draft_manifest(scene)
        m["engine"] = {"id": "runway", "category": "image_to_video"}
        self.assertIn("image_to_video needs a start image", motion.validate_manifest(m, scene))
        m["engine"] = {"id": "nova_reel", "category": "image_to_video"}
        self.assertIn("engine nova_reel is retired", motion.validate_manifest(m, scene))
        m["engine"] = {"id": "ffmpeg_kenburns", "category": "image_to_video"}
        self.assertIn("engine ffmpeg_kenburns does not do image_to_video", motion.validate_manifest(m, scene))
        self.assertEqual(motion.select_engine("image_to_video"), "comfyui")
        self.assertNotEqual(motion.select_engine("image_to_video", allow_paid=True), "nova_reel")
        self.assertEqual(motion.select_engine("compositing"), "ffmpeg_kenburns")


class _FakeAgent:
    """Stands in for the orchestrator socket: records what the worker sends."""

    def __init__(self):
        self.calls = []

    def call(self, route, body=None):
        self.calls.append((route, body))
        return {"ok": True}


class _FakeErgo:
    """Local OpenAI-compatible endpoint (no network, no paid call)."""

    def __init__(self, reply):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        outer, self.requests = self, []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append((self.path, dict(self.headers), body))
                raw = json.dumps({"choices": [{"message": {"content": reply}}],
                                  "usage": {"prompt_tokens": 1000, "completion_tokens": 2000}}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = "http://127.0.0.1:%d/v1" % self.srv.server_port

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class ErgoWorkerTests(unittest.TestCase):
    def rv(self, manifest_change=None):
        scene = roteiro.parse(SCRIPT)[0]["scenes"][0]
        manifest = motion.draft_manifest(scene, start_image="ab" * 32)
        manifest.update(manifest_change or {})
        return {"task": {"id": "t1", "payload": {"scene": scene}, "result": manifest}}

    def run_review(self, reply, base_kwargs, manifest_change=None):
        from framechain import workers
        fake = _FakeErgo(reply)
        try:
            agent = _FakeAgent()
            kwargs = dict(base_kwargs)
            if kwargs.pop("bedrock", False):
                w = workers.ErgoWorker(agent, log=lambda *_: None)
                w.api.base = fake.base  # same request shape, local endpoint instead of Bedrock
            else:
                w = workers.ErgoWorker(agent, base=fake.base, log=lambda *_: None, **kwargs)
            w.review(self.rv(manifest_change), "pipeline_review")
            return agent.calls[-1][1], fake.requests[-1]
        finally:
            fake.close()

    def test_bedrock_request_and_cost(self):
        sent, (path, headers, body) = self.run_review(
            '{"verdict": "approve", "reasons": "duration matches", "checks": ["duration"]}', {"bedrock": True})
        self.assertEqual(path, "/v1/chat/completions")
        self.assertEqual(headers["Authorization"], "Bearer proxy-injected")  # key only via the proxy
        self.assertEqual(body["model"], "global.amazon.ergo-1.0")
        self.assertEqual(body["reasoning_effort"], "medium")
        self.assertGreaterEqual(body["max_completion_tokens"], 8192)
        self.assertNotIn("temperature", body)
        self.assertEqual(sent["verdict"], "approve")
        self.assertAlmostEqual(sent["cost_usd"], (1000 * 1.0 + 2000 * 3.0) / 1e6)  # US$ 1 / 3 per 1M
        self.assertTrue(sent["evidence"]["usage"]["price_verified"])

    def test_self_hosted_sampling_and_code_checks_win(self):
        sent, (_, _, body) = self.run_review('{"verdict": "approve", "reasons": "fine"}', {},
                                             manifest_change={"duration_s": 1})
        self.assertEqual(body["model"], "Amazon-FMR/Ergo")
        self.assertEqual((body["temperature"], body["top_p"]), (1.0, 0.99))
        self.assertNotIn("reasoning_effort", body)
        self.assertEqual(sent["verdict"], "reject")  # the model cannot cancel an automatic error
        self.assertEqual(sent["cost_usd"], 0.0)
        self.assertFalse(sent["evidence"]["usage"]["price_verified"])

    def test_invalid_reply_is_a_rejection(self):
        sent, _ = self.run_review("not json at all", {})
        self.assertEqual(sent["verdict"], "reject")
        self.assertIn("not valid JSON", sent["reasons"])


def _unix_ok():
    from universal_tools.service import UnixServer
    return hasattr(socket, "AF_UNIX") and UnixServer is not None


@unittest.skipUnless(_unix_ok(), "Unix sockets only")
class ServiceTests(unittest.TestCase):
    def test_socket_agent_flow(self):
        from framechain.service import serve
        d = tempfile.mkdtemp()
        st = Studio(os.path.join(d, "home"))
        try:
            p = roteiro.parse(SCRIPT)[0]
            st.import_project(p)
            st.plan(p["id"])
            st.set_budget(p["id"], 5)
            token = st.register_agent("gpt", "ai", "test", ["art_direction"])
            sock = os.path.join(d, "s.sock")
            server = serve(st, sock)
            threading.Thread(target=server.serve_forever, daemon=True).start()

            def call(path, body, tok=token):
                c = http.client.HTTPConnection("localhost")
                c.sock = socket.socket(socket.AF_UNIX)
                c.sock.connect(sock)
                c.request("POST", path, json.dumps(body), {"Authorization": "Bearer " + tok,
                                                          "Content-Type": "application/json"})
                r = c.getresponse()
                return r.status, json.loads(r.read())

            self.assertEqual(call("/whoami", {}, tok="x" * 30)[0], 401)
            self.assertEqual(call("/whoami", {"agent": "admin"})[1]["id"], "gpt")
            status, body = call("/claim", {})
            tid = body["task"]["task"]["id"]
            status, art = call("/artifact/put", {"task": tid, "base64": base64.b64encode(b'{"a":1}').decode()})
            self.assertEqual(status, 200)
            # attacks found by the local attack simulation of 2026-12-03, kept as regressions
            for forged in (-100, "nan", "inf", 1e9):  # a negative cost would unlock the budget gate
                self.assertEqual(call("/complete", {"task": tid, "outputs": {"bible": art["sha256"]},
                                                    "result": {"ok": 1}, "cost_actual_usd": forged})[0], 403)
            self.assertEqual(st.project(p["id"])["spent_usd"], 0)
            c = http.client.HTTPConnection("localhost")
            c.sock = socket.socket(socket.AF_UNIX)
            c.sock.connect(sock)
            c.request("POST", "/claim", b"[" * 100000 + b"]" * 100000, {"Authorization": "Bearer " + token})
            self.assertEqual(c.getresponse().status, 400)  # deeply nested JSON: clean 400, no dropped thread
            self.assertEqual(call("/complete", {"task": tid, "outputs": {"bible": art["sha256"]},
                                                "result": {"ok": 1}})[0], 200)
            self.assertEqual(st.task(tid)["status"], "review")
            self.assertEqual(call("/review", {"task": tid, "capability": "narrative_review", "verdict": "approve",
                                              "reasons": "x", "evidence": {"checks": [1]}})[0], 403)
            self.assertTrue(st.agents()[0]["connected"])
            from framechain import service
            hung = []
            for _ in range(service.MAX_CONNECTIONS + 20):  # stalled clients cannot spawn unbounded threads
                h = socket.socket(socket.AF_UNIX)
                try:
                    h.connect(sock)
                    h.send(b"POST /whoami HTTP/1.1\r\n")
                except OSError:
                    pass
                hung.append(h)
            time.sleep(0.5)
            self.assertLessEqual(threading.active_count(), service.MAX_CONNECTIONS + 8)
            for h in hung:
                h.close()
            time.sleep(0.5)
            # the stalled requests carried no token and came from this same account: it is now blocked
            status, body = call("/whoami", {})
            self.assertEqual(status, 429)
            self.assertGreater(body["retry_after_s"], 0)
            server.shutdown()
            server.server_close()
        finally:
            st.close()
            shutil.rmtree(d, ignore_errors=True)


class GuardTests(unittest.TestCase):
    """Brute force and stolen tokens (oc_guard, shared by the broker and the studio)."""

    def test_thousand_guesses_block_the_source_and_start_a_lockdown(self):
        import oc_guard
        clock, alerts = Clock(), []
        g = oc_guard.AuthGuard(clock=clock, alert=lambda kind, **d: alerts.append(kind))
        g.success("uid:1000")  # a legitimate agent that worked before the attack
        refused = 0
        for i in range(1000):  # 1000 attempts from 50 different accounts (20 each)
            src = "uid:%d" % (2000 + i % 50)
            if g.check(src):
                refused += 1
                continue
            g.failure(src)
        self.assertEqual(refused, 500)  # after its 10th failure each account is refused, even if it guessed right
        self.assertIn("source_blocked", alerts)
        for i in range(2000):  # keep hammering until the global threshold is crossed
            src = "uid:%d" % (5000 + i)
            if not g.check(src):
                g.failure(src)
        self.assertIn("lockdown", alerts)
        self.assertGreater(g.check("uid:9999"), 0)    # strangers wait during the lockdown
        self.assertEqual(g.check("uid:1000"), 0)      # known agents keep working
        st = g.status()
        self.assertGreater(st["lockdown_s"], 0)
        self.assertGreater(st["blocks"], 0)

    def test_blocks_double_and_a_correct_token_does_not_help_while_blocked(self):
        import oc_guard
        clock = Clock()
        g = oc_guard.AuthGuard(per_source=10, base_block=60, clock=clock)
        for _ in range(10):
            g.failure("uid:7")
        first = g.check("uid:7")
        self.assertTrue(55 <= first <= 60)
        clock.t += 61
        self.assertEqual(g.check("uid:7"), 0)
        for _ in range(10):
            g.failure("uid:7")
        self.assertTrue(115 <= g.check("uid:7") <= 120)  # second block: twice as long

    def test_copied_token_is_refused_and_burned(self):
        d = tempfile.mkdtemp()
        st = Studio(os.path.join(d, "home"), clock=Clock())
        try:
            token = st.register_agent("gpt", "ai", "test", ["art_direction"])
            self.assertIsNotNone(st.admit(token, (10, 1000, 1000))[0])   # first use: account 1000 owns it
            self.assertIsNotNone(st.admit(token, (11, 1000, 1000))[0])   # same account, other process: ok
            self.assertEqual(st.admit(token, (99, 1001, 1001)), (None, "foreign_account"))  # copied token
            self.assertEqual(st.admit(token, (12, 1000, 1000)), (None, "compromised"))      # burned for all
            report = st.security_report()
            self.assertEqual(report["agents"][0]["status"], "compromised")
            self.assertIn("security.token_misuse", [e["type"] for e in report["events"]])
            fresh = st.register_agent("gpt", "ai", "test", ["art_direction"], bind_uid=1000)  # rotation
            self.assertIsNone(st.admit(token, (12, 1000, 1000))[0])      # old token stays dead
            self.assertIsNotNone(st.admit(fresh, (12, 1000, 1000))[0])
        finally:
            st.close()
            shutil.rmtree(d, ignore_errors=True)

    def test_expiry_revocation_and_emergency_stop(self):
        d = tempfile.mkdtemp()
        clock = Clock()
        st = Studio(os.path.join(d, "home"), clock=clock)
        try:
            a = st.register_agent("a", "ai", "test", ["art_direction"], ttl_days=1)
            b = st.register_agent("b", "ai", "test", ["art_direction"])
            clock.t += 2 * 86400
            self.assertEqual(st.admit(a, None), (None, "expired"))
            self.assertIsNotNone(st.authenticate(b))
            self.assertEqual(st.revoke_all("drill"), ["a", "b"])
            self.assertEqual(st.admit(b, None), (None, "revoked"))
            self.assertEqual(st.admit("x" * 43, None), (None, "unknown"))
        finally:
            st.close()
            shutil.rmtree(d, ignore_errors=True)


def _render_available():
    if not shutil.which("ffmpeg"):
        return False, "ffmpeg not installed"
    from universal_tools.executor import local_sandbox_available
    return local_sandbox_available()


@unittest.skipUnless(_render_available()[0], "real render: %s" % _render_available()[1])
class RealRenderTests(unittest.TestCase):
    def test_render_vertical_video(self):
        from framechain.assemble import Renderer
        d = tempfile.mkdtemp()
        os.chmod(d, 0o755)
        try:
            p = roteiro.parse(SCRIPT)[0]
            scenes = p["scenes"][:3]
            img = png(os.path.join(d, "bike.png"), 1080, 1920)
            out = os.path.join(d, "out.mp4")
            runs = Renderer("local").render(scenes, out, images={scenes[2]["id"]: img}, label="TEST")
            self.assertTrue(all(r["isolation"]["network"].startswith("netns") for r in runs))
            info = media.probe(out)
            self.assertEqual((info["width"], info["height"]), (1080, 1920))
            self.assertAlmostEqual(info["duration_s"], 22.0, delta=0.1)
            video = [s for s in info["ffprobe"]["streams"] if s["type"] == "video"][0]
            self.assertEqual((video["fps"], video["frames"], video["pix_fmt"]), (30.0, 660, "yuv420p"))
            self.assertTrue(any(s["type"] == "audio" for s in info["ffprobe"]["streams"]))
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
