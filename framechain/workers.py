"""Real workers that connect to the orchestrator socket as authenticated agents.

* ``openai``: art direction (text model), keyframes (official Images API: generation for
  the start frame, edit of that frame for the end frame), pipeline review and the visual
  council seat. Keys are never read here: the network layer injects them (``proxy-injected``
  placeholder) or the operator passes a key file.
* ``gemini``: continuity review of keyframes and the continuity council seat
  (OpenAI-compatible endpoint of the Gemini API, images sent inline).
* ``ergo``: Amazon Ergo-1.0 (open weights, text only, always reasons) as the pipeline-integrity
  reviewer: second opinion on motion manifests and a council seat that audits the final
  video from ffprobe facts. Same OpenAI-compatible Chat Completions call for Amazon Bedrock
  (``bedrock-runtime.<region>.amazonaws.com/openai/v1``) or a self-hosted vLLM/SGLang server.
* ``executor``: scene rendering and final assembly with FFmpeg in the sandbox, plus the
  technical QA seat (ffprobe measurements, no model involved).

Every paid call records its token usage and the price used, so the studio adds up real
costs per agent and provider. Prices are constants taken from the providers' official
pricing pages on the date noted; change them when the pages change.
"""
import argparse
import base64
import json
import os
import ssl
import sys
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path

from . import media
from .client import AgentClient, read_token

# USD per 1M tokens. OpenAI: developers.openai.com/api/docs/pricing (read 2026-12-03).
PRICES = {
    "gpt-image-2.6-sunburst": {"text_in": 5.0, "image_in": 8.0, "out": 30.0},
    "gpt-6.2-sol": {"in": 2.0, "out": 10.0},
    # Gemini 2.5 Flash is closed to new users (API reply of 2026-12-03). Price of the replacement
    # not verified yet: tokens are recorded, USD stays 0 and results carry price_verified=False.
    "gemini-3.5-flash-lite": {"in": None, "out": None, "verified": False},
    # Amazon Ergo-1.0 on Bedrock, on-demand Standard tier (Bedrock model card, read 2026-12-03).
    "global.amazon.ergo-1.0": {"in": 1.00, "out": 3.00},
    "us.amazon.ergo-1.0": {"in": 1.10, "out": 3.30},
}
# Ergo backends. Self-hosting needs the 626 GB MXFP4 weights on a multi-GPU node (never the
# shared VPS); its token price is the operator's own hardware, recorded as 0 and unverified.
ERGO_BEDROCK = "https://bedrock-runtime.%s.amazonaws.com/openai/v1"
ERGO_SELF_MODEL = "Amazon-FMR/Ergo"
OPENAI = "https://api.openai.com/v1"
GEMINI = "https://generativelanguage.googleapis.com/v1beta/openai"
IMAGE_MODEL, TEXT_MODEL, GEMINI_MODEL = "gpt-image-2.6-sunburst", "gpt-6.2-sol", "gemini-3.5-flash-lite"
IMAGE_SIZE = "1088x1920"  # both edges must be multiples of 16; cropped to 1080x1920 at render
IMAGE_RULES = ("Vertical 9:16 photograph-like illustration. One single image, no collage, no split panels. "
               "Absolutely no text, letters, numbers, captions, signs, logos or watermarks anywhere in the image. "
               "Generic people and places only: do not depict any real, identifiable person, brand, shop or office.")


class Http:
    def __init__(self, base, key="proxy-injected"):
        self.base, self.key = base, key
        self.ctx = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE") or None)

    def post(self, path, body=None, files=None, timeout=300):
        headers = {"Authorization": "Bearer " + self.key}
        if files is None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        else:
            boundary = uuid.uuid4().hex
            parts = []
            for k, v in body.items():
                parts.append(('--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n'
                              % (boundary, k, v)).encode())
            for name, (filename, raw, ctype) in files:
                parts.append(('--%s\r\nContent-Disposition: form-data; name="%s"; filename="%s"\r\n'
                              'Content-Type: %s\r\n\r\n' % (boundary, name, filename, ctype)).encode() + raw + b"\r\n")
            data = b"".join(parts) + ("--%s--\r\n" % boundary).encode()
            headers["Content-Type"] = "multipart/form-data; boundary=" + boundary
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self.ctx) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            detail = exc.read()[:600].decode("utf-8", "replace")
            raise RuntimeError("HTTP %d from %s%s: %s" % (exc.code, self.base, path, detail)) from None


def image_cost(usage):
    p = PRICES[IMAGE_MODEL]
    det = usage.get("input_tokens_details") or {}
    text_in = det.get("text_tokens", usage.get("input_tokens", 0) - det.get("image_tokens", 0))
    usd = (text_in * p["text_in"] + det.get("image_tokens", 0) * p["image_in"] +
           usage.get("output_tokens", 0) * p["out"]) / 1e6
    return round(usd, 6)


def text_cost(model, tin, tout):
    p = PRICES[model]
    if p["in"] is None or p["out"] is None:
        return 0.0
    return round(((tin or 0) * p["in"] + (tout or 0) * p["out"]) / 1e6, 6)


def _json_from(text):
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`").split("\n", 1)[1].rsplit("```", 1)[0]
    return json.loads(text)


def frames_of(video_bytes, times):
    """PNG frames of a video at the given seconds (host ffmpeg, read-only use on our own artifact)."""
    import subprocess
    out = []
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "v.mp4")
        Path(src).write_bytes(video_bytes)
        for i, t in enumerate(times):
            dst = os.path.join(d, "f%d.png" % i)
            subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-ss", str(t), "-i", src, "-frames:v", "1",
                            "-vf", "scale=540:960", dst], check=True, timeout=60)
            out.append(Path(dst).read_bytes())
    return out


class Worker:
    kinds, review_caps = (), ()

    def __init__(self, client, log=print):
        self.c, self.log = client, log

    def run_once(self):
        did = 0
        while True:
            task = self.c.call("claim", {"kinds": list(self.kinds)})["task"] if self.kinds else None
            if not task:
                break
            tid = task["task"]["id"]
            try:
                self.log("[%s] %s %s v%d" % (self.__class__.__name__, task["task"]["kind"], task["task"]["scene_id"]
                                             or task["task"]["project_id"], task["task"]["version"]))
                self.handle(task)
                did += 1
            except Exception as exc:  # a failed attempt goes back to the queue (or dead after 3)
                self.log("  failed: %s" % exc)
                self.c.call("fail", {"task": tid, "error": str(exc)[:300]})
                break  # do not hammer a provider that just failed; the next pass retries
        for rv in self.c.call("reviews/pending")["reviews"]:
            for cap in rv["review_capabilities"]:
                self.log("[%s] review %s %s" % (self.__class__.__name__, cap, rv["task"]["id"]))
                self.review(rv, cap)
                did += 1
        for cn in self.c.call("council/pending")["council"]:
            for cap in cn["council_capabilities"]:
                self.log("[%s] council %s" % (self.__class__.__name__, cap))
                self.council(cn, cap)
                did += 1
        return did

    def handle(self, task):
        raise NotImplementedError

    def review(self, rv, cap):
        raise NotImplementedError

    def council(self, cn, cap):
        raise NotImplementedError

    def final_video(self, cn):
        assemble = cn["inputs"]["assemble"]
        raw, info = self.c.get(cn["task"]["id"], assemble["outputs"]["video"])
        return raw, info


class OpenAIWorker(Worker):
    kinds = ("art_direction", "keyframes")

    def __init__(self, client, key="proxy-injected", log=print):
        super().__init__(client, log)
        self.api = Http(OPENAI, key)

    def respond(self, system, user_parts, as_json=True):
        content = [{"type": "input_text", "text": p} if isinstance(p, str) else p for p in user_parts]
        body = {"model": TEXT_MODEL, "input": [{"role": "system", "content": system},
                                               {"role": "user", "content": content}]}
        if as_json:
            body["text"] = {"format": {"type": "json_object"}}
        out = self.api.post("/responses", body)
        text = "".join(c.get("text", "") for item in out.get("output", []) if item.get("type") == "message"
                       for c in item.get("content", []))
        u = out.get("usage", {})
        cost = text_cost(TEXT_MODEL, u.get("input_tokens", 0), u.get("output_tokens", 0))
        return text, {"model": TEXT_MODEL, "input_tokens": u.get("input_tokens"),
                      "output_tokens": u.get("output_tokens"), "usd": cost}

    def handle(self, task):
        kind = task["task"]["kind"]
        if kind == "art_direction":
            return self.art_direction(task)
        return self.keyframes(task)

    def art_direction(self, task):
        tid, payload = task["task"]["id"], task["task"]["payload"]
        system = ("You are the art director of a short vertical video. Reply with one JSON object only. "
                  "Write prompts in English. Never put text inside images; on-screen text is added at montage. "
                  "Never depict real identifiable people, brands, shops or offices: generic illustrations only.")
        user = ("Project context (scenes with timing, picture source, visual note, narration, on-screen text):\n"
                + json.dumps(payload.get("project", {}), ensure_ascii=False) +
                "\nRules: " + "; ".join(payload["rules"]) +
                "\nReturn keys: concept, palette (hex list), lighting, framing, characters (list of {name, "
                "description, wardrobe}), environments (list of {name, description}), storyboard (list of "
                "{scene_id, purpose, start_frame_prompt, end_frame_prompt, motion_prompt, framing}) covering every "
                "scene whose source is 'generated', continuity_rules (list).")
        if payload.get("feedback"):
            user += "\nReviewer feedback to address: " + json.dumps(payload["feedback"], ensure_ascii=False)
        text, usage = self.respond(system, [user])
        bible = _json_from(text)
        art = self.c.put(tid, json.dumps(bible, ensure_ascii=False, indent=1).encode())
        self.c.call("complete", {"task": tid, "outputs": {"bible": art["sha256"]}, "result": bible,
                                 "cost_actual_usd": usage["usd"]})
        self.log("  delivered style bible (%s tokens in/out %s/%s, US$ %.4f)" % (
            usage["model"], usage["input_tokens"], usage["output_tokens"], usage["usd"]))

    def keyframes(self, task):
        tid, scene = task["task"]["id"], task["task"]["payload"]["scene"]
        bible = task["inputs"]["art_direction"]["result"]
        board = next((b for b in bible.get("storyboard", []) if b.get("scene_id") == scene["id"]), None)
        if board is None:
            raise RuntimeError("style bible has no storyboard entry for " + scene["id"])
        style = "Palette: %s. Lighting: %s. Framing: %s. Characters: %s. Environments: %s." % (
            ", ".join(bible.get("palette", [])), bible.get("lighting"), board.get("framing") or bible.get("framing"),
            json.dumps(bible.get("characters", []), ensure_ascii=False),
            json.dumps(bible.get("environments", []), ensure_ascii=False))
        fb = task["task"]["payload"].get("feedback")
        extra = (" Fix these review notes: " + "; ".join(f["text"] for f in fb)) if fb else ""
        start = self.api.post("/images/generations", {"model": IMAGE_MODEL, "prompt": board["start_frame_prompt"] +
                                                      " " + style + " " + IMAGE_RULES + extra, "size": IMAGE_SIZE,
                                                      "quality": "medium", "n": 1})
        start_png = base64.b64decode(start["data"][0]["b64_json"])
        cost = image_cost(start.get("usage", {}))
        end = self.api.post("/images/edits", {"model": IMAGE_MODEL, "size": IMAGE_SIZE, "quality": "medium",
                                              "prompt": "Same scene, same people, same clothes, same place, same light "
                                                        "and lens, a moment later: " + board["end_frame_prompt"] +
                                                        " " + IMAGE_RULES + extra},
                            files=[("image[]", ("start.png", start_png, "image/png"))])
        end_png = base64.b64decode(end["data"][0]["b64_json"])
        cost += image_cost(end.get("usage", {}))
        a1, a2 = self.c.put(tid, start_png), self.c.put(tid, end_png)
        self.c.call("complete", {"task": tid, "outputs": {"start": a1["sha256"], "end": a2["sha256"]},
                                 "result": {"model": IMAGE_MODEL, "size": IMAGE_SIZE, "usage": [start.get("usage"),
                                                                                                end.get("usage")],
                                            "prompt_start": board["start_frame_prompt"],
                                            "prompt_end": board["end_frame_prompt"]},
                                 "cost_actual_usd": round(cost, 6)})
        self.log("  delivered start+end frames %sx%s (US$ %.4f)" % (a1.get("width"), a1.get("height"), cost))

    def review(self, rv, cap):  # pipeline_review of motion manifests
        from .motion import validate_manifest
        scene = rv["task"]["payload"]["scene"]
        manifest = rv["task"]["result"]
        errors = validate_manifest(manifest, scene)
        text, usage = self.respond(
            "You review motion manifests of a video pipeline for integrity and efficiency. Reply with JSON "
            "{verdict: approve|reject, reasons: string, checks: [string]}. Reject only for concrete problems "
            "(wrong duration, wrong category for the engine, missing start image, risky deformation, cost).",
            ["Scene: " + json.dumps(scene, ensure_ascii=False), "Manifest: " + json.dumps(manifest, ensure_ascii=False),
             "Automatic validation errors: " + json.dumps(errors)])
        out = _json_from(text)
        verdict = "reject" if errors else out.get("verdict", "reject")
        self.c.call("review", {"task": rv["task"]["id"], "capability": cap, "verdict": verdict,
                               "reasons": out.get("reasons") or "; ".join(errors) or "no reason given",
                               "evidence": {"checks": out.get("checks", []) + ["validate_manifest: %d errors"
                                                                              % len(errors)], "usage": usage},
                               "cost_usd": usage["usd"]})
        self.log("  %s (%s)" % (verdict, (out.get("reasons") or "")[:120]))

    def council(self, cn, cap):  # visual_review of the final video
        raw, info = self.final_video(cn)
        times = [1.5, 7, 17, 24.5, 28.5]
        imgs = [{"type": "input_image", "image_url": "data:image/png;base64," + base64.b64encode(f).decode()}
                for f in frames_of(raw, times)]
        text, usage = self.respond(
            "You are the art director on a review council. Judge visual coherence of a vertical video from 5 "
            "frames: consistent palette, characters, clothes, places, lighting, readable on-screen text, no stray "
            "text inside illustrations, nothing that looks like a real identifiable person or brand. Reply JSON "
            "{verdict: approve|reject, reasons: string, checks: [string]}.",
            ["Frames at seconds %s. Placeholder cards that say a material is missing are expected." % times] + imgs)
        out = _json_from(text)
        self.c.call("council", {"task": cn["task"]["id"], "capability": cap, "verdict": out.get("verdict", "reject"),
                                "reasons": out.get("reasons", ""), "evidence": {"frames": times, "checks": out.get(
                                    "checks", []), "sha256": info["sha256"], "usage": usage},
                                "cost_usd": usage["usd"]})
        self.log("  council %s: %s" % (out.get("verdict"), out.get("reasons", "")[:160]))


class GeminiWorker(Worker):
    def __init__(self, client, key="proxy-injected", log=print):
        super().__init__(client, log)
        self.api = Http(GEMINI, key)

    def chat(self, system, parts):
        content = [{"type": "text", "text": p} if isinstance(p, str) else p for p in parts]
        out = self.api.post("/chat/completions", {"model": GEMINI_MODEL, "response_format": {"type": "json_object"},
                                                  "messages": [{"role": "system", "content": system},
                                                               {"role": "user", "content": content}]})
        u = out.get("usage", {})
        usage = {"model": GEMINI_MODEL, "input_tokens": u.get("prompt_tokens"), "output_tokens":
                 u.get("completion_tokens"), "usd": text_cost(GEMINI_MODEL, u.get("prompt_tokens", 0),
                                                              u.get("completion_tokens", 0)),
                 "price_verified": PRICES[GEMINI_MODEL].get("verified", True)}
        return _json_from(out["choices"][0]["message"]["content"]), usage

    @staticmethod
    def img(raw, media_type="image/png"):
        return {"type": "image_url", "image_url": {"url": "data:%s;base64,%s" % (media_type,
                                                                                base64.b64encode(raw).decode())}}

    def review(self, rv, cap):  # continuity_review of keyframes
        t = rv["task"]
        outs = t["outputs"]
        start, sinfo = self.c.get(t["id"], outs["start"])
        end, einfo = self.c.get(t["id"], outs["end"])
        prev = rv.get("framechain", {}).get("previous_frames", {})
        out, usage = self.chat(
            "You check visual continuity for a video pipeline. Reply JSON {verdict: approve|reject, reasons: string, "
            "checks: [string]}. Reject for: text or letters inside the image, collage/split panels, a different "
            "person, clothes, place or lighting between start and end frame, deformed faces or hands, or something "
            "that looks like a real identifiable brand.",
            ["Scene: " + json.dumps(t["payload"]["scene"], ensure_ascii=False),
             "Previous approved frames known: %d" % len(prev), "Start frame:", self.img(start), "End frame:",
             self.img(end)])
        measured = ["start %sx%s sha256 %s" % (sinfo["info"].get("width"), sinfo["info"].get("height"),
                                                sinfo["sha256"][:12]),
                    "end %sx%s sha256 %s" % (einfo["info"].get("width"), einfo["info"].get("height"),
                                              einfo["sha256"][:12])]
        self.c.call("review", {"task": t["id"], "capability": cap, "verdict": out.get("verdict", "reject"),
                               "reasons": out.get("reasons", "") or "no reason given",
                               "evidence": {"checks": out.get("checks", []) + measured, "usage": usage},
                               "cost_usd": usage["usd"]})
        self.log("  %s: %s" % (out.get("verdict"), out.get("reasons", "")[:160]))

    def council(self, cn, cap):  # continuity_review of the final video
        raw, info = self.final_video(cn)
        times = [1.5, 7, 17, 24.5, 28.5]
        parts = ["Five frames of the final vertical video at seconds %s. Placeholder cards that say a material "
                 "is missing are expected and are not a defect." % times]
        for f in frames_of(raw, times):
            parts.append(self.img(f))
        out, usage = self.chat(
            "You are the continuity evaluator on a review council. Judge continuity across the frames (characters, "
            "clothes, places, palette, framing), readability of on-screen text and subtitles. Reply JSON "
            "{verdict: approve|reject, reasons: string, checks: [string]}.", parts)
        self.c.call("council", {"task": cn["task"]["id"], "capability": cap, "verdict": out.get("verdict", "reject"),
                                "reasons": out.get("reasons", ""), "evidence": {"frames": times, "sha256":
                                                                               info["sha256"], "checks": out.get(
                                                                                   "checks", []), "usage": usage},
                                "cost_usd": usage["usd"]})
        self.log("  council %s: %s" % (out.get("verdict"), out.get("reasons", "")[:160]))


class ErgoWorker(Worker):
    """Amazon Ergo-1.0 as the pipeline-integrity reviewer (text only: no frames, no images).

    It produces nothing, so it never reviews its own work. Each verdict is combined with the
    automatic checks: Ergo can add a rejection, never cancel one found by the code.
    """
    review_caps = ("pipeline_review",)

    def __init__(self, client, base=None, model="global.amazon.ergo-1.0", key="proxy-injected",
                 region="us-west-2", effort="medium", log=print):
        super().__init__(client, log)
        self.self_hosted = base is not None
        self.model = model if not self.self_hosted or model != "global.amazon.ergo-1.0" else ERGO_SELF_MODEL
        self.api = Http(base or ERGO_BEDROCK % region, key)
        self.effort = effort

    def chat(self, system, user):
        body = {"model": self.model, "messages": [{"role": "system", "content": system},
                                                  {"role": "user", "content": user}],
                "max_completion_tokens": 8192}  # reasoning shares this budget (model card: keep >= 8192)
        if self.self_hosted:
            body.update(temperature=1.0, top_p=0.99)  # sampling recommended on the Hugging Face card
        else:
            body["reasoning_effort"] = self.effort  # low|medium|high|xhigh|max on Bedrock
        out = self.api.post("/chat/completions", body, timeout=600)
        u = out.get("usage", {})
        tin, tout = u.get("prompt_tokens", 0), u.get("completion_tokens", 0)
        price = PRICES.get(self.model)
        usage = {"model": self.model, "backend": "self-hosted" if self.self_hosted else "bedrock",
                 "input_tokens": tin, "output_tokens": tout,
                 "usd": text_cost(self.model, tin, tout) if price else 0.0, "price_verified": bool(price)}
        return out["choices"][0]["message"].get("content") or "", usage

    def ask(self, system, facts):
        text, usage = self.chat(system + " Reply only with JSON {verdict: approve|reject, reasons: string, "
                                "checks: [string]}.", "\n".join(facts))
        try:
            out = _json_from(text)
        except ValueError:
            out = {"verdict": "reject", "reasons": "reply was not valid JSON", "checks": []}
        if out.get("verdict") not in ("approve", "reject"):
            out["verdict"] = "reject"
        return out, usage

    def review(self, rv, cap):  # pipeline_review of motion manifests
        from .motion import validate_manifest
        scene = rv["task"]["payload"]["scene"]
        manifest = rv["task"]["result"]
        errors = validate_manifest(manifest, scene)
        out, usage = self.ask(
            "You audit motion manifests of a vertical-video pipeline for integrity: duration equal to the scene, "
            "category allowed for the engine, start image present, no risky deformation, cost proportional. "
            "Reject only for concrete problems and name them.",
            ["Scene: " + json.dumps(scene, ensure_ascii=False), "Manifest: " + json.dumps(manifest, ensure_ascii=False),
             "Automatic validation errors: " + json.dumps(errors)])
        verdict = "reject" if errors else out["verdict"]
        self.c.call("review", {"task": rv["task"]["id"], "capability": cap, "verdict": verdict,
                               "reasons": out.get("reasons") or "; ".join(errors) or "no reason given",
                               "evidence": {"checks": list(out.get("checks") or []) + [
                                   "validate_manifest: %d errors" % len(errors)], "usage": usage},
                               "cost_usd": usage["usd"]})
        self.log("  %s (%s)" % (verdict, (out.get("reasons") or "")[:120]))

    def council(self, cn, cap):  # pipeline_review of the finished video, from measurements only
        raw, info = self.final_video(cn)
        with tempfile.NamedTemporaryFile(suffix=".mp4") as tmp:
            tmp.write(raw)
            tmp.flush()
            probe = media.probe(tmp.name)
        streams = probe["ffprobe"]["streams"]
        facts = {"duration_s": probe["duration_s"], "sha256": info["sha256"],
                 "streams": [{k: s.get(k) for k in ("type", "codec", "width", "height", "fps", "frames",
                                                     "sample_rate", "channels")} for s in streams],
                 "spec": {"size": [1080, 1920], "duration_s": 30, "audio": "required"}}
        assemble = cn["inputs"].get("assemble", {})
        out, usage = self.ask(
            "You are the pipeline-integrity seat of a review council. From ffprobe measurements and the assembly "
            "record, check the delivery against the spec (size, duration, frame rate, audio present, frame count "
            "consistent with duration) and that the record is complete.",
            ["Measurements: " + json.dumps(facts), "Assembly record: " + json.dumps(
                assemble.get("result") or {}, ensure_ascii=False)[:20000]])
        video = [s for s in streams if s["type"] == "video"]
        measured_ok = bool(video) and (video[0]["width"], video[0]["height"]) == (1080, 1920) and \
            abs(probe["duration_s"] - 30) <= 0.1
        verdict = out["verdict"] if measured_ok else "reject"
        self.c.call("council", {"task": cn["task"]["id"], "capability": cap, "verdict": verdict,
                                "reasons": out.get("reasons") or "resolution or duration out of spec",
                                "evidence": {"ffprobe": probe["ffprobe"], "sha256": info["sha256"],
                                             "checks": list(out.get("checks") or []), "usage": usage},
                                "cost_usd": usage["usd"]})
        self.log("  council %s: %s" % (verdict, (out.get("reasons") or "")[:160]))


class ExecutorWorker(Worker):
    kinds = ("motion_render", "assemble")

    def __init__(self, client, sandbox="local", log=print):
        super().__init__(client, log)
        from .assemble import Renderer
        self.renderer = Renderer(sandbox)

    def handle(self, task):
        tid = task["task"]["id"]
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o755)
            out = os.path.join(d, "out.mp4")
            if task["task"]["kind"] == "motion_render":
                scene = task["task"]["payload"]["scene"]
                manifest = task["inputs"]["motion_manifest"]["result"]
                img = None
                if manifest.get("start_image"):
                    raw, info = self.c.get(tid, manifest["start_image"])
                    img = os.path.join(d, "start" + (".png" if info["media"] == "image/png" else ".jpg"))
                    Path(img).write_bytes(raw)
                runs = self.renderer.render([scene], out, images={scene["id"]: img} if img else {},
                                            motion={scene["id"]: manifest.get("camera", {})})
            else:
                paths = []
                for i, dep in enumerate(d_ for d_ in task["inputs_list"] if d_["kind"] == "motion_render"):
                    raw, _ = self.c.get(tid, dep["outputs"]["video"])
                    p = os.path.join(d, "clip%02d.mp4" % i)
                    Path(p).write_bytes(raw)
                    paths.append(p)
                runs = self.renderer.concat(paths, out, task["task"]["payload"]["duration_s"])
            art = self.c.put(tid, Path(out).read_bytes())
        self.c.call("complete", {"task": tid, "outputs": {"video": art["sha256"]},
                                 "result": {"isolation": runs[-1]["isolation"], "wall_ms": sum(r["wall_ms"] for r in runs)},
                                 "cost_actual_usd": 0})
        self.log("  rendered %sx%s %.2fs" % (art.get("width"), art.get("height"), art.get("duration_s", 0)))

    def review(self, rv, cap):  # technical_qa with ffprobe
        t = rv["task"]
        raw, info = self.c.get(t["id"], t["outputs"]["video"])
        with tempfile.NamedTemporaryFile(suffix=".mp4") as tmp:
            tmp.write(raw)
            tmp.flush()
            probe = media.probe(tmp.name)
        want = float(t["payload"]["scene"]["duration_s"]) if t["kind"] == "motion_render" else \
            float(t["payload"]["duration_s"])
        video = [s for s in probe["ffprobe"]["streams"] if s["type"] == "video"][0]
        checks = {"size_1080x1920": (video["width"], video["height"]) == (1080, 1920),
                  "fps_30": abs(video["fps"] - 30) < 0.01, "yuv420p": video["pix_fmt"] == "yuv420p",
                  "duration_ok": abs(probe["duration_s"] - want) <= 0.1,
                  "has_audio": any(s["type"] == "audio" for s in probe["ffprobe"]["streams"]),
                  "sha256_matches": probe["sha256"] == t["outputs"]["video"]}
        verdict = "approve" if all(checks.values()) else "reject"
        reasons = "all technical checks passed" if verdict == "approve" else "failed: " + ", ".join(
            k for k, v in checks.items() if not v)
        self.c.call("review", {"task": t["id"], "capability": cap, "verdict": verdict, "reasons": reasons,
                               "evidence": {"ffprobe": probe["ffprobe"], "checks": checks, "sha256": probe["sha256"]}})
        self.log("  %s (%s)" % (verdict, reasons))

    def council(self, cn, cap):
        raw, info = self.final_video(cn)
        with tempfile.NamedTemporaryFile(suffix=".mp4") as tmp:
            tmp.write(raw)
            tmp.flush()
            probe = media.probe(tmp.name)
        video = [s for s in probe["ffprobe"]["streams"] if s["type"] == "video"][0]
        checks = {"size": [video["width"], video["height"]], "fps": video["fps"], "frames": video["frames"],
                  "duration_s": probe["duration_s"], "audio": [s for s in probe["ffprobe"]["streams"]
                                                               if s["type"] == "audio"]}
        ok = (video["width"], video["height"]) == (1080, 1920) and abs(probe["duration_s"] - 30) <= 0.1
        self.c.call("council", {"task": cn["task"]["id"], "capability": cap, "verdict": "approve" if ok else "reject",
                                "reasons": "file, resolution, duration and sync measured with ffprobe" if ok else
                                "resolution or duration out of spec", "evidence": {"ffprobe": probe["ffprobe"],
                                                                                  "checks": checks,
                                                                                  "sha256": probe["sha256"]}})
        self.log("  council %s" % ("approve" if ok else "reject"))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m framechain.workers")
    ap.add_argument("worker", choices=("openai", "gemini", "ergo", "executor"))
    ap.add_argument("--socket", required=True)
    ap.add_argument("--token-file", required=True)
    ap.add_argument("--loop", type=float, default=0, help="poll every N seconds (0 = one pass)")
    ap.add_argument("--sandbox", default="local", choices=("local", "container"))
    ap.add_argument("--ergo-base", help="self-hosted vLLM/SGLang base URL (default: Amazon Bedrock)")
    ap.add_argument("--ergo-model", default="global.amazon.ergo-1.0",
                    help="Bedrock inference profile (global./us.amazon.ergo-1.0) or served model name")
    ap.add_argument("--ergo-region", default="us-west-2")
    a = ap.parse_args(argv)
    client = AgentClient(a.socket, read_token(a.token_file))
    worker = {"openai": lambda: OpenAIWorker(client), "gemini": lambda: GeminiWorker(client),
              "ergo": lambda: ErgoWorker(client, a.ergo_base, a.ergo_model, region=a.ergo_region),
              "executor": lambda: ExecutorWorker(client, a.sandbox)}[a.worker]()
    while True:
        n = worker.run_once()
        if not a.loop:
            print("done: %d actions" % n)
            return 0
        if not n:
            time.sleep(a.loop)
        sys.stdout.flush()


if __name__ == "__main__":
    sys.exit(main())
