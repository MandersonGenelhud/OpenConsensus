"""Motion manifests and interchangeable motion engines.

Categories are kept apart on purpose: a slow zoom on a still image
("compositing") is not a generative scene ("image_to_video").

The engine table describes what each engine *is*; whether it can run here is a
separate, measured fact (``available`` is only true for engines installed and
tested in this environment). Versions, prices and licences change: the research
notes with sources live in docs/FRAMECHAIN-ENGINES.md and must be re-checked
before any paid run.
"""

CATEGORIES = {
    "image_to_video": "generative video from a start (and optionally end) image",
    "interpolation": "in-between frames from two existing frames (no new content)",
    "motion_graphics": "programmed text/graphic animation",
    "parallax_2_5d": "layered still image moved in depth (2.5D)",
    "3d": "3D scene rendered from a camera",
    "compositing": "editing/compositing of existing media (zoom, pan, overlays, cuts)",
}

ENGINES = {
    "ffmpeg_kenburns": {"name": "FFmpeg zoompan/overlay", "categories": ["compositing", "motion_graphics"],
                        "kind": "local", "license": "LGPL/GPL (build dependent)", "gpu": False, "available": True,
                        "generative": False},
    "remotion": {"name": "Remotion", "categories": ["motion_graphics", "compositing"], "kind": "local",
                 "license": "Remotion License (company licence needed above a team-size limit)", "gpu": False,
                 "available": False, "generative": False},
    "blender": {"name": "Blender", "categories": ["3d", "parallax_2_5d", "compositing"], "kind": "local",
                "license": "GPL-2.0-or-later", "gpu": "optional", "available": False, "generative": False},
    "rife": {"name": "RIFE", "categories": ["interpolation"], "kind": "worker", "license": "MIT",
             "gpu": True, "available": False, "generative": False},
    "comfyui": {"name": "ComfyUI (workflow host)", "categories": ["image_to_video", "interpolation", "parallax_2_5d"],
                "kind": "worker", "license": "GPL-3.0", "gpu": True, "available": False, "generative": True},
    "wan": {"name": "Wan (open weights)", "categories": ["image_to_video"], "kind": "worker",
            "license": "Apache-2.0 (Wan 2.2)", "gpu": True, "available": False, "generative": True},
    "hunyuanvideo": {"name": "HunyuanVideo", "categories": ["image_to_video"], "kind": "worker",
                     "license": "Tencent Hunyuan Community License (not licensed in EU/UK/South Korea)", "gpu": True, "available": False,
                     "generative": True},
    "ltx_video": {"name": "LTX-Video", "categories": ["image_to_video", "interpolation"], "kind": "worker",
                  "license": "LTX-2.x Community License (free below USD 10M annual revenue)", "gpu": True,
                  "available": False, "generative": True},
    "runway": {"name": "Runway API", "categories": ["image_to_video"], "kind": "api", "license": "commercial API",
               "gpu": False, "available": False, "generative": True},
    "kling": {"name": "Kling API", "categories": ["image_to_video"], "kind": "api", "license": "commercial API",
              "gpu": False, "available": False, "generative": True},
    "luma": {"name": "Luma API", "categories": ["image_to_video"], "kind": "api", "license": "commercial API",
             "gpu": False, "available": False, "generative": True},
    "veo": {"name": "Google Veo (Gemini API / Vertex)", "categories": ["image_to_video"], "kind": "api",
            "license": "commercial API", "gpu": False, "available": False, "generative": True},
    "nova_reel": {"name": "Amazon Nova Reel (Bedrock)", "categories": ["image_to_video"], "kind": "api",
                  "license": "commercial API", "gpu": False, "available": False, "generative": True,
                  "retired": "2026-09-30 (Bedrock model card); kept only so old manifests are rejected clearly"},
}

CAMERA = ("static", "push_in", "pull_out", "pan_left", "pan_right", "tilt_up", "tilt_down", "orbit", "handheld")
TRANSITIONS = ("cut", "crossfade", "fade_black", "whip", "match_cut")
REQUIRED = ("scene_id", "duration_s", "camera", "engine", "transition_in", "transition_out", "constraints",
            "continuity_next", "estimated_cost_usd")


def validate_manifest(m, scene):
    """Returns a list of problems (empty when the manifest is acceptable for this scene)."""
    if not isinstance(m, dict):
        return ["manifest must be an object"]
    errors = ["missing " + k for k in REQUIRED if k not in m]
    if errors:
        return errors
    if scene and m["scene_id"] != scene.get("id"):
        errors.append("scene_id does not match the task")
    if scene and abs(float(m["duration_s"]) - float(scene.get("duration_s", 0))) > 0.05:
        errors.append("duration %.2fs differs from the script (%ss)" % (float(m["duration_s"]), scene.get("duration_s")))
    cam = m["camera"] if isinstance(m["camera"], dict) else {}
    if cam.get("move") not in CAMERA:
        errors.append("camera.move must be one of " + ", ".join(CAMERA))
    eng = m["engine"] if isinstance(m["engine"], dict) else {}
    spec = ENGINES.get(eng.get("id"))
    if spec is None:
        errors.append("unknown engine")
    elif spec.get("retired"):
        errors.append("engine %s is retired" % eng.get("id"))
    elif eng.get("category") not in spec["categories"]:
        errors.append("engine %s does not do %s" % (eng.get("id"), eng.get("category")))
    category = eng.get("category")
    if category in ("image_to_video", "parallax_2_5d") and not m.get("start_image"):
        errors.append("%s needs a start image" % category)
    if category == "interpolation" and not (m.get("start_image") and m.get("end_image")):
        errors.append("interpolation needs start and end images")
    for key in ("transition_in", "transition_out"):
        if m[key] not in TRANSITIONS:
            errors.append("%s must be one of %s" % (key, ", ".join(TRANSITIONS)))
    if not isinstance(m["constraints"], list):
        errors.append("constraints must be a list")
    try:
        if float(m["estimated_cost_usd"]) < 0:
            errors.append("negative cost")
    except (TypeError, ValueError):
        errors.append("estimated_cost_usd must be a number")
    return errors


def select_engine(category, prefer_open=True, allow_paid=False):
    """Automatic choice: an available engine first, open/local before paid APIs."""
    options = [(k, v) for k, v in ENGINES.items() if category in v["categories"] and not v.get("retired")]
    if not allow_paid:
        options = [(k, v) for k, v in options if v["kind"] != "api"]
    options.sort(key=lambda kv: (not kv[1]["available"], kv[1]["kind"] == "api" if prefer_open else 0))
    return options[0][0] if options else None


def draft_manifest(scene, start_image=None, end_image=None, next_scene=None):
    """Deterministic baseline manifest for scenes that need no generative engine.

    It is a starting point for the motion engineer (an AI agent or a human), never
    presented as an AI's work: ``author`` says it came from the rule set.
    """
    src = scene["source"]
    if src == "motion_graphics":
        category, move = "motion_graphics", "static"
    else:
        category, move = "compositing", "push_in"
    return {
        "scene_id": scene["id"], "duration_s": scene["duration_s"], "author": "framechain.rules",
        "start_image": start_image, "end_image": end_image,
        "camera": {"move": move, "speed": "slow", "zoom_from": 1.0, "zoom_to": 1.08 if move == "push_in" else 1.0},
        "subjects": [], "objects": [], "depth_of_field": "deep", "parallax": {"layers": 0},
        "lighting": "as in source", "vfx": [], "transition_in": "cut", "transition_out": "cut",
        "constraints": ["no deformation of faces, hands or text", "keep the logo untouched (composited later)"],
        "continuity_next": next_scene["id"] if next_scene else None,
        "engine": {"id": "ffmpeg_kenburns", "category": category, "generative": False},
        "estimated_cost_usd": 0.0,
        "honesty_note": "simple zoom/text animation, not a generative scene",
    }
