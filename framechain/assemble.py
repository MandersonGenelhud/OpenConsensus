"""Scene rendering and final assembly with the real FFmpeg, inside the tools sandbox.

Everything the agents cannot touch is decided here: the argv is built by this
module from validated data, script text reaches FFmpeg only through text files
(never spliced into the filter graph), and the program runs in the same
isolated sandbox as the universal tools (no network, unprivileged uid, limits).

Two outputs:
* scene clips (1080x1920, 30 fps, H.264) from a still image (zoom/pan, labelled
  as compositing, not generative), from text only (motion graphics) or, while a
  required import is missing, a clearly marked placeholder card;
* the final video: clips concatenated, with an audio track (narration when
  available, otherwise silence), checked with ffprobe.
"""
import os
import shutil
import tempfile
import textwrap
from pathlib import Path

from universal_tools.executor import make_sandbox

W, H, FPS = 1080, 1920, 30
FONT_CANDIDATES = ("/usr/share/fonts/opentype/inter/Inter-Bold.otf",
                   "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf")
LIMITS = {"timeout_s": 600, "cpu_s": 600, "memory_mb": 3072, "max_output_bytes": 400 << 20,
          "max_stdout_bytes": 1 << 20}
PLACEHOLDER_LABEL = {
    "archive_broll": "AGUARDANDO B-ROLL DO ACERVO",
    "screen_capture": "AGUARDANDO GRAVAÇÃO DE TELA (DADOS FICTÍCIOS)",
    "real_person": "GRAVAR: PESSOA REAL COM TERMO DE IMAGEM",
    "generated": "AGUARDANDO IMAGEM DO DIRETOR DE ARTE",
}
BG = {"motion_graphics": "0x16202a", "placeholder": "0x2a2a2e"}


def font_path(explicit=None):
    for cand in ([explicit] if explicit else []) + list(FONT_CANDIDATES):
        if cand and os.path.isfile(cand):
            return cand
    raise FileNotFoundError("no usable font found; pass --font")


class _Text:
    """Collects drawtext filters; every string goes through its own text file."""

    def __init__(self, workspace):
        self.ws, self.n, self.filters = Path(workspace), 0, []

    def add(self, text, size, y, color="white", box=False, alpha=None, width_chars=18):
        lines = []
        for para in text.split("\n"):
            lines += textwrap.wrap(para, width_chars) or [""]
        step = int(size * 1.25)
        top = y - (step * len(lines)) // 2 if isinstance(y, int) else y
        for i, line in enumerate(lines):
            name = "t%03d.txt" % self.n
            self.n += 1
            (self.ws / name).write_text(line, encoding="utf-8")
            parts = ["fontfile=font.otf", "textfile=" + name, "expansion=none", "fontsize=%d" % size, "fontcolor=" + color,
                     "x=(w-text_w)/2", "y=%d" % (top + i * step)]
            if box:
                parts += ["box=1", "boxcolor=black@0.55", "boxborderw=14"]
            if alpha:
                parts.append("alpha=" + alpha)
            self.filters.append("drawtext=" + ":".join(parts))


def scene_argv(scene, workspace, image_name=None, project_label="", total=0, placeholder=None):
    """argv for one scene clip. Returns (argv, output name)."""
    dur = float(scene["duration_s"])
    frames = int(round(dur * FPS))
    text = _Text(workspace)
    if image_name:
        src = ["-loop", "1", "-framerate", str(FPS), "-t", "%.3f" % dur, "-i", image_name]
        base = ("scale=%d:%d:force_original_aspect_ratio=increase,crop=%d:%d,"
                "zoompan=z='1+0.08*on/%d':x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':d=1:s=%dx%d:fps=%d"
                % (W * 2, H * 2, W * 2, H * 2, max(frames, 1), W, H, FPS))
    else:
        color = BG["placeholder"] if placeholder else BG["motion_graphics"]
        src = ["-f", "lavfi", "-i", "color=c=%s:s=%dx%d:r=%d:d=%.3f" % (color, W, H, FPS, dur)]
        base = "null"
    if placeholder:
        text.add(PLACEHOLDER_LABEL.get(placeholder, "AGUARDANDO MATERIAL"), 40, 330, color="0xffcc66",
                 width_chars=30)
        if scene.get("visual"):
            text.add("(" + scene["visual"] + ")", 34, 430, color="0xbbbbbb", width_chars=40)
    if scene.get("screen_text"):
        text.add(scene["screen_text"].replace(" · ", "\n"), 92, 860, alpha="'min(1,t/0.35)'", width_chars=16)
    if scene.get("narration"):
        text.add(scene["narration"], 46, 1500, box=True, width_chars=34)
    if project_label:
        text.add("ANIMATIC · %s · CENA %d/%d" % (project_label, scene["index"], total), 28, 90,
                 color="0xffffff@0.7", width_chars=60)
    graph = ",".join([base] + text.filters + ["format=yuv420p"])
    out = "scene_%02d.mp4" % scene["index"]
    argv = ["ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error", "-y", *src, "-vf", graph,
            "-frames:v", str(frames), "-r", str(FPS), "-c:v", "libx264", "-preset", "medium", "-crf", "20",
            "-pix_fmt", "yuv420p", "-an", out]
    return argv, out


def concat_argv(clips, duration_s, audio_name=None):
    list_lines = "".join("file '%s'\n" % c for c in clips)
    audio = ["-i", audio_name] if audio_name else ["-f", "lavfi", "-i", "anullsrc=r=48000:cl=stereo"]
    argv = ["ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error", "-y", "-f", "concat", "-i", "list.txt",
            *audio, "-map", "0:v:0", "-map", "1:a:0", "-c:v", "libx264", "-preset", "medium", "-crf", "20",
            "-pix_fmt", "yuv420p", "-r", str(FPS), "-c:a", "aac", "-b:a", "128k", "-ar", "48000",
            "-t", "%.3f" % duration_s, "-movflags", "+faststart", "final.mp4"]
    return argv, list_lines


class Renderer:
    def __init__(self, sandbox="local", font=None):
        self.sandbox = make_sandbox(sandbox)
        self.font = font_path(font)

    def _run(self, argv, workspace):
        logs = Path(tempfile.mkdtemp(prefix="fc-logs-"))
        try:
            self.sandbox.prepare_workspace(workspace)
            manifest = {"backend": {"executables": {"ffmpeg": "ffmpeg"},
                                    "container": {"image": "localhost/openconsensus-tools-ffmpeg:1",
                                                  "local_build": True}}}
            if self.sandbox.name == "local":
                exe = self.sandbox.executables(manifest)["ffmpeg"]
                argv = [exe] + argv[1:]
            res = self.sandbox.run(argv, workspace, logs, LIMITS, manifest)
            if res.returncode != 0 or res.timed_out:
                raise RuntimeError("ffmpeg failed (%s): %s" % (res.returncode, res.stderr.decode("utf-8", "replace")
                                                                [-800:]))
            return res
        finally:
            shutil.rmtree(logs, ignore_errors=True)

    def render(self, scenes, out_path, images=None, label="", audio=None):
        """scenes: parsed scenes; images: {scene_id: image path}. Writes the final MP4 to out_path."""
        images = images or {}
        ws = Path(tempfile.mkdtemp(prefix="fc-work-"))
        try:
            shutil.copy(self.font, ws / "font.otf")
            clips, runs = [], []
            for scene in scenes:
                img = images.get(scene["id"])
                name = None
                if img:
                    name = "img_%02d%s" % (scene["index"], Path(img).suffix or ".png")
                    shutil.copy(img, ws / name)
                placeholder = None
                if not img and scene["source"] != "motion_graphics":
                    placeholder = scene["source"]
                argv, out = scene_argv(scene, ws, name, label, len(scenes), placeholder)
                runs.append(self._run(argv, ws).as_dict())
                clips.append(out)
            total = sum(float(s["duration_s"]) for s in scenes)
            aname = None
            if audio:
                aname = "voice" + Path(audio).suffix
                shutil.copy(audio, ws / aname)
            argv, list_lines = concat_argv(clips, total, aname)
            (ws / "list.txt").write_text(list_lines, encoding="utf-8")
            runs.append(self._run(argv, ws).as_dict())
            shutil.copy(ws / "final.mp4", out_path)
            return runs
        finally:
            shutil.rmtree(ws, ignore_errors=True)
