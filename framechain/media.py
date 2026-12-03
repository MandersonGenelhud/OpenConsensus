"""Media facts measured from the files themselves (never taken from an agent's word)."""
import hashlib
import json
import shutil
import struct
import subprocess

from universal_tools.store import sniff


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def image_size(path, media):
    with open(path, "rb") as handle:
        data = handle.read(1 << 16)
    if media == "image/png" and data[12:16] == b"IHDR":
        return struct.unpack(">II", data[16:24])
    if media == "image/jpeg":
        i = 2
        while i + 9 < len(data):
            if data[i] != 0xFF:
                i += 1
                continue
            marker = data[i + 1]
            length = struct.unpack(">H", data[i + 2:i + 4])[0]
            if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                h, w = struct.unpack(">HH", data[i + 5:i + 9])
                return w, h
            i += 2 + length
    return None


def ffprobe(path):
    exe = shutil.which("ffprobe")
    if not exe:
        return None
    # Files come from agents: ffprobe may open local files only (no http, no playlists fetching URLs).
    out = subprocess.run([exe, "-v", "error", "-protocol_whitelist", "file", "-print_format", "json",
                          "-show_format", "-show_streams", path],
                         capture_output=True, timeout=60)
    if out.returncode != 0:
        return None
    data = json.loads(out.stdout or b"{}")
    info = {"duration_s": float(data.get("format", {}).get("duration", 0) or 0), "streams": []}
    for s in data.get("streams", []):
        entry = {"type": s.get("codec_type"), "codec": s.get("codec_name")}
        if s.get("codec_type") == "video":
            num, _, den = (s.get("avg_frame_rate") or "0/1").partition("/")
            entry.update(width=s.get("width"), height=s.get("height"), pix_fmt=s.get("pix_fmt"),
                         fps=round(float(num) / float(den or 1), 3) if float(den or 1) else 0,
                         frames=int(s.get("nb_frames") or 0))
        elif s.get("codec_type") == "audio":
            entry.update(sample_rate=int(s.get("sample_rate") or 0), channels=s.get("channels"))
        info["streams"].append(entry)
    return info


def probe(path):
    path = str(path)
    kind = sniff(path)
    info = {"sha256": _sha256(path), "media": kind, "bytes": __import__("os").path.getsize(path)}
    if kind.startswith("image/"):
        size = image_size(path, kind)
        if size:
            info["width"], info["height"] = size
    elif kind.startswith(("video/", "audio/")):
        meta = ffprobe(path)
        if meta:
            info["ffprobe"] = meta
            video = [s for s in meta["streams"] if s["type"] == "video"]
            if video:
                info["width"], info["height"] = video[0]["width"], video[0]["height"]
            info["duration_s"] = meta["duration_s"]
    return info


def matches(media, spec):
    for alt in spec.split("|"):
        if media == alt or (alt in ("image", "video", "audio") and media.startswith(alt + "/")):
            return True
    return False


def check_vertical(info, exact=(1080, 1920)):
    """None when the file is vertical 9:16 (videos must be exactly 1080x1920)."""
    w, h = info.get("width"), info.get("height")
    if not w or not h:
        return "dimensions unknown"
    if info["media"].startswith("video/"):
        return None if (w, h) == exact else "video is %dx%d, expected %dx%d" % (w, h, exact[0], exact[1])
    if abs(w / h - 9 / 16) > 0.01:
        return "image is %dx%d, not 9:16" % (w, h)
    if w < 720:
        return "image is %dx%d, below 720 px wide" % (w, h)
    return None
