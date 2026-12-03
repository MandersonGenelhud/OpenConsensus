"""Local FFmpeg backend for rendering a bounded synthetic WAV artifact."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import wave

from .catalog import plan


TOOL_ID = "ffmpeg.audio.tone"


def render_tone(room, agent, arguments, grants, *, approve):
    """Run inside a trusted local operator process.

    The bootstrap operation uses only generated input. The caller supplies
    authenticated identity, operator-owned grants and the human approval UI.
    """
    intent = plan(room, agent, TOOL_ID, arguments, grants)
    frequency = intent["arguments"]["frequency"]
    executable = shutil.which("ffmpeg")
    if executable is None:
        raise RuntimeError("FFmpeg is unavailable")
    executable = str(Path(executable).resolve(strict=True))
    if approve(intent) is not True:
        return {"status": "denied", "executed": False}, None
    environment = {
        key: os.environ[key] for key in ("SystemRoot", "WINDIR", "LANG")
        if key in os.environ
    }
    with TemporaryDirectory() as directory:
        output = Path(directory) / "tone.wav"
        subprocess.run([
            executable, "-nostdin", "-v", "error", "-n", "-f", "lavfi",
            "-i", f"sine=frequency={frequency}:sample_rate=16000",
            "-t", "1", "-c:a", "pcm_s16le", "-fs", "40000", output.name,
        ], cwd=directory, env=environment, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=15, check=True)
        with output.open("rb") as handle:
            payload = handle.read(40001)
        with wave.open(str(output), "rb") as audio:
            if (audio.getnchannels(), audio.getsampwidth(), audio.getframerate(),
                    audio.getnframes(), len(audio.readframes(16000))) != (1, 2, 16000, 16000, 32000):
                raise ValueError("Unexpected WAV format")
        if len(payload) > 40000:
            raise ValueError("WAV size exceeds the operation limit")
    digest = hashlib.sha256(payload).hexdigest()
    return {
        "status": "succeeded", "executed": True, "tool": TOOL_ID,
        "artifact": f"artifact:sha256:{digest}", "bytes": len(payload),
        "media_type": "audio/wav", "sample_rate": 16000, "frames": 16000,
    }, payload


def main():
    """Run the synthetic integration as a local human operator."""
    import argparse

    parser = argparse.ArgumentParser(description=main.__doc__)
    parser.add_argument("frequency", choices=("440", "880"))
    options = parser.parse_args()
    identity = ("local", "operator")

    def approve(intent):
        frequency = intent["arguments"]["frequency"]
        return input(f"Render a temporary 1-second WAV at {frequency} Hz? [y/N] ") == "y"

    result, _ = render_tone(*identity, {"frequency": options.frequency},
                            {identity: {TOOL_ID}}, approve=approve)
    import json
    print(json.dumps(result))
    return 0 if result["executed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
