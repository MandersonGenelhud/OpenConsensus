"""Authorized GUI automation - prepared, not enabled by default.

Some programs only expose a GUI. Automating them is the riskiest adapter
family, so the rules are stricter than for CLI/API:

* Runs only on a workstation the owner chose, never on the broker VPS.
* Every GUI operation has effect "gui" and therefore always needs a human
  approval per request (the gateway enforces this; grants cannot lower it).
* A consent file written by the human on that workstation must exist and be
  unexpired; it names the display and the single window class allowed.
* A kill-switch file stops everything immediately (checked before each action).
* Actions are a closed set (focus the window, press an allowlisted shortcut).
  No free typing, no arbitrary coordinates, no clipboard, no other windows.

The X11 driver uses xdotool/import with fixed argv. It has unit tests for the
command it would run, but it has NOT been exercised against a real desktop in
CI: treat it as preparation, not as a verified integration.
"""
import json
import shutil
import subprocess
import time
from pathlib import Path

from .executor import SAFE_PATH, ExecutorUnavailable


class GuiExecutor:
    def __init__(self, consent_file, kill_switch, runner=subprocess.run):
        self.consent_file, self.kill_switch, self.runner = Path(consent_file), Path(kill_switch), runner

    def consent(self, tool):
        if self.kill_switch.exists():
            raise ExecutorUnavailable("GUI kill switch is active")
        try:
            data = json.loads(self.consent_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise ExecutorUnavailable("no GUI consent on this workstation") from None
        if data.get("expires", 0) < time.time():
            raise ExecutorUnavailable("GUI consent expired")
        if data.get("window_class") != tool["gui"]["window_class"] or tool["id"] not in data.get("tools", []):
            raise ExecutorUnavailable("GUI consent does not cover this window/tool")
        display = data.get("display", "")
        if not display.startswith(":") or not display[1:].replace(".", "").isdigit():
            raise ExecutorUnavailable("bad display in consent")
        return display

    def commands(self, tool, op_id, params):
        action = tool["operations"][op_id]["action"]
        cls = tool["gui"]["window_class"]
        find = ["xdotool", "search", "--onlyvisible", "--limit", "1", "--class", cls]
        if action["do"] == "focus":
            return [find + ["windowactivate", "--sync"]]
        if action["do"] == "key":
            return [find + ["windowactivate", "--sync", "key", "--clearmodifiers", params[action["param"]]]]
        raise ExecutorUnavailable("unknown GUI action")

    def run(self, tool, op_id, params):
        display = self.consent(tool)
        for program in ("xdotool",):
            if not shutil.which(program, path=SAFE_PATH):
                raise ExecutorUnavailable(program + " not installed")
        start = time.monotonic()
        env = {"PATH": SAFE_PATH, "DISPLAY": display}
        for argv in self.commands(tool, op_id, params):
            if self.kill_switch.exists():
                raise ExecutorUnavailable("GUI kill switch is active")
            res = self.runner(argv, env=env, capture_output=True, timeout=15)
            if res.returncode != 0:
                return {"ok": False, "error": "gui action failed"}, \
                    {"wall_ms": int((time.monotonic() - start) * 1000), "cpu_ms": 0, "out_bytes": 0}
        return {"ok": True, "data": {"action": op_id}}, \
            {"wall_ms": int((time.monotonic() - start) * 1000), "cpu_ms": 0, "out_bytes": 0}
