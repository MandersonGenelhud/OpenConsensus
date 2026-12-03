"""Capability discovery: ask the real backend what it supports.

Each manifest may declare discovery commands (fixed argv, no inputs). They run
in the same sandbox as jobs, with small limits, and their output is parsed by
a fixed parser - never interpreted as instructions. Operations whose
`requires` are not met by the installed backend are reported unavailable.
"""
import re
import shutil
import tempfile
from pathlib import Path

from . import manifest as mf

DISCOVERY_LIMITS = {"timeout_s": 20, "cpu_s": 20, "memory_mb": 1024, "max_output_bytes": 1 << 20,
                    "max_stdout_bytes": 1 << 20, "max_inputs": 0}

CODEC_LINE = re.compile(r"^\s[VAS.][F.][S.][X.][B.][D.]\s+([A-Za-z0-9_-]+)\s")
FILTER_LINE = re.compile(r"^\s[TSC.]{2,3}\s+([A-Za-z0-9_]+)\s+\S*->\S*")
OPTION = re.compile(r"(?:^|[\s,\[])(--?[A-Za-z][A-Za-z0-9-]*)")


def parse_version(text):
    first = text.strip().splitlines()[0] if text.strip() else ""
    return first[:200]


def parse_codecs(text):
    return sorted({m.group(1) for m in map(CODEC_LINE.match, text.splitlines()) if m and m.group(1) != "="})


def parse_filters(text):
    return sorted({m.group(1) for m in map(FILTER_LINE.match, text.splitlines()) if m})


def parse_options(text, limit=300):
    seen = []
    for line in text.splitlines():
        for opt in OPTION.findall(line):
            if opt not in seen and len(opt) <= 40:
                seen.append(opt)
            if len(seen) >= limit:
                return seen
    return seen


PARSERS = {"version": parse_version, "encoders": parse_codecs, "decoders": parse_codecs,
           "filters": parse_filters, "options": parse_options}


def run_fixed(sandbox, manifest, argv_template, limits=DISCOVERY_LIMITS):
    """Run one fixed, input-less command in the sandbox; returns stdout text."""
    exes = sandbox.executables(manifest)
    argv = [mf.PLACEHOLDER.sub(lambda m: exes[m.group(2)], t) if t.startswith("{exe:") else t
            for t in argv_template]
    if any("{" in t for t in argv[1:]):
        raise ValueError("discovery commands take no parameters")
    base = Path(tempfile.mkdtemp(prefix="oc-discover-"))
    try:
        ws, logs = base / "ws", base / "logs"
        ws.mkdir()
        logs.mkdir()
        sandbox.prepare_workspace(ws)
        res = sandbox.run(argv, ws, logs, limits, manifest)
        return res.returncode, (res.stdout + res.stderr).decode("utf-8", "replace"), res.isolation
    finally:
        shutil.rmtree(base, ignore_errors=True)


def discover_backend(manifest, sandbox):
    """Return {"capabilities": {...}, "operations": {op: {"available": bool, "missing": [...]}}}."""
    caps, isolation = {}, None
    for key, argv in manifest.get("discovery", {}).items():
        parser = PARSERS.get(key)
        if parser is None:
            continue
        code, text, isolation = run_fixed(sandbox, manifest, argv)
        caps[key] = parser(text) if code == 0 else None
    ops = {}
    for op_id, op in manifest["operations"].items():
        missing = []
        for key, needed in op.get("requires", {}).items():
            have = set(caps.get(key) or [])
            missing += ["%s:%s" % (key, n) for n in needed if n not in have]
        ops[op_id] = {"available": not missing, "missing": missing}
    summary = {k: (v if not isinstance(v, list) else len(v)) for k, v in caps.items()}
    return {"tool": manifest["id"], "capabilities": summary, "operations": ops, "isolation": isolation,
            "detail": {k: v for k, v in caps.items() if isinstance(v, list)}}
