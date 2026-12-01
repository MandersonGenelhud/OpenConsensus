"""Audit every pin of the hash-locked requirement files with pip-audit.

pip-audit evaluates environment markers for the running interpreter, so a plain
`pip-audit -r requirements-mcp.lock` would skip the Python 3.10 fork and the
Windows-only pins. This script collects every `name==version` pin regardless of
markers, splits them into layers with unique names (pip-audit rejects duplicate
names in one file), and audits each layer with --no-deps --disable-pip --strict.
Exit status is non-zero if any vulnerability is reported or collection fails.

Usage: python tools/audit_locks.py [LOCK ...]
(default: requirements-*.lock and tools/requirements-*.lock)
Requires pip-audit in the running interpreter (python -m pip_audit).
"""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)")

def pins(paths):
    found = set()
    for path in paths:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            m = PIN.match(line)
            if m:
                found.add((m.group(1).lower().replace("_", "-"), m.group(2)))
    return sorted(found)

def layers(pinned):
    out = []
    for name, version in pinned:
        for layer in out:
            if name not in layer:
                layer[name] = version
                break
        else:
            out.append({name: version})
    return out

def main(argv):
    root = Path(__file__).resolve().parents[1]
    paths = argv or sorted(str(p) for p in [*root.glob("requirements-*.lock"), *root.glob("tools/requirements-*.lock")])
    if not paths:
        raise SystemExit("No lock files found")
    pinned = pins(paths)
    print("Auditing %d pins from %s" % (len(pinned), ", ".join(Path(p).name for p in paths)), flush=True)
    status = 0
    with tempfile.TemporaryDirectory() as tmp:
        for i, layer in enumerate(layers(pinned)):
            req = Path(tmp) / ("layer%d.txt" % i)
            req.write_text("".join("%s==%s\n" % kv for kv in sorted(layer.items())), encoding="utf-8")
            result = subprocess.run([sys.executable, "-m", "pip_audit", "-r", str(req), "--no-deps",
                                     "--disable-pip", "--strict", "--progress-spinner", "off"])
            status = status or result.returncode
    print("pip-audit: " + ("FINDINGS OR ERRORS (see above)" if status else "no known vulnerabilities in any pin"))
    return status

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
