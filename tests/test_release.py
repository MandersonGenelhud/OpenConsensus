"""Static release checks: hash locks, pinned base image, CI installs from locks."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)(?:\s*;\s*([^\\]+?))?\s*\\?$")

def lock_entries(name):
    """(package, version, marker) for each requirement; every one must carry a hash."""
    lines = (ROOT/name).read_text(encoding="utf-8").splitlines()
    entries = []
    for i, line in enumerate(lines):
        m = PIN.match(line)
        if m:
            follow = lines[i + 1] if i + 1 < len(lines) else ""
            if "--hash=sha256:" not in follow:
                raise AssertionError("%s: %s has no hash" % (name, m.group(1)))
            entries.append((m.group(1).lower(), m.group(2), (m.group(3) or "").strip()))
        elif line and not line.startswith(("#", " ")):
            raise AssertionError("%s: unpinned line %r" % (name, line))
    return entries

class ReleaseArtifactTests(unittest.TestCase):
    def test_locks_are_fully_hashed_and_consistent(self):
        security = lock_entries("requirements-security.lock")
        mcp = lock_entries("requirements-mcp.lock")
        self.assertIn("cryptography", {p for p, _, _ in security})
        self.assertIn("mcp", {p for p, _, _ in mcp})
        self.assertIn(("pywin32", "sys_platform == 'win32'"), {(p, m) for p, _, m in mcp if p == "pywin32"})
        # The MCP lock is a superset: every pinned version of the security lock
        # appears there too (markers may be wider in the superset).
        self.assertLessEqual({(p, v) for p, v, _ in security}, {(p, v) for p, v, _ in mcp})
        for name in ("requirements-security.lock", "requirements-mcp.lock", "tools/requirements-audit.lock"):
            header = (ROOT/name).read_text(encoding="utf-8").splitlines()[:5]
            self.assertTrue(any("Generated" in h and "tools/compile-locks.sh" in h for h in header), name)
            lock_entries(name)

    def test_containerfile_pins_digest_and_requires_hashes(self):
        text = (ROOT/"deploy/Containerfile.secure").read_text(encoding="utf-8")
        froms = [l for l in text.splitlines() if l.startswith("FROM ")]
        self.assertEqual(len(froms), 1)
        self.assertRegex(froms[0], r"^FROM docker\.io/library/python:3\.12-slim@sha256:[0-9a-f]{64}$")
        self.assertIn("--require-hashes", text)
        self.assertIn("-r /app/requirements-security.lock", text)
        self.assertNotIn("requirements-security.txt", text)
        ignore = (ROOT/".containerignore").read_text(encoding="utf-8").split()
        self.assertIn("!requirements-security.lock", ignore)

    def test_ci_installs_from_locks_and_audits(self):
        ci = (ROOT/".github/workflows/tests.yml").read_text(encoding="utf-8")
        self.assertIn("--require-hashes --only-binary=:all: -r requirements-mcp.lock", ci)
        self.assertNotIn("-r requirements-mcp.txt", ci)
        self.assertIn("python tools/audit_locks.py", ci)
        # A plain YAML scalar must not contain ": " (e.g. --only-binary=:all: -r):
        # GitHub would reject the whole workflow file.
        for line in ci.splitlines():
            m = re.match(r"\s*(?:- )?(?:run|name): (.*)$", line)
            if m and not m.group(1).startswith(("'", '"', "|", ">")):
                self.assertNotIn(": ", m.group(1), line)

if __name__ == "__main__":
    unittest.main()
