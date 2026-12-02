"""Operator-only integration test with generated disposable credentials.
Use only on a NEW test vault (including isolated CI); no production database.

Tokens are issued and revoked with the same functions as security-admin.py
(version-2 registry), so the test exercises the real operator path: encrypted
roundtrip, room separation, impersonation, unknown routes, history visibility
for late joiners, revocation (denied + hidden from /agents + sends rejected),
and an audit log free of tokens and bodies. --check-persistence (after a
restart) checks the message survived and revokes the remaining test identities.
The private state file lives in state/ (the bounded filesystem, not mounted as
/secrets) and is removed at the end.
"""
import argparse
import hashlib
import http.client
import importlib.util
import json
import os
import secrets
import socket
import stat
import tempfile
from pathlib import Path

BASE = Path.home()/".openconsensus-vault"
REG = BASE/"secrets/agents.json"
STATE = BASE/"state/oc-smoke.json"
AUDIT = BASE/"state/audit.log"

_spec = importlib.util.spec_from_file_location("oc_security_admin", Path(__file__).resolve().parent/"security-admin.py")
admin = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(admin)

class UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        self.sock.connect(str(BASE/"channel/broker.sock"))

def call(token, route, data, expected=200):
    conn = UnixHTTP("localhost", timeout=10)
    try:
        conn.request("POST", route, json.dumps(data, ensure_ascii=False).encode(),
                     {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        r = conn.getresponse()
        body = r.read()
        if r.status != expected:
            raise RuntimeError("Unexpected HTTP status " + str(r.status) + " on " + route)
        return json.loads(body)
    finally:
        conn.close()

def write_json(path, data):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
        tmp = Path(f.name)
    tmp.chmod(0o600)
    tmp.replace(path)

def registry_empty():
    tokens, revoked = admin.load_registry(REG)
    return not tokens and not revoked

def audit_clean(secret_values):
    if not AUDIT.exists():
        return True  # OC_AUDIT=stderr/off
    text = "".join(p.read_text(errors="replace") for p in AUDIT.parent.glob("audit.log*"))
    hashes = [hashlib.sha256(v.encode()).hexdigest() for v in secret_values]
    return not any(v in text for v in list(secret_values) + hashes)

def check_persistence():
    if not STATE.is_file() or stat.S_IMODE(STATE.stat().st_mode) != 0o600:
        raise SystemExit("Private smoke state missing")
    s = json.loads(STATE.read_text())
    room = s["room"]
    rows = call(s["reader"], "/inbox", {"room": room, "agent": "reader"})
    if not any(r["seq"] == s["seq"] and r["body"] == s["body"] for r in rows):
        raise SystemExit("FAIL: persisted message missing")
    admin.revoke(REG, room, "reader")
    call(s["reader"], "/agents", {"room": room}, 403)
    if [a["id"] for a in call(s["writer"], "/agents", {"room": room})] != ["late", "writer"]:
        raise SystemExit("FAIL: revoked agent still listed")
    call(s["writer"], "/send", {"room": room, "sender": "writer", "recipient": "reader", "body": "x"}, 400)
    if not audit_clean([s["reader"], s["writer"], s["body"]]):
        raise SystemExit("FAIL: token or body found in the audit log")
    for agent in ("writer", "late"):
        admin.revoke(REG, room, agent)
    STATE.unlink()
    print("PASS: restart persistence, revocation (denied, hidden, unreachable), audit log clean")

def main():
    os.umask(0o077)
    p = argparse.ArgumentParser()
    p.add_argument("--check-persistence", action="store_true")
    a = p.parse_args()
    if os.geteuid() == 0:
        raise SystemExit("Run as dedicated non-root test operator")
    if a.check_persistence:
        return check_persistence()
    if STATE.exists() or not registry_empty():
        raise SystemExit("Refusing non-empty registry or existing smoke state")
    room = "smoke-" + secrets.token_hex(8)
    other = "other-" + room[6:]
    issued = []
    try:
        tokens = {}
        for name, r in (("writer", room), ("reader", room), ("outsider", other)):
            tokens[name] = admin.issue(REG, r, name)[0]
            issued.append((r, name))
        for name, r in (("writer", room), ("reader", room), ("outsider", other)):
            call(tokens[name], "/register", {"room": r, "agent": name, "capabilities": []})
        body = "smoke-" + secrets.token_hex(32) + " revisão"
        seq = call(tokens["writer"], "/send", {"room": room, "sender": "writer", "recipient": "reader", "body": body})["seq"]
        rows = call(tokens["reader"], "/inbox", {"room": room, "agent": "reader"})
        if not any(r["seq"] == seq and r["body"] == body for r in rows):
            raise RuntimeError("Roundtrip mismatch")
        for name in ("secure.sqlite3", "secure.sqlite3-wal", "secure.sqlite3-journal"):
            path = BASE/"state"/name
            if path.exists() and body.encode() in path.read_bytes():
                raise RuntimeError("Plaintext canary found")
        call(tokens["outsider"], "/agents", {"room": room}, 403)
        call(tokens["writer"], "/inbox", {"room": room, "agent": "reader"}, 403)
        call(tokens["writer"], "/exec", {"room": room}, 403)
        # History policy: a late joiner does not see broadcasts sent before it joined.
        call(tokens["writer"], "/send", {"room": room, "sender": "writer", "recipient": "all", "body": "before-" + body})
        tokens["late"] = admin.issue(REG, room, "late")[0]
        issued.append((room, "late"))
        call(tokens["late"], "/register", {"room": room, "agent": "late", "capabilities": []})
        call(tokens["writer"], "/send", {"room": room, "sender": "writer", "recipient": "all", "body": "after-" + body})
        late_rows = call(tokens["late"], "/inbox", {"room": room, "agent": "late"})
        if [r["body"] for r in late_rows] != ["after-" + body]:
            raise RuntimeError("Late joiner history visibility mismatch")
        admin.revoke(REG, other, "outsider")
        call(tokens["outsider"], "/agents", {"room": other}, 403)
        if not audit_clean(list(tokens.values()) + [body]):
            raise RuntimeError("Token or body found in the audit log")
        write_json(STATE, {"reader": tokens["reader"], "writer": tokens["writer"], "room": room, "seq": seq, "body": body})
        print("PASS: encrypted roundtrip, room separation, impersonation, denied command route, "
              "late-joiner history, revocation and clean audit log")
    except BaseException:
        for r, name in issued:
            admin.revoke(REG, r, name)
        raise

if __name__ == "__main__":
    main()
