"""Operator-only integration test with generated disposable credentials.
Use only on a NEW test vault (including isolated CI); no production database.
The state file is private and is used only to check persistence after restart.
"""
import argparse
import hashlib
import http.client
import json
import os
import secrets
import socket
import stat
from pathlib import Path
import tempfile

BASE=Path.home()/".openconsensus-vault"
REG=BASE/"secrets/agents.json"
STATE=BASE/"secrets/oc-smoke.json"

class UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(10)
        self.sock.connect(str(BASE/"channel/broker.sock"))

def call(token,route,data,expected=200):
    conn=UnixHTTP("localhost",timeout=10)
    try:
        conn.request("POST",route,json.dumps(data,ensure_ascii=False).encode(),
                     {"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        r=conn.getresponse()
        body=r.read()
        if r.status!=expected:
            raise RuntimeError("Unexpected HTTP status "+str(r.status)+" on "+route)
        return json.loads(body)
    finally:
        conn.close()

def write_json(path,data):
    with tempfile.NamedTemporaryFile("w",dir=path.parent,delete=False) as f:
        json.dump(data,f)
        f.flush()
        os.fsync(f.fileno())
        tmp=Path(f.name)
    tmp.chmod(0o600)
    tmp.replace(path)

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser()
    p.add_argument("--check-persistence",action="store_true")
    a=p.parse_args()
    if os.geteuid()==0:
        raise SystemExit("Run as dedicated non-root test operator")
    if a.check_persistence:
        if not STATE.is_file() or stat.S_IMODE(STATE.stat().st_mode)!=0o600:
            raise SystemExit("Private smoke state missing")
        s=json.loads(STATE.read_text())
        rows=call(s["reader"],"/inbox",{"room":s["room"],"agent":"reader"})
        if not any(r["seq"]==s["seq"] and r["body"]==s["body"] for r in rows):
            raise SystemExit("FAIL: persisted message missing")
        write_json(REG,{})
        call(s["reader"],"/agents",{"room":s["room"]},403)
        STATE.unlink()
        print("PASS: restart persistence and revocation")
        return
    if STATE.exists() or json.loads(REG.read_text())!={}:
        raise SystemExit("Refusing non-empty registry or existing smoke state")
    room="smoke-"+secrets.token_hex(8)
    tokens={x:secrets.token_hex(32) for x in ("writer","reader","outsider")}
    records={hashlib.sha256(t.encode()).hexdigest():{"room":room if name!="outsider" else "other-"+room,"agent":name} for name,t in tokens.items()}
    write_json(REG,records)
    try:
        for name,t in tokens.items():
            call(t,"/register",{"room":records[hashlib.sha256(t.encode()).hexdigest()]["room"],"agent":name,"capabilities":[]})
        body="smoke-"+secrets.token_hex(32)+" revisão"
        seq=call(tokens["writer"],"/send",{"room":room,"sender":"writer","recipient":"reader","body":body})["seq"]
        rows=call(tokens["reader"],"/inbox",{"room":room,"agent":"reader"})
        if not any(r["seq"]==seq and r["body"]==body for r in rows):
            raise RuntimeError("Roundtrip mismatch")
        for name in ("secure.sqlite3","secure.sqlite3-wal","secure.sqlite3-journal"):
            path=BASE/"state"/name
            if path.exists() and body.encode() in path.read_bytes():
                raise RuntimeError("Plaintext canary found")
        call(tokens["outsider"],"/agents",{"room":room},403)
        call(tokens["writer"],"/inbox",{"room":room,"agent":"reader"},403)
        call(tokens["writer"],"/exec",{"room":room},403)
        del records[hashlib.sha256(tokens["outsider"].encode()).hexdigest()]
        write_json(REG,records)
        call(tokens["outsider"],"/agents",{"room":"other-"+room},403)
        write_json(STATE,{"reader":tokens["reader"],"room":room,"seq":seq,"body":body})
        print("PASS: encrypted roundtrip, room separation, impersonation, denied command route and revocation")
    except BaseException:
        write_json(REG,{})
        raise

if __name__=="__main__":
    main()
