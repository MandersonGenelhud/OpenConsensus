"""Private Unix-socket broker with scoped tokens and AES-256-GCM."""
import hashlib
import json
import os
import secrets
import socket
import socketserver
import stat
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from openconsensus import RoomStore, ident, text

class EncryptedStore(RoomStore):
    def __init__(self,path,key):
        if len(key)!=32:
            raise ValueError("Expected 256-bit key")
        self.cipher=AESGCM(key)
        super().__init__(path)
        with closing(self.db()) as c,c:
            c.execute("CREATE TABLE IF NOT EXISTS security_meta (id INTEGER PRIMARY KEY, verifier BLOB)")
            row=c.execute("SELECT verifier FROM security_meta WHERE id=1").fetchone()
            if row is None:
                if c.execute("SELECT COUNT(*) FROM messages").fetchone()[0]:
                    raise ValueError("Refusing legacy plaintext database")
                c.execute("INSERT INTO security_meta VALUES(1,?)",(self.seal(b"OpenConsensus",b"key-check"),))
            elif self.unseal(row[0],b"key-check")!=b"OpenConsensus":
                raise ValueError("Wrong key")
    def seal(self,data,aad):
        nonce=secrets.token_bytes(12)
        return nonce+self.cipher.encrypt(nonce,data,aad)
    def unseal(self,data,aad):
        if not isinstance(data,bytes) or len(data)<28:
            raise ValueError("Invalid ciphertext")
        return self.cipher.decrypt(data[:12],data[12:],aad)
    @staticmethod
    def aad(room,sender,recipient,seq):
        return json.dumps(["oc-v1",room,sender,recipient,seq],separators=(",",":")).encode()
    def send(self,room,sender,recipient,body):
        ident(room); ident(sender); ident(recipient); text(body)
        with closing(self.db()) as c,c:
            ids={r[0] for r in c.execute("SELECT id FROM agents WHERE room=?",(room,))}
            if sender not in ids or (recipient!="all" and recipient not in ids):
                raise ValueError("Register participants first")
            seq=c.execute("INSERT INTO messages(room,sender,recipient,body,created) VALUES(?,?,?,?,?)",(room,sender,recipient,b"",time.time())).lastrowid
            cipher=self.seal(body.encode(),self.aad(room,sender,recipient,seq))
            c.execute("UPDATE messages SET body=? WHERE seq=?",(cipher,seq))
        return {"seq":seq}
    def inbox(self,room,agent,after=0,limit=10):
        if type(limit) is not int or not 1<=limit<=10:
            raise ValueError("Limit 1–10")
        rows=super().inbox(room,agent,after,limit)
        for row in rows:
            row["body"]=self.unseal(row["body"],self.aad(room,row["sender"],row["recipient"],row["seq"])).decode()
        return rows

class Denied(Exception):
    pass

class ScopedAPI:
    def __init__(self,store,registry):
        self.store,self.registry=store,Path(registry)
    def identity(self,auth):
        if not auth.startswith("Bearer "):
            raise Denied()
        token=auth[7:]
        if len(token)!=64 or any(x not in "0123456789abcdef" for x in token):
            raise Denied()
        digest=hashlib.sha256(token.encode()).hexdigest()
        for h,i in json.loads(self.registry.read_text()).items():
            if secrets.compare_digest(h,digest):
                return ident(i["room"]),ident(i["agent"])
        raise Denied()
    def call(self,route,auth,data):
        room,agent=self.identity(auth)
        if not isinstance(data,dict) or data.get("room")!=room:
            raise Denied()
        routes={"/register":("agent",{"room","agent","capabilities"},self.store.register),
                "/agents":(None,{"room"},self.store.agents),
                "/send":("sender",{"room","sender","recipient","body"},self.store.send),
                "/inbox":("agent",{"room","agent","after","limit"},self.store.inbox)}
        if route not in routes:
            raise Denied()
        field,allowed,method=routes[route]
        if set(data)-allowed or (field and data.get(field)!=agent):
            raise Denied()
        return method(**data)

def handler(api):
    class H(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(10)
        def log_message(self,*args):
            pass
        def do_POST(self):
            try:
                auth=self.headers.get("Authorization","")
                api.identity(auth)
                size=int(self.headers.get("Content-Length","0"))
                if self.headers.get("Transfer-Encoding") or not 0<size<=150000:
                    raise ValueError("Invalid request")
                self.out(200,api.call(self.path,auth,json.loads(self.rfile.read(size))))
            except Denied:
                self.out(403,{"error":"Access denied"})
            except (ValueError,TypeError,KeyError):
                self.out(400,{"error":"Invalid request"})
            except Exception:
                self.out(500,{"error":"Request failed"})
        def out(self,status,obj):
            raw=json.dumps(obj,ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(raw)))
            self.send_header("Cache-Control","no-store")
            self.send_header("Connection","close")
            self.end_headers()
            self.wfile.write(raw)
    return H

def main():
    os.umask(0o077)
    path=Path("/channel/broker.sock")
    if path.exists() or path.is_symlink():
        if not stat.S_ISSOCK(path.lstat().st_mode):
            raise RuntimeError("Invalid socket path")
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            try:
                s.connect(str(path))
            except ConnectionRefusedError:
                path.unlink()
            else:
                raise RuntimeError("Broker already active")
    store=EncryptedStore("/state/secure.sqlite3",Path("/secrets/data.key").read_bytes())
    api=ScopedAPI(store,"/secrets/agents.json")
    with socketserver.UnixStreamServer(str(path),handler(api)) as server:
        path.chmod(0o600)
        try:
            server.serve_forever()
        finally:
            path.unlink(missing_ok=True)
if __name__=="__main__":
    main()
