"""Private Unix-socket broker with scoped tokens and AES-256-GCM."""
import hashlib
import io
import json
import math
import os
import secrets
import socket
import socketserver
import sqlite3
import stat
import sys
import threading
import time
from collections import deque, namedtuple
from contextlib import closing
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from openconsensus import RoomStore, ident

# One size limit, in bytes: the UTF-8 encoded message body.
MAX_BODY_BYTES = 100_000
# JSON may escape one body byte into at most 6 bytes ("\u0001"; the legacy
# bridge also sends non-ASCII as \uXXXX), plus a small room/agent envelope.
# The HTTP cap is derived from the body limit so it never rejects a valid body.
MAX_REQUEST_BYTES = 6 * MAX_BODY_BYTES + 4096
# Plaintext and AAD of the key-check verifier stored in security_meta.
KEY_CHECK = (b"OpenConsensus", b"key-check")

DEFAULTS = {
    "max_connections": 8,          # concurrent connections, authenticated or not
    "request_deadline": 10,        # seconds to receive request line, headers and body
    "max_db_bytes": 256 * 2**20,   # SQLite file size cap
    "max_room_messages": 10_000,   # stored messages per room
    "send_rate": 30,               # sends per agent ...
    "send_window": 60,             # ... per this many seconds
    "retention_days": 0,           # delete messages older than this; 0 = keep forever
    "retention_interval": 3600,    # seconds between retention passes
}

class Denied(Exception):
    pass

class TooLarge(ValueError):
    pass

class LimitExceeded(Exception):
    status, message = 429, "Rate limit exceeded"
    def __init__(self, retry_after=None):
        super().__init__(self.message)
        self.retry_after = retry_after

class RateLimited(LimitExceeded):
    pass

class QuotaExceeded(LimitExceeded):
    status, message = 507, "Storage quota exceeded"

def body_text(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Invalid text")
    raw = value.encode("utf-8")  # lone surrogates raise UnicodeEncodeError (a ValueError)
    if len(raw) > MAX_BODY_BYTES:
        raise TooLarge("Message too large")
    return raw

class EncryptedStore(RoomStore):
    def __init__(self,path,key,max_db_bytes=DEFAULTS["max_db_bytes"],max_room_messages=DEFAULTS["max_room_messages"]):
        if len(key)!=32:
            raise ValueError("Expected 256-bit key")
        self.cipher=AESGCM(key)
        self.max_db_bytes,self.max_room_messages=max_db_bytes,max_room_messages
        super().__init__(path)
        with closing(self.db()) as c,c:
            c.execute("CREATE TABLE IF NOT EXISTS security_meta (id INTEGER PRIMARY KEY, verifier BLOB)")
            row=c.execute("SELECT verifier FROM security_meta WHERE id=1").fetchone()
            if row is None:
                if c.execute("SELECT COUNT(*) FROM messages").fetchone()[0]:
                    raise ValueError("Refusing legacy plaintext database")
                c.execute("INSERT INTO security_meta VALUES(1,?)",(self.seal(*KEY_CHECK),))
            elif self.unseal(row[0],KEY_CHECK[1])!=KEY_CHECK[0]:
                raise ValueError("Wrong key")
            # History policy: an agent reads only messages with seq > visible_from,
            # fixed at its first registration (or reset by a registry epoch bump).
            c.execute("CREATE TABLE IF NOT EXISTS agent_state (room TEXT NOT NULL, agent TEXT NOT NULL, "
                      "visible_from INTEGER NOT NULL, epoch INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(room,agent))")
            # Agents registered before this table existed keep their full history.
            c.execute("INSERT OR IGNORE INTO agent_state(room,agent,visible_from,epoch) SELECT room,id,0,0 FROM agents")
    def db(self):
        """Every connection carries a hard SQLite page ceiling (max_page_count):
        the file can never grow beyond OC_MAX_DB_BYTES, whatever the statement.
        send() additionally checks the pages in use (freelist excluded) so a full
        database answers 507 early and recovers once retention frees pages."""
        c=super().db()
        try:
            page_size=c.execute("PRAGMA page_size").fetchone()[0]
            limit=max(1,self.max_db_bytes//page_size)
            actual=c.execute("PRAGMA max_page_count="+str(limit)).fetchone()[0]
            if actual>limit:  # file already larger than the cap (e.g. cap lowered)
                raise QuotaExceeded()
            return c
        except BaseException:
            c.close()
            raise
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
        ident(room); ident(sender); ident(recipient); raw=body_text(body)
        with closing(self.db()) as c,c:
            c.execute("BEGIN IMMEDIATE")  # serialize quota check and insert across threads
            ids={r[0] for r in c.execute("SELECT id FROM agents WHERE room=?",(room,))}
            if sender not in ids or (recipient!="all" and recipient not in ids):
                raise ValueError("Register participants first")
            if c.execute("SELECT COUNT(*) FROM messages WHERE room=?",(room,)).fetchone()[0]>=self.max_room_messages:
                raise QuotaExceeded()
            # Pages on the freelist (after retention deletes) are reusable: not counted.
            used=c.execute("PRAGMA page_count").fetchone()[0]-c.execute("PRAGMA freelist_count").fetchone()[0]
            size=used*c.execute("PRAGMA page_size").fetchone()[0]
            if size+len(raw)+1024>self.max_db_bytes:  # ciphertext adds 28 bytes; row/page overhead
                raise QuotaExceeded()
            seq=c.execute("INSERT INTO messages(room,sender,recipient,body,created) VALUES(?,?,?,?,?)",(room,sender,recipient,b"",time.time())).lastrowid
            cipher=self.seal(raw,self.aad(room,sender,recipient,seq))
            c.execute("UPDATE messages SET body=? WHERE seq=?",(cipher,seq))
        return {"seq":seq}
    @staticmethod
    def _room_max_seq_sql():
        return "(SELECT COALESCE(MAX(seq),0) FROM messages WHERE room=?)"
    def register(self,room,agent,capabilities,epoch=0):
        self.check_registration(room,agent,capabilities)
        with closing(self.db()) as c,c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("INSERT INTO agents VALUES(?,?,?) ON CONFLICT(room,id) DO UPDATE SET capabilities=excluded.capabilities",(room,agent,json.dumps(capabilities)))
            # First registration only: re-registering never moves visibility backwards.
            c.execute("INSERT OR IGNORE INTO agent_state(room,agent,visible_from,epoch) VALUES(?,?,"+self._room_max_seq_sql()+",?)",(room,agent,room,epoch))
        return {"registered":agent}
    def apply_epoch(self,room,agent,epoch):
        """Operator bumped the identity's epoch (issue --reset-history): hide older history."""
        with closing(self.db()) as c:
            row=c.execute("SELECT epoch FROM agent_state WHERE room=? AND agent=?",(room,agent)).fetchone()
        if row is None or row[0]>=epoch:
            return False
        with closing(self.db()) as c,c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("UPDATE agent_state SET epoch=?, visible_from="+self._room_max_seq_sql()+" WHERE room=? AND agent=? AND epoch<?",(epoch,room,room,agent,epoch))
        return True
    def visible_from(self,room,agent):
        with closing(self.db()) as c:
            row=c.execute("SELECT visible_from FROM agent_state WHERE room=? AND agent=?",(room,agent)).fetchone()
        return row[0] if row else 0
    def purge_older_than(self,cutoff,room=None):
        """Retention: delete messages created before `cutoff` (epoch seconds). Returns the count."""
        sql,args="DELETE FROM messages WHERE created<?",[cutoff]
        if room is not None:
            sql+=" AND room=?"; args.append(ident(room))
        # Raw connection: deleting never grows the file, and retention must still
        # work when the file is above a lowered cap (where self.db() refuses).
        with closing(RoomStore.db(self)) as c,c:
            return c.execute(sql,args).rowcount
    def inbox(self,room,agent,after=0,limit=10):
        if type(limit) is not int or not 1<=limit<=10:
            raise ValueError("Limit 1–10")
        if type(after) is int:
            after=max(after,self.visible_from(room,agent))
        rows=super().inbox(room,agent,after,limit)
        for row in rows:
            try:
                row["body"]=self.unseal(row["body"],self.aad(room,row["sender"],row["recipient"],row["seq"])).decode()
            except (InvalidTag,ValueError):
                # Tampered or corrupt row: keep seq so the client can advance its cursor.
                row["body"]=None
                row["unreadable"]=True
        return rows

def ro_uri(path):
    """Read-only SQLite URI (percent-encoded; file:///C:/... on Windows)."""
    return Path(path).resolve().as_uri()+"?mode=ro"

def _ro(path):
    path=Path(path)
    if not path.is_file():
        raise FileNotFoundError("No database at "+str(path))
    return sqlite3.connect(ro_uri(path),uri=True,timeout=10)

def verify_key(path,key):
    """True if `key` opens the database at `path` (key-check verifier). Read-only."""
    if len(key)!=32:
        return False
    with closing(_ro(path)) as c:
        row=c.execute("SELECT verifier FROM security_meta WHERE id=1").fetchone()
    if row is None or not isinstance(row[0],bytes) or len(row[0])<28:
        return False
    try:
        return AESGCM(key).decrypt(row[0][:12],row[0][12:],KEY_CHECK[1])==KEY_CHECK[0]
    except InvalidTag:
        return False

def rekey_database(path,old_key,new_key):
    """Re-encrypt every message body and the verifier of the database at `path`
    (a private working copy, not the live file) from old_key to new_key, in one
    transaction. AAD (room, sender, recipient, seq) is unchanged. Rows that do
    not authenticate under old_key are left as they are (they stay unreadable).
    Returns (reencrypted, unreadable)."""
    if not verify_key(path,old_key):
        raise ValueError("Wrong key")
    old,new=AESGCM(old_key),AESGCM(new_key)
    def seal(data,aad):
        nonce=secrets.token_bytes(12)
        return nonce+new.encrypt(nonce,data,aad)
    done=bad=0
    with closing(sqlite3.connect(path,timeout=10)) as c,c:
        c.execute("BEGIN IMMEDIATE")
        rows=c.execute("SELECT seq,room,sender,recipient,body FROM messages").fetchall()
        for seq,room,sender,recipient,body in rows:
            aad=EncryptedStore.aad(room,sender,recipient,seq)
            try:
                if not isinstance(body,bytes) or len(body)<28:
                    raise InvalidTag()
                plain=old.decrypt(body[:12],body[12:],aad)
            except InvalidTag:
                bad+=1
                continue
            c.execute("UPDATE messages SET body=? WHERE seq=?",(seal(plain,aad),seq))
            done+=1
        c.execute("UPDATE security_meta SET verifier=? WHERE id=1",(seal(*KEY_CHECK),))
    return done,bad

def count_readable(path,key):
    """(readable, unreadable) message bodies under `key`. Read-only."""
    cipher=AESGCM(key)
    ok=bad=0
    with closing(_ro(path)) as c:
        for seq,room,sender,recipient,body in c.execute("SELECT seq,room,sender,recipient,body FROM messages"):
            try:
                if not isinstance(body,bytes) or len(body)<28:
                    raise InvalidTag()
                cipher.decrypt(body[:12],body[12:],EncryptedStore.aad(room,sender,recipient,seq))
                ok+=1
            except InvalidTag:
                bad+=1
    return ok,bad

class RateLimiter:
    """Sliding-window counter per authenticated identity (bounded by the registry)."""
    def __init__(self,limit,window,clock=time.monotonic):
        self.limit,self.window,self.clock=limit,window,clock
        self.events={}
        self.lock=threading.Lock()
    def check(self,key):
        now=self.clock()
        with self.lock:
            q=self.events.setdefault(key,deque())
            while q and q[0]<=now-self.window:
                q.popleft()
            if len(q)>=self.limit:
                raise RateLimited(max(1,math.ceil(q[0]+self.window-now)))
            q.append(now)

Identity=namedtuple("Identity","room agent epoch revoked")

def parse_registry(data):
    """Token registry: v1 = {sha256: {room, agent[, epoch]}}; v2 adds a revocation list:
    {"version": 2, "tokens": {...}, "revoked": {"room/agent": {room, agent, revoked_at}}}."""
    if isinstance(data,dict) and data.get("version")==2:
        tokens,revoked=data.get("tokens"),data.get("revoked",{})
    else:
        tokens,revoked=data,{}
    if not isinstance(tokens,dict) or not isinstance(revoked,dict):
        raise ValueError("Invalid registry")
    return tokens,frozenset((ident(r["room"]),ident(r["agent"])) for r in revoked.values())

class ScopedAPI:
    def __init__(self,store,registry,send_rate=DEFAULTS["send_rate"],send_window=DEFAULTS["send_window"]):
        self.store,self.registry=store,Path(registry)
        self.limiter=RateLimiter(send_rate,send_window)
        self.register_limiter=RateLimiter(10,60)  # /register writes too: throttle it per identity
    def authenticate(self,auth):
        if not isinstance(auth,str) or not auth.startswith("Bearer "):
            raise Denied()
        token=auth[7:]
        if len(token)!=64 or any(x not in "0123456789abcdef" for x in token):
            raise Denied()
        digest=hashlib.sha256(token.encode()).hexdigest()
        tokens,revoked=parse_registry(json.loads(self.registry.read_text()))
        for h,i in tokens.items():
            if secrets.compare_digest(h,digest):
                room,agent=ident(i["room"]),ident(i["agent"])
                epoch=i.get("epoch",0)
                if (room,agent) in revoked or type(epoch) is not int or epoch<0:
                    raise Denied()
                return Identity(room,agent,epoch,revoked)
        raise Denied()
    def identity(self,auth):
        return tuple(self.authenticate(auth)[:2])
    def call(self,route,auth,data,who=None):
        who=who or self.authenticate(auth)
        room,agent=who.room,who.agent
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
        if route=="/send":
            if (room,data.get("recipient")) in who.revoked:
                raise ValueError("Recipient revoked")
            self.limiter.check((room,agent))
        elif route=="/register":
            self.register_limiter.check((room,agent))
        try:
            if route=="/register":
                return method(**data,epoch=who.epoch)
            self.store.apply_epoch(room,agent,who.epoch)
            result=method(**data)
        except sqlite3.OperationalError as exc:
            if getattr(exc,"sqlite_errorcode",None)==getattr(sqlite3,"SQLITE_FULL",13) or "full" in str(exc).lower():
                raise QuotaExceeded() from None
            raise
        if route=="/agents":
            result=[a for a in result if (room,a["id"]) not in who.revoked]
        return result

class Retention(threading.Thread):
    """Broker-side retention, so the broker stays the only database writer."""
    def __init__(self,store,days,interval,on_purge=None,clock=time.time):
        super().__init__(name="retention",daemon=True)
        self.store,self.days,self.interval,self.on_purge,self.clock=store,days,interval,on_purge,clock
        self.stopped=threading.Event()
    def run_once(self):
        count=self.store.purge_older_than(self.clock()-self.days*86400)
        if self.on_purge:
            self.on_purge(count)
        return count
    def run(self):
        while not self.stopped.is_set():
            try:
                self.run_once()
            except Exception as exc:  # keep serving; report the class only
                if self.on_purge:
                    self.on_purge(None,type(exc).__name__)
            self.stopped.wait(self.interval)
    def stop(self):
        self.stopped.set()

class _DeadlineReader(io.RawIOBase):
    """Socket reader enforcing one absolute deadline for the whole request."""
    def __init__(self,sock,deadline):
        self.sock,self.deadline=sock,deadline
    def readable(self):
        return True
    def readinto(self,buffer):
        remaining=self.deadline-time.monotonic()
        if remaining<=0:
            raise TimeoutError("Request deadline exceeded")
        self.sock.settimeout(remaining)
        return self.sock.recv_into(buffer)

ROUTES=("/register","/agents","/send","/inbox")

class AuditLog:
    """JSON-lines audit trail. Fields are identifiers, numbers and exception class
    names only: never a token, token hash, message body or capability list.
    Room/agent come from the authenticated identity, never from request data."""
    def __init__(self,write):
        self.write=write
        self.lock=threading.Lock()
    @classmethod
    def to_file(cls,path,max_bytes=5*2**20,backups=3):
        import logging.handlers
        class Private(logging.handlers.RotatingFileHandler):
            def _open(self):  # 0600 whatever the umask, also after each rotation
                fd=os.open(self.baseFilename,os.O_WRONLY|os.O_APPEND|os.O_CREAT|getattr(os,"O_NOFOLLOW",0),0o600)
                return open(fd,self.mode,encoding=self.encoding,errors=self.errors)
        h=Private(path,maxBytes=max_bytes,backupCount=backups,encoding="utf-8")
        h.setFormatter(logging.Formatter("%(message)s"))
        def write(line):
            h.emit(logging.makeLogRecord({"msg":line,"levelno":logging.INFO,"levelname":"INFO"}))
        audit=cls(write)
        audit.close=h.close
        return audit
    @classmethod
    def to_stream(cls,stream):
        def write(line):
            stream.write(line+"\n")
            stream.flush()
        return cls(write)
    def close(self):
        pass
    def record(self,event,**fields):
        entry={"ts":time.strftime("%Y-%m-%dT%H:%M:%S",time.gmtime())+"Z","event":event}
        entry.update({k:v for k,v in fields.items() if v is not None})
        line=json.dumps(entry,ensure_ascii=True,separators=(",",":"))
        try:
            with self.lock:
                self.write(line)
        except Exception:
            pass  # auditing must never break or block request handling

NO_AUDIT=AuditLog(lambda line:None)

def handler(api,deadline=DEFAULTS["request_deadline"],audit=NO_AUDIT):
    class H(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.rfile.close()  # replace the plain makefile() reader
            self.rfile=io.BufferedReader(_DeadlineReader(self.connection,time.monotonic()+deadline))
            self.status=None
            self.body_pending=True
        def log_message(self,*args):
            pass
        def do_POST(self):
            started=time.monotonic()
            rec={"route":self.path if self.path in ROUTES else "other"}
            try:
                auth=self.headers.get("Authorization","")
                who=api.authenticate(auth)
                rec.update(room=who.room,agent=who.agent)
                size=int(self.headers.get("Content-Length","0"))
                if self.headers.get("Transfer-Encoding") or size<=0:
                    raise ValueError("Invalid request")
                rec["bytes"]=size
                if size>MAX_REQUEST_BYTES:
                    raise TooLarge("Request too large")
                raw_body=self.rfile.read(size)
                self.body_pending=False
                data=json.loads(raw_body)
                result=api.call(self.path,auth,data,who)
                if isinstance(result,dict) and type(result.get("seq")) is int:
                    rec["seq"]=result["seq"]
                elif isinstance(result,list):
                    rec["count"]=len(result)
                self.out(200,result)
            except TimeoutError as e:
                rec["error"]=type(e).__name__
                raise  # deadline hit: drop the connection without a response
            except Denied as e:
                rec["error"]=type(e).__name__
                self.out(403,{"error":"Access denied"})
            except TooLarge as e:
                rec["error"]=type(e).__name__
                self.out(413,{"error":"Message too large"})
            except LimitExceeded as e:
                rec["error"]=type(e).__name__
                self.out(e.status,{"error":e.message},e.retry_after)
            except (ValueError,TypeError,KeyError,RecursionError) as e:
                rec["error"]=type(e).__name__
                self.out(400,{"error":"Invalid request"})
            except sqlite3.OperationalError as e:
                rec["error"]=type(e).__name__
                if "full" in str(e).lower():  # the fixed-size state filesystem is full
                    self.out(QuotaExceeded.status,{"error":QuotaExceeded.message})
                else:
                    self.out(500,{"error":"Request failed"})
            except Exception as e:
                rec["error"]=type(e).__name__
                self.out(500,{"error":"Request failed"})
            finally:
                audit.record("request",status=self.status or "dropped",
                             ms=round((time.monotonic()-started)*1000,1),**rec)
        def drain(self):
            # A response sent while the client is still writing its body, followed by
            # close(), makes the kernel reset the connection and the client may lose
            # the response. Discard the declared body first (bounded size, same
            # deadline as the request); never parse or keep it.
            if not self.body_pending:
                return
            self.body_pending=False
            try:
                size=int(self.headers.get("Content-Length","0"))
            except (TypeError,ValueError):
                return
            if self.headers.get("Transfer-Encoding") or not 0<size<=MAX_REQUEST_BYTES:
                return
            try:
                while size>0:
                    chunk=self.rfile.read(min(size,65536))
                    if not chunk:
                        return
                    size-=len(chunk)
            except (OSError,TimeoutError):
                return
        def out(self,status,obj,retry_after=None):
            self.drain()
            self.status=status
            self.connection.settimeout(5)
            raw=json.dumps(obj,ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(raw)))
            self.send_header("Cache-Control","no-store")
            self.send_header("Connection","close")
            if retry_after:
                self.send_header("Retry-After",str(retry_after))
            self.end_headers()
            self.wfile.write(raw)
    return H

_BUSY_BODY=b'{"error":"Broker busy"}'
BUSY=(b"HTTP/1.0 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: "
      +str(len(_BUSY_BODY)).encode()+b"\r\nConnection: close\r\n\r\n"+_BUSY_BODY)

if hasattr(socketserver,"UnixStreamServer"):
    class SecureServer(socketserver.ThreadingMixIn,socketserver.UnixStreamServer):
        """One thread per connection, at most max_connections at a time."""
        daemon_threads=True
        def __init__(self,path,handler_class,max_connections=DEFAULTS["max_connections"],audit=NO_AUDIT):
            self.slots=threading.BoundedSemaphore(max_connections)
            self.audit=audit
            super().__init__(path,handler_class)
        def process_request(self,request,client_address):
            if not self.slots.acquire(blocking=False):
                self.audit.record("busy",status=503)
                try:
                    request.setblocking(False)
                    request.send(BUSY)
                except OSError:
                    pass
                self.shutdown_request(request)
                return
            try:
                super().process_request(request,client_address)
            except BaseException:
                self.slots.release()
                raise
        def process_request_thread(self,request,client_address):
            try:
                super().process_request_thread(request,client_address)
            finally:
                self.slots.release()

def make_server(path,api,max_connections=DEFAULTS["max_connections"],deadline=DEFAULTS["request_deadline"],socket_mode=0o600,audit=NO_AUDIT):
    if socket_mode not in (0o600,0o660):
        raise ValueError("Socket mode must be 0600 or 0660")
    server=SecureServer(str(path),handler(api,deadline,audit),max_connections,audit)
    os.chmod(path,socket_mode)
    return server

def settings_from_env(environ):
    """Operator settings; environment of the broker process only, never agent input."""
    def number(name,default):
        raw=environ.get(name,"").strip()
        if not raw:
            return default
        try:
            value=int(raw)
        except ValueError:
            raise SystemExit(name+" must be a positive integer") from None
        if value<1:
            raise SystemExit(name+" must be a positive integer")
        return value
    def days(name,default):
        raw=environ.get(name,"").strip()
        if not raw:
            return default
        if not raw.isdigit() or int(raw)>36500:
            raise SystemExit(name+" must be an integer from 0 (keep forever) to 36500")
        return int(raw)
    audit=environ.get("OC_AUDIT","file").strip() or "file"
    if audit not in ("file","stderr","off"):
        raise SystemExit("OC_AUDIT must be file, stderr or off")
    mode=environ.get("OC_SOCKET_MODE","0600").strip()
    if mode not in ("0600","0660"):
        raise SystemExit("OC_SOCKET_MODE must be 0600 or 0660")
    return {"max_connections":number("OC_MAX_CONNECTIONS",DEFAULTS["max_connections"]),
            "request_deadline":number("OC_REQUEST_DEADLINE",DEFAULTS["request_deadline"]),
            "max_db_bytes":number("OC_MAX_DB_BYTES",DEFAULTS["max_db_bytes"]),
            "max_room_messages":number("OC_MAX_ROOM_MESSAGES",DEFAULTS["max_room_messages"]),
            "send_rate":number("OC_SEND_RATE",DEFAULTS["send_rate"]),
            "send_window":number("OC_SEND_WINDOW",DEFAULTS["send_window"]),
            "retention_days":days("OC_RETENTION_DAYS",DEFAULTS["retention_days"]),
            "retention_interval":number("OC_RETENTION_INTERVAL",DEFAULTS["retention_interval"]),
            "audit":audit,
            "socket_mode":int(mode,8)}

def prepare_socket(path):
    """Remove a stale socket left by a crash; refuse if a broker still answers."""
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

def serve(socket_path,db_path,key_path,registry_path,cfg,audit_path=None):
    """Run until SIGTERM/SIGINT, then shut down cleanly: stop accepting, let
    in-flight requests finish (bounded by the request deadline), unlink the
    socket. Python may run as PID 1 in the container, where signals without a
    handler are ignored, so the handlers are always installed."""
    import signal
    socket_path=Path(socket_path)
    if cfg["audit"]=="file":
        audit=AuditLog.to_file(audit_path)
    elif cfg["audit"]=="stderr":
        audit=AuditLog.to_stream(sys.stderr)
    else:
        audit=NO_AUDIT
    prepare_socket(socket_path)
    store=EncryptedStore(db_path,Path(key_path).read_bytes(),cfg["max_db_bytes"],cfg["max_room_messages"])
    api=ScopedAPI(store,registry_path,cfg["send_rate"],cfg["send_window"])
    retention=None
    if cfg["retention_days"]:
        retention=Retention(store,cfg["retention_days"],cfg["retention_interval"],
                            on_purge=lambda n,error=None:audit.record("retention",count=n,error=error,days=cfg["retention_days"]))
    server=make_server(socket_path,api,cfg["max_connections"],cfg["request_deadline"],cfg["socket_mode"],audit)
    received=[]
    def stop(signum,frame):
        received.append(signum)
        # shutdown() waits for serve_forever() to return: never call it on this thread.
        threading.Thread(target=server.shutdown,daemon=True).start()
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM,stop)
        signal.signal(signal.SIGINT,stop)
    audit.record("start",retention_days=cfg["retention_days"])
    if retention:
        retention.start()
    try:
        server.serve_forever()
    finally:
        server.server_close()  # no new connections from here on
        socket_path.unlink(missing_ok=True)
        if retention:
            retention.stop()
        deadline=time.monotonic()+cfg["request_deadline"]+5
        drained=0
        for _ in range(cfg["max_connections"]):  # wait for in-flight handlers
            if server.slots.acquire(timeout=max(0,deadline-time.monotonic())):
                drained+=1
        audit.record("stop",signal=received[0] if received else None,
                     unfinished=cfg["max_connections"]-drained or None)
        audit.close()

def main():
    os.umask(0o077)
    cfg=settings_from_env(os.environ)
    serve("/channel/broker.sock","/state/secure.sqlite3","/secrets/data.key","/secrets/agents.json",
          cfg,"/state/audit.log")

if __name__=="__main__":
    main()
