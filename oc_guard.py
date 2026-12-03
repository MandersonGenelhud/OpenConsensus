"""Shared protections against password guessing and stolen tokens (standard library only).

Used by the secure broker and by the FrameChain studio endpoint. Both listen on Unix
sockets only, so the kernel tells us which account (uid) and process (pid) is calling:
that identity cannot be forged by the caller, unlike anything inside the request.

* ``AuthGuard`` blocks guessing. A source that presents unknown tokens is blocked after a
  few failures, with blocks that double each time. While a source is blocked, even a
  correct token is refused, so guessing cannot continue. When failures from all sources
  together reach ``global_limit`` (1000 per hour by default), a lockdown starts: only
  accounts that already used a valid token before the attack may continue.
* ``TokenPins`` detects copied tokens ("trust on first use"). The first account that uses
  a token owns it. Use of the same token from another account is refused, and the token is
  marked compromised: it is refused everywhere, the owner included, until the operator
  issues a new one.

Revoked or expired tokens are refused but do not count as guessing. This way a worker left
running with an old token cannot lock out the other agents of the same account.
"""
import json
import os
import socket
import struct
import threading
import time
from collections import deque
from pathlib import Path


def peer_credentials(sock):
    """(pid, uid, gid) of the process at the other end of a Unix socket, or None."""
    opt = getattr(socket, "SO_PEERCRED", None)
    if opt is None or getattr(sock, "family", None) != getattr(socket, "AF_UNIX", object()):
        return None
    try:
        return struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, opt, struct.calcsize("3i")))
    except (OSError, struct.error):
        return None


def source_of(peer):
    return "uid:%d" % peer[1] if peer else "unknown"


class AuthGuard:
    def __init__(self, per_source=10, window=300, base_block=60, max_block=86400, global_limit=1000,
                 global_window=3600, lockdown_s=1800, max_sources=4096, clock=time.monotonic, alert=None):
        self.per_source, self.window = per_source, window
        self.base_block, self.max_block = base_block, max_block
        self.global_limit, self.global_window, self.lockdown_s = global_limit, global_window, lockdown_s
        self.max_sources, self.clock = max_sources, clock
        self.alert = alert or (lambda kind, **detail: None)
        self.lock = threading.Lock()
        self.fails, self.blocked, self.strikes = {}, {}, {}
        self.trusted = set()
        self.global_fails = deque(maxlen=global_limit * 2)
        self.lockdown_until = 0.0
        self.counters = {"failures": 0, "refused_while_blocked": 0, "blocks": 0, "lockdowns": 0}

    def check(self, source):
        """0 when the source may try now, otherwise the seconds to wait."""
        now = self.clock()
        with self.lock:
            until = self.blocked.get(source, 0)
            if until <= now and self.lockdown_until > now and source not in self.trusted:
                until = self.lockdown_until
            if until > now:
                self.counters["refused_while_blocked"] += 1
                return max(1, int(until - now + 0.999))
            return 0

    def failure(self, source):
        """An unknown or malformed token was presented by this source."""
        now, alerts = self.clock(), []
        with self.lock:
            self.counters["failures"] += 1
            if source not in self.fails and len(self.fails) >= self.max_sources:
                self._forget(now)
            q = self.fails.setdefault(source, deque())
            q.append(now)
            while q and q[0] <= now - self.window:
                q.popleft()
            g = self.global_fails
            g.append(now)
            while g and g[0] <= now - self.global_window:
                g.popleft()
            if len(q) >= self.per_source:
                strikes = self.strikes.get(source, 0) + 1
                self.strikes[source] = strikes
                seconds = min(self.max_block, self.base_block * 2 ** (strikes - 1))
                self.blocked[source] = now + seconds
                q.clear()
                self.counters["blocks"] += 1
                alerts.append(("source_blocked", {"source": source, "seconds": seconds, "strikes": strikes}))
            if len(g) >= self.global_limit and self.lockdown_until <= now:
                self.lockdown_until = now + self.lockdown_s
                self.counters["lockdowns"] += 1
                alerts.append(("lockdown", {"failures": len(g), "window_s": self.global_window,
                                            "seconds": self.lockdown_s}))
        for kind, detail in alerts:
            self.alert(kind, **detail)

    def success(self, source):
        with self.lock:
            self.fails.pop(source, None)
            if len(self.trusted) < self.max_sources:
                self.trusted.add(source)

    def _forget(self, now):
        for src in [s for s, q in self.fails.items() if not q or q[-1] <= now - self.window]:
            del self.fails[src]
        while len(self.fails) >= self.max_sources:
            del self.fails[next(iter(self.fails))]

    def status(self):
        now = self.clock()
        with self.lock:
            return {"blocked": {s: int(u - now) for s, u in self.blocked.items() if u > now},
                    "lockdown_s": max(0, int(self.lockdown_until - now)),
                    "recent_failures": len(self.global_fails), **self.counters}


class TokenPins:
    """Trust on first use, kept in a private JSON file (or in memory when path is None)."""

    def __init__(self, path=None, alert=None, clock=time.time):
        self.path, self.clock = (Path(path) if path else None), clock
        self.alert = alert or (lambda kind, **detail: None)
        self.lock = threading.Lock()
        self.pins = {}
        if self.path and self.path.is_file():
            try:
                data = json.loads(self.path.read_text())
                self.pins = data if isinstance(data, dict) else {}
            except ValueError:
                self.pins = {}

    def _save(self):
        if not self.path:
            return
        tmp = self.path.with_name(self.path.name + ".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with open(fd, "w", encoding="utf-8") as handle:
            json.dump(self.pins, handle)
        os.replace(tmp, self.path)

    def check(self, key, peer, label=None):
        """True when this account may use the token identified by key.

        key: the token's sha256 (a new token gets a fresh pin); never the token itself.
        label: a readable name for alerts (for example "room/agent"); the key is not reported."""
        if peer is None:  # platform without peer credentials: nothing to compare
            return True
        pid, uid = peer[0], peer[1]
        with self.lock:
            rec = self.pins.get(key)
            if rec is None:
                self.pins[key] = {"uid": uid, "since": round(self.clock()), "label": label}
                self._save()
                return True
            if rec.get("compromised"):
                return False
            if rec.get("uid") == uid:
                return True
            rec.update(compromised=True, foreign_uid=uid, foreign_pid=pid, at=round(self.clock()))
            self._save()
        self.alert("token_misuse", label=label, owner_uid=rec["uid"], uid=uid, pid=pid)
        return False

    def report(self):
        with self.lock:
            return json.loads(json.dumps(self.pins))
