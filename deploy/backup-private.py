"""Offline recovery tools. Operator only; never expose as MCP tools.

A snapshot contains ciphertext plus metadata, not the key or token registry.
Verify with the separately stored key. Recovery always uses a NEW directory.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import stat
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def private_file(path):
    path=Path(path)
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("Expected regular file")
    if os.name=="posix" and (st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)&0o077):
        raise ValueError("File must be owned by operator with no group/other access")
    return path.resolve()


def private_dir(path):
    path=Path(path)
    st=path.lstat()
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("Expected private directory")
    if os.name=="posix" and (st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)&0o077):
        raise ValueError("Directory must be operator-only")
    return path.resolve()


def ro(path):
    return sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=5)


def snapshot(source,target):
    source=private_file(source)
    target=Path(target)
    directory=private_dir(target.parent)
    target=directory/target.name
    if target.resolve()==source or target.exists() or target.is_symlink():
        raise ValueError("Destination must be new")
    fd=os.open(target,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    os.close(fd)
    end=time.monotonic()+120
    try:
        with closing(ro(source)) as src, closing(sqlite3.connect(target,timeout=5)) as dst:
            def progress(status,remaining,total):
                if time.monotonic()>end:
                    raise TimeoutError("Snapshot deadline exceeded")
            src.backup(dst,pages=64,progress=progress,sleep=0.05)
            if dst.execute("PRAGMA quick_check").fetchone()[0]!="ok":
                raise ValueError("Snapshot integrity check failed")
        with target.open("r+b") as handle:
            os.fsync(handle.fileno())
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return target


def verify(database,keyfile):
    database=private_file(database)
    key=private_file(keyfile).read_bytes()
    if len(key)!=32:
        raise ValueError("Invalid key")
    aes=AESGCM(key)
    def decrypt(value,aad):
        if not isinstance(value,bytes) or len(value)<28:
            raise ValueError("Invalid ciphertext")
        return aes.decrypt(value[:12],value[12:],aad)
    count=0
    with closing(ro(database)) as c:
        if c.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
            raise ValueError("Database integrity check failed")
        verifier=c.execute("SELECT verifier FROM security_meta WHERE id=1").fetchone()
        if not verifier or decrypt(verifier[0],b"key-check")!=b"OpenConsensus":
            raise ValueError("Key verification failed")
        for seq,room,sender,recipient,body in c.execute("SELECT seq,room,sender,recipient,body FROM messages"):
            aad=json.dumps(["oc-v1",room,sender,recipient,seq],separators=(",",":")).encode()
            decrypt(body,aad).decode("utf-8")
            count+=1
    return count


def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("snapshot","verify"))
    p.add_argument("--database",type=Path,required=True)
    p.add_argument("--destination",type=Path)
    p.add_argument("--key-file",type=Path)
    a=p.parse_args()
    if os.name=="posix" and os.geteuid()==0:
        p.error("Run as the dedicated non-root operator")
    try:
        if a.action=="snapshot":
            if a.destination is None or a.key_file is not None:
                p.error("snapshot requires --destination; do not supply a key")
            snapshot(a.database,a.destination)
            print("PASS: ciphertext database snapshot created")
        else:
            if a.key_file is None or a.destination is not None:
                p.error("verify requires --key-file")
            count=verify(a.database,a.key_file)
            print("PASS: database integrity and authenticated message rows:",count)
    except Exception as exc:
        # No paths, secret material, plaintext, or traceback in routine output.
        raise SystemExit("FAIL: recovery check ("+type(exc).__name__+")") from None


if __name__=="__main__":
    main()
