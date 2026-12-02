"""DEPRECATED thin wrapper kept for earlier runbooks and tests.

The supported backup path is deploy/security-admin.py (backup, backup-key,
verify-backup, restore; docs/OPERATIONS.md section 6). These two commands reuse
its implementation:

  snapshot --database DB --destination NEW_FILE   consistent ciphertext copy (no key, no registry)
  verify   --database DB --key-file KEY            strict check: integrity, key-check, every row authenticates

Operator only; never expose as MCP tools. Recovery always uses a NEW directory.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import stat

_spec = importlib.util.spec_from_file_location("oc_security_admin", Path(__file__).resolve().parent / "security-admin.py")
admin = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(admin)


def private_file(path):
    path = Path(path)
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("Expected regular file")
    if os.name == "posix" and (st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077):
        raise ValueError("File must be owned by operator with no group/other access")
    return path.resolve()


def private_dir(path):
    path = Path(path)
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("Expected private directory")
    if os.name == "posix" and (st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077):
        raise ValueError("Directory must be operator-only")
    return path.resolve()


def snapshot(source, target):
    source = private_file(source)
    target = Path(target)
    target = private_dir(target.parent) / target.name
    if target.resolve() == source or target.exists() or target.is_symlink():
        raise ValueError("Destination must be new")
    os.close(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    try:
        if admin.sqlite_copy(source, target) != "ok":
            raise ValueError("Snapshot integrity check failed")
        with target.open("r+b") as handle:  # r+b: fsync needs a writable handle on Windows
            os.fsync(handle.fileno())
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return target


def verify(database, keyfile):
    key = private_file(keyfile).read_bytes()
    if len(key) != 32:
        raise ValueError("Invalid key")
    try:
        return admin.verify_database(private_file(database), key)
    except SystemExit as exc:
        raise ValueError(str(exc)) from None


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("action", choices=("snapshot", "verify"))
    p.add_argument("--database", type=Path, required=True)
    p.add_argument("--destination", type=Path)
    p.add_argument("--key-file", type=Path)
    a = p.parse_args()
    if os.name == "posix" and os.geteuid() == 0:
        p.error("Run as the dedicated non-root operator")
    try:
        if a.action == "snapshot":
            if a.destination is None or a.key_file is not None:
                p.error("snapshot requires --destination; do not supply a key")
            snapshot(a.database, a.destination)
            print("PASS: ciphertext database snapshot created")
        else:
            if a.key_file is None or a.destination is not None:
                p.error("verify requires --key-file")
            print("PASS: database integrity and authenticated message rows:", verify(a.database, a.key_file))
    except Exception as exc:
        # No paths, secret material, plaintext, or traceback in routine output.
        raise SystemExit("FAIL: recovery check (" + type(exc).__name__ + ")") from None
    print("NOTE: deprecated; use deploy/security-admin.py backup / verify-backup (docs/OPERATIONS.md section 6)")


if __name__ == "__main__":
    main()
