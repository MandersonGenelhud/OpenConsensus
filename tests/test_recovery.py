import importlib.util
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import unittest
from contextlib import closing

from secure_broker import EncryptedStore

spec=importlib.util.spec_from_file_location("oc_recovery",Path(__file__).resolve().parents[1]/"deploy"/"backup-private.py")
recovery=importlib.util.module_from_spec(spec)
spec.loader.exec_module(recovery)


class RecoveryTests(unittest.TestCase):
    def test_snapshot_verify_and_recovery(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            if os.name=="posix":
                base.chmod(0o700)
            key=secrets.token_bytes(32)
            keyfile=base/"key"
            keyfile.write_bytes(key)
            keyfile.chmod(0o600)
            db=base/"source.sqlite3"
            store=EncryptedStore(db,key)
            db.chmod(0o600)
            store.register("demo","alice",[])
            store.register("demo","bob",[])
            secret="private recovery canary"
            store.send("demo","alice","bob",secret)
            target=base/"backup.sqlite3"
            recovery.snapshot(db,target)
            self.assertNotIn(secret.encode(),target.read_bytes())
            self.assertEqual(recovery.verify(target,keyfile),1)
            self.assertEqual(EncryptedStore(target,key).inbox("demo","bob")[0]["body"],secret)
            with self.assertRaises(ValueError):
                recovery.snapshot(db,target)
            wrong=base/"wrong"
            wrong.write_bytes(secrets.token_bytes(32))
            wrong.chmod(0o600)
            with self.assertRaises(Exception):
                recovery.verify(target,wrong)
            with closing(sqlite3.connect(target)) as c,c:
                c.execute("UPDATE messages SET body=?",(b"x"*32,))
            with self.assertRaises(Exception):
                recovery.verify(target,keyfile)
