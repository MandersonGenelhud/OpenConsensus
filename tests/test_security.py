from contextlib import closing
import hashlib
import json
import secrets
import socket
from socketserver import TCPServer
import tempfile
import threading
import unittest
from pathlib import Path
from cryptography.exceptions import InvalidTag
from mcp_bridge import BrokerClient
from secure_broker import EncryptedStore, ScopedAPI, Denied, handler

class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)
        self.key=secrets.token_bytes(32)
        self.store=EncryptedStore(self.path/"secure.db",self.key)
        self.reg=self.path/"agents.json"
        self.a,self.b,self.c=[secrets.token_hex(32) for _ in range(3)]
        self.records={hashlib.sha256(t.encode()).hexdigest():{"room":r,"agent":a}
                      for t,r,a in [(self.a,"one","alice"),(self.b,"one","bob"),(self.c,"two","charlie")]}
        self.reg.write_text(json.dumps(self.records))
        self.api=ScopedAPI(self.store,self.reg)
        for t,r,a in [(self.a,"one","alice"),(self.b,"one","bob"),(self.c,"two","charlie")]:
            self.api.call("/register","Bearer "+t,{"room":r,"agent":a,"capabilities":[]})
    def test_encrypted_round_trip(self):
        body="PRIVATE-MESSAGE-unique-01"
        self.api.call("/send","Bearer "+self.a,{"room":"one","sender":"alice","recipient":"bob","body":body})
        self.assertNotIn(body.encode(),(self.path/"secure.db").read_bytes())
        self.assertEqual(self.api.call("/inbox","Bearer "+self.b,{"room":"one","agent":"bob"})[0]["body"],body)
    def test_impersonation_and_room_denied(self):
        for route,data in [("/inbox",{"room":"one","agent":"bob"}),("/agents",{"room":"two"}),("/send",{"room":"one","sender":"bob","recipient":"alice","body":"fake"}),("/register",{"room":"one","agent":"bob","capabilities":[]})]:
            with self.assertRaises(Denied):
                self.api.call(route,"Bearer "+self.a,data)
    def test_no_shell_file_or_network_routes(self):
        for route in ("/exec","/files","/fetch","/admin"):
            with self.assertRaises(Denied):
                self.api.call(route,"Bearer "+self.a,{"room":"one"})
    def test_revocation(self):
        del self.records[hashlib.sha256(self.a.encode()).hexdigest()]
        self.reg.write_text(json.dumps(self.records))
        with self.assertRaises(Denied):
            self.api.call("/agents","Bearer "+self.a,{"room":"one"})
    def test_wrong_key(self):
        with self.assertRaises(InvalidTag):
            EncryptedStore(self.path/"secure.db",secrets.token_bytes(32))
    def test_tampered_ciphertext(self):
        self.store.send("one","alice","bob","hello")
        with closing(self.store.db()) as c, c:
            data=c.execute("SELECT body FROM messages").fetchone()[0]
            c.execute("UPDATE messages SET body=?",(data[:-1]+bytes([data[-1]^1]),))
        with self.assertRaises(InvalidTag):
            self.store.inbox("one","bob")
    def test_bad_token(self):
        with self.assertRaises(Denied):
            self.api.call("/agents","Bearer "+"0"*64,{"room":"one"})

    @unittest.skipUnless(hasattr(socket, "AF_UNIX"), "Unix sockets unavailable")
    def test_bridge_connects_to_encrypted_broker_over_unix_socket(self):
        class UnixServer(TCPServer):
            address_family = socket.AF_UNIX

        path = str(self.path / "broker.sock")
        with UnixServer(path, handler(self.api)) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                alice = BrokerClient("one", "alice", self.a, socket_path=path)
                bob = BrokerClient("one", "bob", self.b, socket_path=path)
                seq = alice.send("bob", "Revisão concluída")["seq"]
                inbox = bob.inbox()
                self.assertEqual(inbox["messages"][0]["body"], "Revisão concluída")
                self.assertEqual(inbox["next_cursor"], seq)
                self.assertEqual(bob.inbox(after=seq)["messages"], [])
            finally:
                server.shutdown()
                thread.join()

if __name__=="__main__":
    unittest.main()
