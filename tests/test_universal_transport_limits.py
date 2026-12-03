"""Regression tests for the agent service's bounded transport."""
import os
import socket
import threading
import tempfile
import time
import unittest
from pathlib import Path

from universal_tools.service import Tokens, serve, UnixServer
from universal_tools.mcp_tools import ToolsClient


class Gateway:
    def discover(self, room, agent):
        return [{"room": room, "agent": agent}]


@unittest.skipUnless(os.name == "posix" and UnixServer is not None, "Unix sockets required")
class TransportLimits(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / "tools.sock")
        tokens = Tokens(Path(self.tmp.name) / "tokens.json")
        self.token = tokens.issue("demo", "alice")
        self.server = serve(Gateway(), tokens, self.path, max_connections=1, read_timeout=0.5)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(3)
        sock.connect(self.path)
        self.addCleanup(sock.close)
        return sock

    def wait_for_slot(self, busy):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            available = self.server.slots.acquire(blocking=False)
            if available:
                self.server.slots.release()
            if available == (not busy):
                return
            time.sleep(0.01)
        self.fail("connection slot did not reach expected state")

    def test_incomplete_headers_expire_and_capacity_recovers(self):
        first = self.connect()
        first.sendall(b"POST /discover HTTP/1.0\r\n")
        self.wait_for_slot(True)
        second = self.connect()
        try:
            self.assertEqual(second.recv(1), b"")
        except (ConnectionResetError, BrokenPipeError):
            pass
        self.wait_for_slot(False)
        result = ToolsClient(self.path, self.token).call("/discover")
        self.assertEqual(result["tools"], [{"room": "demo", "agent": "alice"}])

    def test_incomplete_authenticated_body_expires(self):
        sock = self.connect()
        header = ("POST /discover HTTP/1.0\r\nAuthorization: Bearer " + self.token +
                  "\r\nContent-Length: 10\r\n\r\n{").encode()
        sock.sendall(header)
        self.wait_for_slot(True)
        self.wait_for_slot(False)
        result = ToolsClient(self.path, self.token).call("/discover")
        self.assertEqual(result["tools"][0]["agent"], "alice")


if __name__ == "__main__":
    unittest.main()
