import asyncio
import importlib.util
import os
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from openconsensus import RoomStore, handler

@unittest.skipUnless(importlib.util.find_spec("mcp"), "Install requirements-mcp.txt")
class MCPTests(unittest.TestCase):
    def test_stdio_handshake_and_message(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        with tempfile.TemporaryDirectory() as tmp:
            store = RoomStore(Path(tmp)/"rooms.db")
            token = "test-only-token-01234567890123456789"
            store.register("team", "reviewer", ["review"])
            http = ThreadingHTTPServer(("127.0.0.1", 0), handler(store, token))
            thread = threading.Thread(target=http.serve_forever, daemon=True)
            thread.start()
            async def run():
                params = StdioServerParameters(command=sys.executable,
                    args=[str(Path(__file__).resolve().parents[1]/"mcp_bridge.py"), "--room", "team", "--agent", "builder", "--broker-port", str(http.server_port)],
                    env={**os.environ, "OPENCONSENSUS_TOKEN":token})
                async with stdio_client(params) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        listed = await session.list_tools()
                        self.assertEqual({t.name for t in listed.tools}, {"join_room","list_agents","send_message","read_inbox","inbox_status","ack"})
                        joined = await session.call_tool("join_room", {"capabilities":["code"]})
                        self.assertFalse(joined.isError)
                        sent = await session.call_tool("send_message", {"recipient":"reviewer","body":"Please review"})
                        self.assertFalse(sent.isError)
                        self.assertEqual(store.inbox("team","reviewer")[0]["body"], "Please review")
                        store.send("team","reviewer","builder","Reviewed")
                        received = await session.call_tool("read_inbox", {"after":0})
                        self.assertFalse(received.isError)
                        self.assertIn("Reviewed", str(received))
            try:
                asyncio.run(asyncio.wait_for(run(), timeout=40))
            finally:
                http.shutdown()
                http.server_close()
                thread.join(timeout=3)
