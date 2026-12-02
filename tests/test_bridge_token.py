"""Per-agent credential handling of mcp_bridge.py: --token-file, redaction, no leaks."""
import asyncio
import importlib.util
import os
import pickle
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from mcp_bridge import BrokerClient, TokenError, load_token, read_token_file
from openconsensus import RoomStore, handler

ROOT = Path(__file__).resolve().parents[1]
POSIX = os.name == "posix"

class TokenFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="oc-tok-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.token = secrets.token_hex(32)

    def write(self, name, content, mode=0o600):
        path = self.tmp/name
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        os.chmod(path, mode)
        return path

    def assert_refused(self, path, message):
        with self.assertRaises(TokenError) as ctx:
            read_token_file(str(path))
        self.assertIn(message, str(ctx.exception))
        self.assertNotIn(self.token, str(ctx.exception))
        self.assertNotIn(self.token, repr(ctx.exception))

    def test_reads_and_strips(self):
        path = self.write("ok", "\n  %s \r\n" % self.token)
        self.assertEqual(read_token_file(str(path)), self.token)

    def test_refusals(self):
        self.assert_refused(self.tmp/"missing", "Cannot open token file")
        self.assert_refused(self.write("empty", ""), "Invalid token format")
        self.assert_refused(self.write("spaces", self.token[:32] + " " + self.token[32:]), "Invalid token format")
        self.assert_refused(self.write("utf8", self.token + "é"), "ASCII only")
        self.assert_refused(self.write("big", "a" * 5000), "too large")
        if hasattr(os, "symlink"):
            target = self.write("target", self.token)
            link = self.tmp/"link"
            try:
                link.symlink_to(target)
            except OSError:
                pass  # Windows without symlink privilege
            else:
                self.assert_refused(link, "symlink")
        self.assert_refused(self.tmp, "Cannot open token file" if os.name == "nt" else "regular file")

    @unittest.skipUnless(POSIX, "POSIX permission bits")
    def test_group_or_world_access_refused(self):
        for mode in (0o640, 0o604, 0o660, 0o644, 0o620):
            with self.subTest(oct(mode)):
                self.assert_refused(self.write("loose%o" % mode, self.token, mode), "chmod 600")
        self.assertEqual(read_token_file(str(self.write("ro", self.token, 0o400))), self.token)

    @unittest.skipUnless(POSIX and os.geteuid() == 0, "needs root to create a file owned by someone else")
    def test_foreign_owner_refused(self):
        path = self.write("foreign", self.token)
        os.chown(path, 65534, -1)
        self.assert_refused(path, "owned by the user")

    def test_load_token_precedence_and_env_fallback(self):
        warnings = []
        path = self.write("ok", self.token)
        env = {"OPENCONSENSUS_TOKEN": "x" * 30}
        self.assertEqual(load_token(str(path), env, warnings.append), self.token)
        self.assertNotIn("OPENCONSENSUS_TOKEN", env, "the variable is removed from the environment")
        self.assertIn("ignored", warnings[-1])
        env = {"OPENCONSENSUS_TOKEN": " %s\n" % self.token}
        self.assertEqual(load_token(None, env, warnings.append), self.token)
        self.assertIn("deprecated", warnings[-1])
        with self.assertRaises(TokenError):
            load_token(None, {}, warnings.append)
        self.assertFalse(any(self.token in w for w in warnings))

class RedactionTests(unittest.TestCase):
    def test_token_never_in_repr_vars_pickle_or_errors(self):
        token = secrets.token_hex(32)
        client = BrokerClient("one", "alice", token, 1)  # port 1: nothing listens
        for text in (repr(client), str(client), repr(vars(client)), str(vars(client))):
            self.assertNotIn(token, text)
        with self.assertRaises(TypeError):
            pickle.dumps(client)
        with self.assertRaises(RuntimeError) as ctx:
            client.agents()
        self.assertRegex(str(ctx.exception), r"^Broker unreachable: \w+$")
        self.assertIsNone(ctx.exception.__cause__)
        self.assertTrue(ctx.exception.__suppress_context__)
        for bad in ("short", "x" * 30 + "\r\nX-Injected: 1", "tok en" * 5, "é" * 30):
            with self.subTest(bad=bad[:8]), self.assertRaises(TokenError) as e:
                BrokerClient("one", "alice", bad)
            self.assertNotIn(bad, str(e.exception))

@unittest.skipUnless(importlib.util.find_spec("mcp"), "Install requirements-mcp.lock")
class BridgeProcessTests(unittest.TestCase):
    """The real bridge subprocess, launched as an MCP host would launch it."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.token = "tok-" + secrets.token_hex(24)
        self.store = RoomStore(self.dir/"rooms.db")
        self.store.register("team", "reviewer", ["review"])
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.store, self.token))
        thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        thread.start()
        def stop():
            self.http.shutdown()
            self.http.server_close()
            thread.join(timeout=3)
        self.addCleanup(stop)
        self.token_file = self.dir/"claude.token"
        self.token_file.write_text(self.token + "\n")
        os.chmod(self.token_file, 0o600)

    def argv(self, *extra):
        return [sys.executable, str(ROOT/"mcp_bridge.py"), "--room", "team", "--agent", "builder",
                "--broker-port", str(self.http.server_port), *extra]

    def env(self):
        return {k: v for k, v in os.environ.items() if k != "OPENCONSENSUS_TOKEN"}

    def test_token_file_session_leaks_nothing(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        argv = self.argv("--token-file", str(self.token_file))
        self.assertFalse(any(self.token in a for a in argv))
        errlog = open(self.dir/"stderr.txt", "w+")
        self.addCleanup(errlog.close)
        outputs = []
        async def run():
            params = StdioServerParameters(command=argv[0], args=argv[1:], env=self.env())
            async with stdio_client(params, errlog=errlog) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    self.assertEqual({t.name for t in tools.tools}, {"join_room", "list_agents", "send_message", "read_inbox",
                                                                     "inbox_status", "ack"})
                    outputs.append(tools)
                    joined = await session.call_tool("join_room", {"capabilities": ["code"]})
                    self.assertFalse(joined.isError)
                    sent = await session.call_tool("send_message", {"recipient": "reviewer", "body": "hello"})
                    self.assertFalse(sent.isError)
                    failed = await session.call_tool("send_message", {"recipient": "nobody", "body": "x"})
                    self.assertTrue(failed.isError)
                    self.assertIn("HTTP 400", str(failed))
                    outputs.extend([joined, sent, failed, await session.call_tool("read_inbox", {"after": 0}),
                                    await session.call_tool("list_agents", {})])
        asyncio.run(asyncio.wait_for(run(), timeout=40))
        self.assertEqual(self.store.inbox("team", "reviewer")[0]["body"], "hello")
        errlog.seek(0)
        for text in [str(o) for o in outputs] + [errlog.read()]:
            self.assertNotIn(self.token, text)

    def test_bad_token_file_exits_without_leaking(self):
        if POSIX:
            os.chmod(self.token_file, 0o644)
            r = subprocess.run(self.argv("--token-file", str(self.token_file)), capture_output=True,
                               text=True, env=self.env(), timeout=30, stdin=subprocess.DEVNULL)
            self.assertEqual(r.returncode, 2)
            self.assertIn("chmod 600", r.stderr)
            self.assertNotIn(self.token, r.stderr + r.stdout)
        r = subprocess.run(self.argv(), capture_output=True, text=True, env=self.env(), timeout=30,
                           stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 2)
        self.assertIn("--token-file", r.stderr)

if __name__ == "__main__":
    unittest.main()
