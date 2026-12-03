"""End to end over real transports: an MCP client (as Claude Code/Codex would)
talks stdio to universal_tools.mcp_tools, which calls the tools service on a
Unix socket, runs FFmpeg (real when installed, else the fake sandbox), and
shares the result with another agent through the real encrypted broker."""
import asyncio
import os
import shutil
import sys
import threading
import unittest
from pathlib import Path

from mcp_bridge import BrokerClient
from test_secure_path import BrokerFixture, posix_only
from test_universal_gateway import FakeSandbox
from universal_tools.gateway import Gateway, Grants, Registry
from universal_tools.service import Tokens, serve

from universal_tools.executor import local_sandbox_available

REAL = sys.platform.startswith("linux") and bool(shutil.which("ffmpeg") and shutil.which("ffprobe")) \
    and local_sandbox_available()[0]


@posix_only
class ToolsMcpEndToEnd(BrokerFixture):
    def setUp(self):
        super().setUp()
        self.tokens_broker = dict(self.tokens)  # broker fixture: agent -> broker token
        os.chmod(self.tmp, 0o711)
        grants = Grants({"schema": "oc.tools.grants/1", "principals": {
            "one/alice": {"tools": {"ffmpeg": {"operations": "*", "require_approval": ["transcode"]}}}}})
        self.gw = Gateway(self.tmp / "tools-home", Registry(), grants, sandbox="local")
        self.addCleanup(self.gw.store.close)
        if not REAL:
            self.gw._sandbox = FakeSandbox()
        self.tokens = Tokens(self.tmp / "tokens.json")
        self.tools_sock = str(self.tmp / "tools.sock")
        self.tools_server = serve(self.gw, self.tokens, self.tools_sock)
        threading.Thread(target=self.tools_server.serve_forever, daemon=True).start()
        self.addCleanup(self.tools_server.server_close)
        self.addCleanup(self.tools_server.shutdown)
        self.tools_token_file = self.tmp / "alice.tools.token"
        self.broker_token_file = self.tmp / "alice.broker.token"
        for path, value in ((self.tools_token_file, self.tokens.issue("one", "alice")),
                            (self.broker_token_file, self.tokens_for("alice"))):
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as handle:
                handle.write(value)

    def tokens_for(self, agent):
        return self.tokens_broker[agent]

    def test_claude_runs_ffmpeg_and_shares_with_bob(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        root = Path(__file__).resolve().parents[1]

        async def run():
            params = StdioServerParameters(command=sys.executable, cwd=str(root), args=[
                "-m", "universal_tools.mcp_tools", "--tools-socket", self.tools_sock,
                "--tools-token-file", str(self.tools_token_file), "--room", "one", "--agent", "alice",
                "--broker-socket", self.sock, "--broker-token-file", str(self.broker_token_file)],
                env={"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(root)})
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    names = {t.name for t in (await session.list_tools()).tools}
                    self.assertEqual(names, {"tools_catalog", "tools_run", "tools_status", "tools_result",
                                             "tools_upload", "tools_share"})
                    cat = (await session.call_tool("tools_catalog", {})).content[0].text
                    self.assertIn("ffmpeg.test_pattern [create]", cat)
                    if REAL:
                        made = (await session.call_tool("tools_run", {"tool": "ffmpeg", "op": "test_pattern",
                                                                      "params": {"seconds": 1}})).content[0].text
                        self.assertIn("succeeded", made, made)
                        ref = [w for w in made.split() if w.startswith("artifact:sha256:")][0]
                    else:
                        ref = self.gw.put_artifact("one", "alice", b"\x00\x00\x00\x18ftypisom" + b"0" * 40)["ref"]
                    probe = (await session.call_tool("tools_run", {"tool": "ffmpeg", "op": "probe",
                                                                   "inputs": {"input": ref}})).content[0].text
                    self.assertIn("video h264", probe)
                    pending = (await session.call_tool("tools_run", {"tool": "ffmpeg", "op": "transcode",
                                                                     "inputs": {"input": ref}})).content[0].text
                    self.assertIn("pending_approval", pending)
                    job = probe.split()[0]
                    shared = (await session.call_tool("tools_share", {"job": job, "recipient": "bob"})).content[0].text
                    self.assertIn("shared " + job, shared)
                    return job

        job = asyncio.run(asyncio.wait_for(run(), timeout=90))
        bob = BrokerClient("one", "bob", self.tokens_broker["bob"], socket_path=self.sock)
        inbox = bob.read(after=0)
        msgs = [m for m in inbox["messages"] if m.get("from") == "alice"]
        self.assertTrue(msgs, inbox)
        body = msgs[-1]["body"]
        self.assertIn(job, body)
        art_ref = [w for w in body.split() if w.startswith("artifact:sha256:")][0]
        content = bob.get_artifact(art_ref.split(":")[-1])
        self.assertIn("video h264", str(content))


if __name__ == "__main__":
    unittest.main()
