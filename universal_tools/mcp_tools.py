"""MCP server that gives an agent (Claude Code, Codex, a GPT worker) the tools
gateway, plus result sharing through the encrypted broker.

  python -m universal_tools.mcp_tools --tools-socket /path/tools.sock --tools-token-file F \
      [--room R --agent A --broker-socket /path/broker.sock --broker-token-file G]

Tools (short text results, M2):
  tools_catalog                  granted tools/operations with typed params
  tools_run(tool, op, params, inputs, client_id)
  tools_status(job) / tools_result(job, max_chars)
  tools_upload(base64)           small input artifact (<= 8 MiB)
  tools_share(job, recipient, reply_to)  result summary -> broker artifact + message
"""
import argparse
import http.client
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from mcp_bridge import BrokerClient, UnixHTTPConnection, read_token_file  # noqa: E402


class ToolsError(RuntimeError):
    pass


class ToolsClient:
    def __init__(self, socket_path, token, timeout=330):
        self.socket_path, self._token, self.timeout = socket_path, token, timeout

    def __repr__(self):
        return "ToolsClient(socket=%r, token=<redacted>)" % self.socket_path

    def call(self, route, **fields):
        conn = UnixHTTPConnection(self.socket_path, timeout=self.timeout)
        try:
            conn.request("POST", route, json.dumps(fields, ensure_ascii=False).encode(),
                         {"Authorization": "Bearer " + self._token, "Content-Type": "application/json"})
            resp = conn.getresponse()
            raw = resp.read(16 << 20)
        except (OSError, http.client.HTTPException) as exc:
            raise ToolsError("tools service unreachable: " + type(exc).__name__) from None
        finally:
            conn.close()
        data = json.loads(raw or b"{}")
        if resp.status != 200:
            raise ToolsError("refused (HTTP %d): %s" % (resp.status, data.get("error", "")))
        return data


def compact_catalog(tools):
    lines = []
    for tool in tools:
        for op, spec in tool["operations"].items():
            params = ",".join("%s:%s" % (k, v.get("type") if v.get("type") != "enum" else "|".join(v["choices"]))
                              + ("=%s" % v["default"] if "default" in v else "")
                              for k, v in spec.get("params", {}).items())
            ins = ",".join(spec.get("inputs", []))
            outs = ",".join(spec.get("outputs", {}))
            lines.append("%s.%s [%s] params(%s) in(%s) out(%s) - %s" % (tool["id"], op, spec["effect"], params, ins,
                                                                       outs, spec.get("doc", "")))
    return "\n".join(lines) or "(no tools granted)"


def share(tools, broker, job, recipient="all", reply_to=None):
    text = tools.call("/result", job=job, max_chars=4000)["text"]
    art = broker.put_artifact(text)
    head = text.splitlines()[0] if text else job
    sent = broker.send(recipient, "tool result: %s -> %s" % (head, art["ref"]), reply_to=reply_to,
                       client_id="tool-" + job[-16:])
    return "shared %s as %s (seq %s)" % (job, art["ref"], sent.get("seq"))


def build_server(tools, broker=None, port=8767):
    from mcp.server.fastmcp import FastMCP
    server = FastMCP("OpenConsensus-Tools", host="127.0.0.1", port=port)

    @server.tool()
    def tools_catalog() -> str:
        """List the tools and operations you are allowed to use (typed params, effect class)."""
        return compact_catalog(tools.call("/discover")["tools"])

    @server.tool()
    def tools_run(tool: str, op: str, params: dict | None = None, inputs: dict | None = None,
                  client_id: str = "") -> str:
        """Run one operation. inputs maps input names to artifact refs (artifact:sha256:...).
        read/create effects run now; other effects wait for a human approval."""
        r = tools.call("/submit", tool=tool, op=op, params=params or {}, inputs=inputs or {},
                       client_id=client_id or None)
        if r["status"] in ("succeeded", "failed"):
            return tools.call("/result", job=r["job"], max_chars=1500)["text"]
        return "%s %s.%s %s%s" % (r["job"], r["tool"], r["op"], r["status"],
                                   (" - " + r["note"]) if r.get("note") else "")

    @server.tool()
    def tools_status(job: str) -> str:
        """Status of one of your jobs."""
        r = tools.call("/status", job=job)
        return "%s %s" % (r["job"], r["status"])

    @server.tool()
    def tools_result(job: str, max_chars: int = 1500) -> str:
        """Compact result of a job (artifact refs; full data stays in artifacts)."""
        return tools.call("/result", job=job, max_chars=max_chars)["text"]

    @server.tool()
    def tools_upload(base64: str) -> str:
        """Store a small input file (base64, <= 8 MiB) and get its artifact ref."""
        r = tools.call("/artifact/put", base64=base64)
        return "%s %s %dB" % (r["ref"], r["media"], r["bytes"])

    if broker is not None:
        @server.tool()
        def tools_share(job: str, recipient: str = "all", reply_to: int = 0) -> str:
            """Share a job's result summary with the room through the encrypted broker."""
            return share(tools, broker, job, recipient, reply_to or None)

    return server


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--tools-socket", required=True)
    p.add_argument("--tools-token-file", required=True)
    p.add_argument("--room")
    p.add_argument("--agent")
    p.add_argument("--broker-socket")
    p.add_argument("--broker-token-file")
    a = p.parse_args()
    tools = ToolsClient(a.tools_socket, read_token_file(a.tools_token_file))
    broker = None
    if a.broker_socket:
        if not (a.room and a.agent and a.broker_token_file):
            p.error("--broker-socket needs --room, --agent and --broker-token-file")
        broker = BrokerClient(a.room, a.agent, read_token_file(a.broker_token_file), socket_path=a.broker_socket)
    build_server(tools, broker).run(transport="stdio")


if __name__ == "__main__":
    main()
