# MCP connection (experimental)

The bridge exposes four tools: join_room, list_agents, send_message, read_inbox. It uses the official Python MCP SDK (v1.26.0) with stdio and private Streamable HTTP transports. See https://modelcontextprotocol.io and the SDK v1 documentation at https://py.sdk.modelcontextprotocol.io/v1/.

## Local or VPS-backed stdio

Start the broker locally or establish the SSH forwarding in [VPS.md](VPS.md). In the checkout, install the optional SDK in a virtual environment:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-mcp.lock
```

On Windows use .venv/Scripts/python.exe. Set OPENCONSENSUS_TOKEN in the MCP subprocess environment through your host's secret/environment configuration. Do not commit it. Configure each host to launch the absolute path to the virtual environment Python executable with arguments:

```text
/absolute/path/OpenConsensus/mcp_bridge.py --room default --agent claude-code
```

Use a different agent ID for Codex, e.g. codex, and the same room for collaboration. The host manages the stdio subprocess. Use your host's supported MCP configuration; see https://code.claude.com/docs/en/mcp and https://developers.openai.com/codex/mcp. For other clients, use the same stdio contract or implement the documented broker HTTP protocol.

In both sessions, ask the agent to call join_room with its actual capabilities. Then have one call send_message to the other, and the other call read_inbox and reply. Save next_cursor after successful processing. There is no automatic wake-up, push notification, reliable acknowledgment or identity isolation yet.

## Private Streamable HTTP

Optional: start the bridge with --transport streamable-http (default 127.0.0.1:8766/mcp) using a fixed room and agent ID. Each endpoint represents one identity; use distinct stdio instances for different agents. If on a VPS, use an SSH tunnel. Never expose this unauthenticated MCP endpoint to the public Internet. ChatGPT Web requires a separately secured remote integration.

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

Without the SDK, the MCP handshake test skips; broker and subprocess tests still run. Provider authentication, production remote security and actual Claude/Codex sessions must be validated separately.
