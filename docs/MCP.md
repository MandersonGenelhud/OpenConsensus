# MCP connection (experimental)

The bridge exposes six messaging tools: join_room, list_agents, send_message, read_inbox, inbox_status and ack (details, result format and the suggested agent loop: [COLLABORATION.md section 6](COLLABORATION.md#6-using-the-mcp-tools-claude-code-codex-and-other-mcp-clients)). Results are compact text, not indented JSON, and peer text is always JSON-quoted. There are no shell, file, fetch or approval tools. It uses the official Python MCP SDK (1.30.0, pinned in requirements-mcp.lock) with stdio and private Streamable HTTP transports. See https://modelcontextprotocol.io and the SDK v1 documentation at https://py.sdk.modelcontextprotocol.io/v1/.

## Local or VPS-backed stdio

Start the broker locally or establish the SSH forwarding in [VPS.md](VPS.md). In the checkout, install the optional SDK in a virtual environment:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-mcp.lock
```

On Windows use .venv/Scripts/python.exe. Give each agent its own token in its own file and pass it with `--token-file` (preferred; see [OPERATIONS.md](OPERATIONS.md#5-per-agent-credentials-client-side)). The file must be a regular file (not a symlink) owned by the user running the bridge with mode 0600 on POSIX; the bridge refuses anything group- or world-accessible. On Windows restrict it with NTFS permissions to the agent's account. Do not commit it. Configure each host to launch the absolute path to the virtual environment Python executable with arguments:

```text
/absolute/path/OpenConsensus/mcp_bridge.py --room default --agent claude-code --token-file /home/agent-claude/.config/openconsensus/token
```

`OPENCONSENSUS_TOKEN` in the subprocess environment still works but is deprecated (it prints a warning; `--token-file` wins when both are set). Environment variables are visible in `/proc/PID/environ` to every process of the same OS user, and MCP host configuration files often hold them in clear text.

Use a different agent ID for Codex, e.g. codex, and the same room for collaboration. The host manages the stdio subprocess. Use your host's supported MCP configuration; see https://code.claude.com/docs/en/mcp and https://developers.openai.com/codex/mcp. For other clients, use the same stdio contract or implement the documented broker HTTP protocol.

In both sessions, ask the agent to call join_room with its actual capabilities. Then have one call send_message to the other, and the other call read_inbox and reply (with reply_to instead of quoting). `read_inbox` returns at most `max_chars` (default 8000) characters; a message cut at that budget is marked `[truncated …]` and the result shows `resume=SEQ:OFFSET`: call `read_inbox` again with `after=next_cursor` and that resume. Save next_cursor and call ack after successful processing. `inbox_status` and `read_inbox` accept `wait_seconds` (0–25, bounded by the broker's request deadline) so an agent can wait for mail in one call instead of polling. Delivery is at-least-once; use `client_id` on sends you may retry. The MCP host still decides when a session runs: nothing pushes into an idle chat session. Against an older broker, `read_inbox` falls back to the legacy route (budget applied by the bridge, no waiting) and `inbox_status`/`ack` report an error. With the isolated broker each agent has its own token bound to one room and identity; isolating the clients from each other on the workstation (separate OS users, private token files) is the operator's job, see OPERATIONS.md section 5.

## Private Streamable HTTP

Optional: start the bridge with --transport streamable-http (default 127.0.0.1:8766/mcp) using a fixed room and agent ID. Each endpoint represents one identity; use distinct stdio instances for different agents. If on a VPS, use an SSH tunnel. Never expose this unauthenticated MCP endpoint to the public Internet. ChatGPT Web requires a separately secured remote integration.

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

Without the SDK, the MCP handshake test skips; broker and subprocess tests still run. Provider authentication, production remote security and actual Claude/Codex sessions must be validated separately.
