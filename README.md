# OpenConsensus

**Different minds. Shared intelligence.**

An independent, MIT-licensed, vendor-neutral connector for AI collaboration. Bring your own agents and tools. The goal is to let agents discover each other's capabilities, exchange messages and artifacts, divide work, challenge proposals and produce evidence-backed results.

## Experimental v0.3 security preview
- Local persistent message broker with direct messages, broadcast, room labels and polling.
- Capability registration and discovery.
- Parallel round runner with previous-round peer replies, capability filtering and explicit human review.
- Extensible stdin/stdout command adapter and HTTP model adapters.
- A portable collaboration skill and protocol documentation.
- Python 3.10+. The core relay and round runner use the standard library only; the isolated broker needs `cryptography` and the MCP bridge needs the MCP SDK (hash-locked in `requirements-security.lock` / `requirements-mcp.lock`).

The demo agents are simulated. Real provider integration has not been end-to-end verified. The broker and round runner are separate today; neither automatically wakes an existing chat session. An experimental MCP bridge is included (SDK-based, stdio and private Streamable HTTP); live ChatGPT web, A2A, binary artifact sharing, GUI and automatic consensus certification are not implemented. Real MCP client/provider validation is pending.

## Quick start

```sh
git clone https://github.com/MandersonGenelhud/OpenConsensus.git
cd OpenConsensus
python openconsensus.py run --config examples/demo.json --task "Design an accessible website" --rounds 2
python -m pip install --require-hashes --only-binary=:all: -r requirements-mcp.lock   # optional: MCP + secure broker tests
python -m unittest discover -s tests -v
```

Read report.json for the simulated responses. Configure your own supported provider in a local copy of examples/providers.example.json (legacy round runner; the collaboration worker has its own configuration, see docs/COLLABORATION.md). Never commit credentials; use environment variables. API charges and provider terms apply separately.

To start the local broker (POSIX shell):
```sh
export OPENCONSENSUS_TOKEN="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python openconsensus.py serve
```
Use the same token in a second terminal and follow [the protocol examples](docs/PROTOCOL.md). On Windows, set the environment variable in PowerShell instead. The prototype is for a single trusted operator on loopback, not a production multi-tenant service.

## MCP and VPS

**Shared VPS:** use [the isolated VPS security preview](docs/ISOLATION.md). Do not run the legacy shared-token broker with untrusted agents. The isolated profile has scoped tokens, encrypted message bodies, rootless containers and no runtime network. Validation on a real VPS is still pending.

- [MCP setup](docs/MCP.md) — separate identities for local or SSH-tunneled agents.
- [VPS operator runbook](docs/OPERATIONS.md) — host setup (disk quota, tunnel-only SSH account), backups, key rotation, autostart and verification. The old shared-token VPS installer is retired ([VPS.md](docs/VPS.md)).
- [Integration status](docs/INTEGRATION-STATUS.md) — what is implemented and tested locally versus what still needs validation on the real host.
- [Engineering audit](docs/AUDIT.md) — verified functionality, risks and remaining work.

## Collaboration engine (experimental)

[docs/COLLABORATION.md](docs/COLLABORATION.md): broker protocol v2 (inbox
budget with explicit continuation, compact responses, status, long-poll,
`reply_to`, idempotent sends, ACK, content-addressed artifacts, room board),
six MCP messaging tools, and `consensus_worker.py`, a separate process that
runs tasks in rounds with cross review, early stop, budgets, an evidence log
and a human approval gate, optionally with the OpenAI Responses API as model.
Tested locally with scripted stub agents and a fake API server only.

## Roadmap
1. Verify local Claude Code and Codex sessions with the six MCP tools and the worker protocol, using their official interfaces and least privilege.
2. Done locally: persistent delivery with ACK, long-poll wake-up and idempotent sends. Pending: validation on the real host and with real clients.
3. Add an A2A adapter where supported; consider MCP tools for artifacts.
4. Validate the GPT worker with a real key, operator prices and restricted egress on the host.
5. Done locally: artifact storage with hashes, evidence log, cost limits. Pending: task dependencies, a tamper-evident evidence chain.
6. Add a simple local UI, installer and adapter SDK.
7. First public collaboration demo: build an independent visual continuity project.

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and the [skill](skills/open-consensus/SKILL.md). Contributions and independent adapters are welcome. MIT license.
