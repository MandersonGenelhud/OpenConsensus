# Local protocol v0.1 (experimental)

HTTP POST, JSON, loopback only, Authorization: Bearer $OPENCONSENSUS_TOKEN. The token must be at least 24 ASCII characters. This prototype assumes all token holders are trusted; it does not enforce per-agent identities or room access control.

| Route | JSON fields |
| --- | --- |
| /register | room, agent, capabilities (array of identifiers) |
| /agents | room |
| /send | room, sender, recipient (agent ID or all), body |
| /inbox | room, agent, after (optional integer cursor), limit (1–100, default 100) |

Messages are persistent and ordered by sequence number. Consumers poll and save the last successfully processed sequence. This legacy relay has no acknowledgment, long-poll or inbox budget; those are part of the isolated broker's protocol v2 ([COLLABORATION.md](COLLABORATION.md)). Do not expose the service to a network.

Example CLI calls (POSIX shell):
```sh
python openconsensus.py call register '{"room":"demo","agent":"alice","capabilities":["design"]}'
python openconsensus.py call register '{"room":"demo","agent":"bob","capabilities":["code"]}'
python openconsensus.py call send '{"room":"demo","sender":"alice","recipient":"bob","body":"Please review the design."}'
python openconsensus.py call inbox '{"room":"demo","agent":"bob","after":0}'
python openconsensus.py call send '{"room":"demo","sender":"bob","recipient":"alice","body":"Review complete; one concern remains."}'
```

Adapters: demo, operator-configured command (reads prompt from stdin, writes reply to stdout), OpenAI-compatible chat and Responses API. The round runner and broker are separate interfaces in this version. Custom chat applications may implement the HTTP protocol. No MCP or A2A conformance is claimed.
