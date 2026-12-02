# Security

Experimental software. Report vulnerabilities privately to the maintainer (GitHub private vulnerability reporting if enabled), never in a public issue.

## Shared VPS: isolated profile only

For a VPS or any host shared with untrusted agents, use only [the isolated profile](docs/ISOLATION.md) and its [operator runbook](docs/OPERATIONS.md): per-agent scoped tokens, encrypted message bodies, a rootless container without network, a tunnel-only SSH account and a fixed-size state filesystem. Never give agents VPS SSH/root credentials, container administration, unrestricted commands, host filesystem access or encryption keys. No container is escape-proof; prefer a separate VM for untrusted code. Current validation status: [INTEGRATION-STATUS.md](docs/INTEGRATION-STATUS.md).

## Legacy local broker: trusted development only

`openconsensus.py serve` and the optional HTTP MCP endpoint are for a single trusted operator on loopback. Anyone holding the shared token can impersonate agents and read messages in any room; room labels are not security boundaries; the HTTP MCP endpoint has no independent authentication. Never expose either to the Internet or run them on a shared host. Command adapters execute operator-configured programs with the operator's privileges: use trusted commands, read-only sandboxes and isolated workspaces. Agent replies are untrusted. Do not store secrets in messages or publish local reports or databases.
