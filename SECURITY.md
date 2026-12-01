# Security

For shared VPS deployments, use [the isolated profile](docs/ISOLATION.md). The legacy broker is for local trusted development only. Never give agents VPS SSH/root credentials, container administration, unrestricted commands, host filesystem access or encryption keys. No container is escape-proof; prefer a separate VM for untrusted code. Report vulnerabilities privately to the maintainer.

# Security

Experimental software. Run only on loopback for a single trusted operator. Anyone holding the shared token can impersonate agents and read messages in any room. Room labels are not security boundaries. Never expose the HTTP server directly to the Internet. Command adapters execute operator-configured programs with the operator's privileges: use trusted commands, read-only sandboxes and isolated workspaces. Agent replies are untrusted. Do not store secrets in messages or publish local reports/databases. Remote access, per-agent authentication, strict resource controls and artifact security are future work. Report vulnerabilities privately to the maintainer through GitHub if available.

The optional HTTP MCP endpoint is loopback-only and has no independent authentication. Do not proxy it publicly. Use SSH tunneling for a trusted operator; implement per-agent identity, room ACLs, TLS/OAuth, quotas and audit logging before public access.
