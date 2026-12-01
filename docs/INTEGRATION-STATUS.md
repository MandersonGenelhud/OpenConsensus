# Consolidated security candidate — not a production release

Base: 2db42c62b5c9468884a64a0ac5e7da88903d2fd1. Codex branch commit: c38804da0ec82ecb605f43d8772ea843b23c8d7c. Claude patch: four commits 4216676, e0dded1, 5523fa3 and c802a06, applied with exact original hunk context. This branch preserves the Codex bridge, mount checks and direct Unix socket test, together with the Claude broker hardening, bounded connections, quotas, rate limit, operator-only tunnel group, dependency changes and secure path tests. The corruption test now expects an explicit unreadable marker. The direct socket test uses the actual bounded server. MCP is pinned to the Codex tested 1.30.0; cryptography retains the Claude higher range >=50.0.2,<51 pending fresh audit and lockfiles.

## Gates

- Previous Codex branch CI run 46770700607: four matrix jobs succeeded. This does not validate the combined branch.
- Combined CI and independent review required before installation. No claim of live Podman, SSH, provider or VPS validation.
- Dedicated tunnel-only account, constrained socket access, separate client identities and physical disk quota must be demonstrated on the actual host. No public ports, no shared projects or credentials, no root privileges for agents.
- Still pending: image digest and dependency hash locks, current vulnerability audit, hardened live Podman verification (namespaces, seccomp, routes and cgroups), retention and history policy, audit logs without secrets, backup/restore and key rotation, startup/restart and real client evidence. Rate limits and DB estimate do not replace physical disk quota.
- Token economy M1–M12, event-driven workers, GPT integration, autonomous collaboration and FrameChain remain roadmap items, not implemented by this consolidation.

Do not deploy this candidate to a shared VPS until all release-blocking checks pass. The open-source repository is public; owner infrastructure remains private. Do not include private host details, credentials or messages in public reports.
