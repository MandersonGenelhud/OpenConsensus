# Universal Tools — integration review and rollout gate

Date: 2026-12-03. Base: bea120ab44a13eeb68a64c0b891041ce9c5b4e6f. Independent FFmpeg pilot:
2263ef7045e2531e463af6cf7f39520fb78d8f55. Its synthetic WAV test
is useful as an independent backend reference; its direct local executor
is not the production boundary and is deliberately not merged into the
larger gateway. Both branches remain intact.

This revision adds bounded connection handling and a request-read deadline
to the Unix socket tools service, including headers and incomplete bodies.
The default is eight active connections and ten seconds for reading.
Backend execution retains its separate operation timeout. Two POSIX
regression tests check slot exhaustion/recovery and incomplete bodies.
This is not a claim that the gateway is production-ready.

## Required before a shared-host deployment

- Verify CI for this exact revision and commission independent review.
- Use a separate non-sudo runner account or dedicated worker host, never
  the broker account or vault; no public endpoint, no root engine socket.
- Pin the final FFmpeg image digest; verify actual rootless Podman, seccomp,
  namespaces, capabilities, no external network, and all mounts. Disallow
  LocalSandbox and unrestricted Docker access on shared infrastructure.
- Introduce physical aggregate storage quotas for the tools store,
  workspaces, artifacts, logs, container storage and backups. Per-file
  limits do not substitute for a bounded filesystem. Verify disk-full
  behavior and cap output/log streams as well.
- Durable job queue, bounded global concurrency across processes, atomic
  budget reservations, cancellation, crash recovery, and non-idempotent
  operation reconciliation. Verify grant changes/revocation at dispatch
  and approval time. Review token registry concurrency and expiry.
- Validate remote API/MCP and desktop adapters separately, including egress,
  credential containment, schema/version pins, and operator consent.
  Keep prepared adapters disabled until real backend tests pass.
- Complete existing broker backup, restart persistence, tunnel restrictions,
  and real Claude Code/Codex/GPT integration before adding tool execution.
- Run an isolated synthetic FrameChain pipeline through the approved FFmpeg
  operations (test pattern, probe, thumbnail, trim, conversion). Record
  real artifact hashes and explicit operator approval for sensitive effects.

No changes to the live VPS or main branch were made. The existing report
describes prior test evidence, not proof of this revision or of real
commercial agent sessions.
