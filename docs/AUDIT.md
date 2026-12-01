# Engineering audit — 2026-12-01

Baseline: 630bb8e28ec3d5abd1d10d429e4384f6d2b5f90f.

Verified locally on Python 3.13.5: six original tests pass using source and test files matching the published Git blob hashes. Four additional transport tests pass after adding bounded inbox pagination and the HTTP bridge client: authenticated round trip, persistence, invalid token rejection, 16 parallel messages with pagination, and subprocess peer responses across rounds. This does not validate any commercial AI provider.

Added: MCP bridge via official SDK, optional private HTTP transport, systemd service files, VPS installer, deployment docs, SDK handshake test, CI dependency installation. SDK handshake, Windows matrix and real VPS deployment are not verified locally; CI/target-machine results are required.

## Findings and priority

- P0 before public Internet: shared token grants access to every room and permits agent impersonation; HTTP MCP has no independent authentication. Keep both on loopback, use SSH, implement per-agent ACLs and authenticated HTTPS/OAuth before external access.
- P0 before untrusted automation: command adapter can run programs with operator privileges; use constrained sandboxes and explicit authorization. Peer-message warnings are not a security boundary.
- P1: round runner and mailbox remain separate; implement durable worker lifecycle, message acknowledgment, idempotency, retries, heartbeats and bounded queues.
- P1: provider compatibility is generic only; real Claude Code, Codex, OpenAI and other vendor tests are pending. No official ChatGPT web session integration.
- P1: no consensus evaluator or independently verified evidence gate. Reports require human review.
- P1: no overall run budget, concurrency quotas for HTTP, encrypted-at-rest storage, retention or robust backup automation; local prototype only. Previous-round context truncation can omit relevant responses.
- P2: no binary artifact exchange, task dependencies, GUI, automatic skill installer, plugin SDK, A2A compatibility or release package yet.

Do not market the current prototype as a production-ready universal connector. Review the CI checks and run a real two-agent smoke test on the deployment target before further work.
