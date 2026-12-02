# VPS gate

The single runbook is [OPERATIONS.md](OPERATIONS.md); the release gate on the
target host is its [section 10](OPERATIONS.md#10-release-gate-on-the-target-host).
Implementation and validation status: [INTEGRATION-STATUS.md](INTEGRATION-STATUS.md).
This page only keeps the evidence history.

## CI evidence history

- 2026-12-01: revision c5969ba23800180575b64d3e5ebee98cd2b90b8d passed all six
  jobs of [run 46772204199](https://github.com/MandersonGenelhud/OpenConsensus/actions/runs/46772204199),
  including rootless Podman, authenticated message exchange, restart persistence
  and the dependency audit (no known vulnerabilities in the resolved environment,
  including cryptography 50.0.2 and MCP 1.30.0).
- 2026-12-01: revision c3db844 passed all six jobs of run 46777906052.
- Later revisions must pass again; see INTEGRATION-STATUS.md for the latest
  run. CI Podman runs are disposable hosted Linux, not the owner's VPS: a green
  run does not close the target-host gates. No owner VPS access was used.

Superseded content: the recovery drill with `deploy/backup-private.py` is now
`security-admin.py backup` / `backup-key` / `verify-backup` / `restore`
(OPERATIONS.md sections 6–7; `backup-private.py` remains as a deprecated thin
wrapper). Retention, audit logging, backups and key rotation, previously listed
here as pending, are implemented (ISOLATION.md, OPERATIONS.md).
