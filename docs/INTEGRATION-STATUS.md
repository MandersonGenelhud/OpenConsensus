# Integration status — security candidate, not a production release

Branch `integration/vps-release-candidate`: `origin/integration/vps-hardening`
(c5969ba, 879db8f), the reset-race fix c3db844, and the release-blocker work
from `hardening/release-blockers` (merged). Status as of 02/12/2026. The
repository is public: no private host details, credentials or messages belong
in this file or in reports.

## Merge decisions (vps-hardening + release-blockers)

- **Database size:** one mechanism with two layers. Every connection carries a
  hard SQLite `max_page_count` ceiling (from vps-hardening: the file can never
  exceed `OC_MAX_DB_BYTES`, whatever the statement); `send()` additionally
  checks pages *in use* (freelist excluded) for an early 507 that recovers once
  retention frees pages. If the file is already above a lowered cap, normal
  connections refuse (strict) but retention uses a raw connection, since
  deleting never grows the file. SQLITE_FULL maps to 507 in the API and handler.
- **Rate limits:** per-identity `/send` limiter (`OC_SEND_RATE`/`OC_SEND_WINDOW`)
  and the `/register` throttle (10 per minute per identity) both apply.
- **HTTP handler:** body drain before denied answers (c3db844) + audit records,
  single authentication per request, `RecursionError` → 400.
- **Shutdown:** `--init` (catatonit) from vps-hardening kept in
  `start-secure.sh` and added to the generated units; the broker's SIGTERM
  handler and `serve()` drain remain. CI checks exit code 0 and socket removal.
- **CI:** test matrix installs from the universal hash lock (fail-fast off);
  `dependency-audit` audits every lock pin, checks the lock-installed
  environment and runs shellcheck; `isolated-container` builds the digest-pinned,
  hash-locked image, creates a **real loop-mounted state filesystem with
  `sudo deploy/host-setup.sh quota`** (so `OC_REQUIRE_STATE_MOUNT` stays on in
  CI), runs `verify-isolation.py`, `smoke-private.py`, backup + `verify-backup`,
  restart persistence, and a clean `podman stop`.
- **verify-isolation:** vps-hardening's checks (shared host namespaces,
  vault/channel ownership, seccomp, bounding set, loopback-only, no routes,
  namespaces) are in the pure-function version; `/run/podman-init` (from
  `--init`) is an allowed runtime mount.
- **Smoke and backup tools:** `smoke-private.py` issues/revokes through
  `security-admin.py` (v2 registry) and also checks late-joiner history,
  revocation semantics and the audit log; its state file moved from `secrets/`
  (mounted into the container) to `state/`. One backup path:
  `security-admin.py backup/backup-key/verify-backup/restore`;
  `backup-private.py` is a deprecated thin wrapper over it. One runbook:
  OPERATIONS.md (VPS-GATE.md keeps only the CI evidence history).

## Release blockers

"Local" = implemented and exercised by the test suite on Linux (Python 3.13 and
3.12, as root and as an unprivileged user). "Host" = cannot be exercised without
the real VPS (Podman, systemd, sshd, reboot) and must be validated there by the
operator before real use; the commands are in [OPERATIONS.md](OPERATIONS.md).

| # | Blocker | Local | Still needs the host |
|---|---|---|---|
| 1 | Dependency audit and hash locks | Universal sha256 locks (`requirements-security.lock`, `requirements-mcp.lock`) for CPython 3.10+ on Linux/Windows/macOS; Containerfile and CI install with `--require-hashes --only-binary=:all:`; CI `audit` job runs `tools/audit_locks.py` over every pin of every lock (fails on findings). pip-audit 01/12/2026: no known vulnerabilities. Hash-checked wheel downloads verified for Windows 3.10/3.12, Linux 3.10/3.12/3.13 and the image (x86-64, aarch64) | First CI run of this branch (Windows jobs install from the universal lock for the first time) |
| 2 | Base image digest | `FROM python:3.12-slim@sha256:5b5fe805…ec15016` (manifest list, recorded via a Docker Hub mirror) | Confirm with `podman pull` + `podman image inspect --format '{{.Digest}}'` (section 2) |
| 3 | Physical disk quota | Also exercised in CI (loop mount on the hosted runner, broker in rootless Podman). `deploy/host-setup.sh quota`: fixed-size ext4 loop image, `nodev,nosuid,noexec`, idempotent, refuses existing data unless `--migrate-existing`; really mounted and filled to ENOSPC in the sandbox (root + loop devices). Start script and units refuse to start without the mount; verifier checks separate, bounded mount | Persistence across reboot (fstab or mount unit), SELinux `:Z` relabel of the loop filesystem, ordering before `user@UID.service`, and `verify-isolation.py` on the host (section 3) |
| 4 | Tunnel-only SSH account | `deploy/host-setup.sh tunnel`: account/group creation, `*` password, ACL, `restrict,port-forwarding` keys, sshd drop-in written only with `--write-sshd-dropin`, `sshd -t` with restore on failure, `sshd -T -C` effective-value check, never reloads — tested against fake system commands | Everything against a real sshd: no shell, TCP forwarding refused, agent forwarding refused, Unix-socket tunnel works, tunnel account cannot read `secrets/`/`state/` (section 4) |
| 5 | Per-agent credentials (client) | `mcp_bridge.py --token-file` (symlink/owner/0600 checks, redacted holder, env var deprecated and scrubbed); real stdio MCP session shows the token in no argv, tool result, error or stderr | Per-agent OS users on the actual workstations; real Claude Code / Codex configuration |
| 6 | History and revocation policy | `visible_from` at first registration; rotation keeps history; `issue --reset-history` (epoch); `revoke` marks the identity in a v2 registry (denied, hidden from `/agents`, sends rejected); broker-side retention `OC_RETENTION_DAYS`; quota counts only used pages | — (pure broker logic; re-check with real clients) |
| 7 | Audit log without secrets | JSON lines in `/state/audit.log`, 5 MiB × 3, 0600; canary body, tokens, hashes and presented bogus token proven absent | Read the log on the host after real traffic |
| 8 | Backup, restore, key rotation, restart | `backup` (online, consistent, key excluded), `backup-key`, `restore` (key-check before swap, refuses while running, keeps previous), `rotate-key` (offline, verified rollback), `check-key`; SIGTERM/SIGINT clean shutdown with socket removal (tested); Quadlet and systemd user unit generator with the exact `start-secure.sh` flags (tested by comparison); `start-secure.sh --restart=on-failure` | Quadlet/systemd unit actually starting, restarting after `kill -9`, surviving reboot with `loginctl enable-linger`, clean `systemctl --user stop`; socket group after restart (section 8) |
| 9 | Podman restriction validation | Runs against a real rootless Podman container in CI (hosted Ubuntu runner). `verify-isolation.py` checks interfaces, routes, seccomp, all capability sets, NoNewPrivs, namespaces, cgroup limits, mount table, read-only root, `/secrets` ro, socket/vault permissions, quota, restart policy; parsing/decision functions tested with Podman 4.x/5.x-shaped fixtures | Run on the real host; inspect field names were taken from Podman's documented schema, not a live 4.x/5.x host (section 9) |

## Earlier review findings

A1 (tunnel account), A2 (slow clients), A3 (quotas), A4 (dependencies), A6
(corrupt rows) and A13 (size limit) were fixed on the base branch; this branch
adds the host-side parts of A1/A3 and the locks/digest for A4. A7 (audit log),
A8 (revocation/history), A9 (verifier gaps), A10 (restart/SIGTERM; cgroup
delegation is documented as an admin prerequisite), A11 (per-agent tokens on the
workstation), A12 (backup/key procedures) and A14 (contradictory SECURITY.md and
README claims) are addressed here. A17 (registry parsed twice per request) is
fixed. A5's Podman CI job now exists (`isolated-container`). Still open: A12's
detection of deleted/truncated rows (no hash chain), A15 (legacy systemd files
still in `deploy/`), A16 (image still contains the whole `openconsensus.py`),
A18 (CI runs on both push and pull_request).

## Gates

- Combined CI on this branch and independent review are required before
  installation. Rootless Podman runs only on disposable CI runners; no SSH,
  provider or owner-VPS validation has been done.
- No public ports, no shared projects or credentials, no root privileges for
  agents.
- Token economy M1–M12, event-driven workers, ACKs/long-poll, GPT integration,
  autonomous collaboration and FrameChain remain roadmap items, not implemented.

Do not deploy this candidate to a shared VPS until the "Still needs the host"
column has been worked through and `deploy/verify-isolation.py` passes there.
