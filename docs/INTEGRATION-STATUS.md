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
- FrameChain remains a roadmap item. The collaboration engine (below) is
  implemented and tested locally only.

## Collaboration engine (Phase 4, branch `feature/collaboration-engine`)

Design and protocol: [COLLABORATION.md](COLLABORATION.md). "Local" = exercised
by the unit and end-to-end tests in this repository (in-process secure broker
on a Unix socket; POSIX-only tests skip on Windows). The end-to-end test uses
**scripted stub agents through `BrokerClient`, not real Claude Code or Codex
sessions**, and a **fake loopback HTTP server, not the OpenAI API**; no real
API call has been made.

| Item | Local | Still pending |
|---|---|---|
| M1 inbox budget, explicit truncation + `resume` continuation, cursor never passes unread text | Broker, bridge (also client-side against older brokers), worker reassembly of a 36 000-char message from 5 reads | Real MCP clients following the `resume` hint |
| M2 compact JSON/text, integer timestamps, no structured duplicate | Broker JSON and MCP tool text measured (see below) | Token counts with real clients' tokenizers |
| M3 `/status`, M4 long-poll with per-identity and global waiter caps, waits end before the request deadline | Tests for wake-up, deadline cap (3 s deadline), busy answers, free slots, duplicate sends not waking | Behaviour through the real SSH tunnel and Podman socket; choosing `OC_REQUEST_DEADLINE` for longer waits |
| M5 `reply_to` (visibility-checked), `client_id` idempotency (HMAC, 24 h), `/ack` | Tests incl. reuse with different content rejected, monotonic ACK, future ACK refused | — |
| M6 artifacts (`/artifact/put`/`get`), M7 room board (`OC_BOARD_WRITERS`) | Encrypted, room-scoped, quota/retention, rekey + backup verification extended | MCP tools for artifacts (deferred on purpose); host run of `rotate-key` with artifacts present |
| Worker: long-poll activation, ACK after durable processing, idempotent processing, outbox + `client_id`, retries with backoff, crash-safe resume | Crash before send (no second model call), crash after send (deduplicated), restart resumes at the cursor, separate process `run --once` | Long-running operation under systemd; real network failures |
| Rounds, capability assignment, cross review, early stop (M10), budgets (M12), prefix-stable prompts (M11), compact replies (M9), summarized context (M8) | Two-round task, early stop, char-budget and token-budget hard stops, stable instruction prefix | Quality of real model replies to the format |
| Approval gate (`approve`/`reject` CLI only), evidence JSONL + Markdown report | Sensitive and pattern-triggered tasks held; report seqs equal broker seqs | Operator workflow on the real host |
| GPT provider (Responses API, `store:false`, key file/env, per-call/day token+USD budgets, retries, single host, size cap) | Fake server: request shape, budgets refused before I/O, reservation persistence, 429/5xx retry, redaction | A real call with a real key; egress restriction (systemd/nftables sketches are unvalidated); price values |

Full suite on this branch: 166 tests, fresh venvs from `requirements-mcp.lock`, Python 3.13 and 3.12, as root (0 skipped) and as an unprivileged user (5 skipped: root-only or supplementary-group checks). Windows CI has not run this branch yet.

Measured locally (same broker, same data):
- `read_inbox` with 10 messages of 50 characters (500 characters of content):
  old tool result 1820 characters, new 605 (−67%); broker JSON 1377 (legacy)
  vs 1011 (v2). `inbox_status`: 41 characters. The tool list grew from 1061 to
  1948 characters (six tools instead of four, once per session).
- Idle wait for a message arriving after 12 s: polling every 2 s = 7 calls;
  long-poll = 2 calls with the default 10 s request deadline, 1 call with
  `OC_REQUEST_DEADLINE=30`.
- Characters read by two reviewers per review round: forwarding every full
  proposal 11 400 vs summarized bundle 9 800 (−14%) for three ~1 900-character
  proposals; 79 600 vs 9 804 (−88%) when one proposal is 36 000 characters.

## First real room test (04/12/2026, local container, not the VPS)

One secure broker on a private Unix socket (no TCP port), one room, four
identities: a coordinator without a model, a GPT worker (`openai_responses`),
a Gemini worker (`gemini_chat`) and a real Claude Code session taking part
through `BrokerClient` and writing its own proposals and reviews. These were
real model calls with real replies, not stubs. Keys were injected by the
session's egress proxy, reached through `egress_proxy`; no key was written to
disk or seen by an agent.

| | Task 1 (2 rounds) | Task 2 (1 round) |
|---|---|---|
| Result | `complete`, 17 broker messages, every assignee answered every phase | `complete`, 9 messages |
| Cross review | each agent objected to concrete points of the others and revised in round 2 | one objection, carried to the synthesis |
| Model calls | GPT 4, Gemini 4 | GPT 2, Gemini 2 |

Total spend for both tasks: about USD 0.023 for GPT (prices from the provider
config) and about USD 0.004 for Gemini (conservative placeholder price; the
real price was not verified).

What the test found and what changed:

- Gemini wrapped its JSON reply in its kind (`{"proposal": {...}}`), so the
  worker kept it as raw text. Fixed (one-level unwrap, regression test) and
  re-checked with the real model in task 2.
- Stopping workers during a long-poll made the broker write a reply, then a
  500, into a closed socket (two tracebacks per worker; the broker kept
  serving). Client disconnects are now recorded as `ClientGone` in the audit
  log without a reply (regression test that fails on the old code).
- Still open: the coordinator's task token/USD budget counts only its own
  model calls. Remote participants' usage is limited by their own per-call and
  per-day provider budgets, but it is not reported back, so `budget_used` shows
  0 tokens when the coordinator has no model. A usage field in the envelopes
  is needed to make the task budget cover the whole room.
- Not covered: the real MCP tools from Claude Code/Codex clients (the Claude
  session used `BrokerClient` directly), the SSH tunnel and Podman, and Amazon
  Ergo (no Bedrock key).

Do not deploy this candidate to a shared VPS until the "Still needs the host"
column has been worked through and `deploy/verify-isolation.py` passes there.
