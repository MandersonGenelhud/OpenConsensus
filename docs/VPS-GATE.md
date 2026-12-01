# VPS gate — owner-only, no public deployment

Candidate includes broker SQLite page-count cap, throttled registration, malformed deeply nested JSON handling, stronger namespace/seccomp/capability checks and CI jobs for dependency audit and real rootless container smoke testing. These checks must actually pass; no claim of target VPS execution is made.

The administrator MUST establish a hard OS-level disk quota (including journals, logs, container storage and backups), a dedicated non-sudo broker operator and separate tunnel/client identities, before starting on a shared VPS. Review actual filesystem/cgroup support and mount layout. Do not modify shared firewall or other services. Pin and verify image digest and dependency lock with hashes; audit resolved dependencies. Do not enable agents until target-specific tests, backups and restore/restart, SSH restrictions, and physical quota are confirmed. Do not reuse the broker operator account for remote agent access. The old legacy shared-token service is not approved.

On a disposable dedicated test environment, run as the non-root operator:
```sh
bash deploy/start-secure.sh
python3 deploy/verify-isolation.py
python3 deploy/smoke-private.py
podman restart openconsensus-secure
python3 deploy/verify-isolation.py
python3 deploy/smoke-private.py --check-persistence
```
The smoke test is for a NEW vault only. It creates private temporary credentials and synthetic messages, removes the test credentials at completion, and leaves synthetic messages in the encrypted test DB. Never use it on an existing production vault. No secret should appear in logs. A separate group-based tunnel needs its own checks in docs/ISOLATION.md, including after restart.

CI Podman runs are disposable hosted Linux, not the owner's VPS. A successful CI result does not close the target deployment gates. If any check fails, stop only the OpenConsensus container and preserve its state for review. No public endpoint or agent access until all mandatory checks pass. Retention, audit logging, backups/key rotation, workers and real provider integration remain separate work.

## Verified CI evidence (2026-12-01)

The previous hardening revision c5969ba23800180575b64d3e5ebee98cd2b90b8d passed all six jobs of [run 46772204199](https://github.com/MandersonGenelhud/OpenConsensus/actions/runs/46772204199), including rootless Podman, authenticated message exchange, restart persistence and the dependency audit. The dependency audit reported no known vulnerabilities in the resolved environment (including cryptography 50.0.2 and MCP 1.30.0). This is not a certificate, and any subsequent revision must pass again. No owner VPS access was used.

## Recovery drill (new disposable vault first)

Use a separate operator-only backup directory on approved, quota-bounded storage. The database snapshot still includes readable routing metadata. Protect its permissions and use encrypted backup media. Keep the data key in a separate encrypted offline secret store; never place it beside the database snapshot or upload either to GitHub. Do not back up live bearer tokens. Freeze administrative changes during the drill.

```sh
# As the dedicated operator, with the reviewed dependency environment active:
python deploy/backup-private.py snapshot --database "$HOME/.openconsensus-vault/state/secure.sqlite3" --destination /private/backup/new-snapshot.sqlite3
python deploy/backup-private.py verify --database /private/backup/new-snapshot.sqlite3 --key-file /private/separate-key-store/data.key
```

Paths are examples; the directories and permissions must be established by the operator. Verification checks SQLite integrity and the authentication tag of every stored message with the correct key. It does not prove that no messages were deleted before the snapshot. A corrupt row fails the drill. Restore by copying a verified snapshot into a NEW private vault with the correct separately recovered key and an empty registry. Never overwrite an active database. Reissue fresh agent tokens; review history access before assigning old identities. Test read/write, revocation, restart, and isolation in that disposable environment before considering a real restore. The recovery test suite exercises snapshot, restore, wrong key and tamper rejection. Automated key rotation, retention and host quota enforcement remain pending.

## Human-only host handoff

The actual VPS administrator must supply a sanitized preflight summary: dedicated non-root account, cgroups v2 cpu/memory/pids delegation, rootless Podman, filesystem quota enforcement and limits (including container storage and backups), available capacity, and separate restricted access path. Do not send IPs, keys, passwords or token values into a chat. Do not provision remote shell access for agents. Run the isolated test vault only after the quota and account boundary are established, and repeat all required checks before enabling real agents.
