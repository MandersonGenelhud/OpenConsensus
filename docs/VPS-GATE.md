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
