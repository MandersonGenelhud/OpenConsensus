# Operator runbook — isolated VPS profile

Companion to [ISOLATION.md](ISOLATION.md) (security model and policy). Every
command here is run by a human: `root` only where marked **(admin, root)**,
everything else as the dedicated non-root broker account (`OPERATOR` below).
`HOST`, `OPERATOR` and `oc-tunnel` are placeholders. Steps marked
**validate on host** were implemented and unit-tested with fakes, but could not
be exercised against a real Podman, systemd, sshd or VPS by the maintainers.

## 1. Dependencies and supply chain

| File | Used by | Contents |
|---|---|---|
| `requirements-security.txt` / `requirements-mcp.txt` | humans, `tools/compile-locks.sh` | Ranged direct dependencies (inputs only) |
| `requirements-security.lock` | `deploy/Containerfile.secure` | `cryptography` and its dependencies, every file sha256-pinned |
| `requirements-mcp.lock` | CI, operator workstation (MCP bridge) | MCP SDK + `cryptography`, superset of the security lock |
| `tools/requirements-audit.lock` | CI audit job | `pip-audit` and its dependencies |

The two runtime locks are **universal**: one file covers CPython 3.10+ on
Linux, Windows and macOS, with environment markers for the pins that differ
(`pywin32` on Windows only; older `starlette`, `uvicorn`, `rpds-py`,
`pydantic-settings`, `python-multipart`, `sse-starlette`, `pycparser` and the
`exceptiongroup`/`typing-extensions` backports on Python 3.10, because the
current releases dropped 3.10). `pip-compile` was not used for these because it
resolves for the running interpreter only: a lock compiled on Linux/Python 3.13
silently lacks `pywin32` and the 3.10 backports, so `--require-hashes` would
fail on the Windows and 3.10 CI jobs. The universal resolution was cross-checked
against `pip-compile --generate-hashes` on Linux/Python 3.13 (identical pins).

Install (any platform):
```bash
python -m pip install --require-hashes --only-binary=:all: -r requirements-mcp.lock
```

Regenerate after changing a `*.txt` input (needs network and `uv`), then audit:
```bash
bash tools/compile-locks.sh
python -m pip install --require-hashes -r tools/requirements-audit.lock
python tools/audit_locks.py
```
`tools/audit_locks.py` audits **every** pin of every lock regardless of
markers (a plain `pip-audit -r requirements-mcp.lock` would only audit the pins
selected for the running interpreter) and exits non-zero on any finding. CI runs
it in the `audit` job.

### Audit record

| Date | Locks | Tool | Result |
|---|---|---|---|
| 01/12/2026 | `requirements-security.lock`, `requirements-mcp.lock` (38 distinct pins across all markers), `tools/requirements-audit.lock` (29 pins) | pip-audit 2.10.1 (PyPI advisory / OSV data of that day) | No known vulnerabilities |

Also verified on 01/12/2026: `pip download --require-hashes --only-binary=:all:`
of the marker-selected pins succeeds for Windows x86-64 (3.10, 3.12), Linux
x86-64 (3.10, 3.12, 3.13) and, for the security lock, Linux x86-64 and aarch64
on 3.12 (the image). Re-run the audit before every deployment; advisories are
published continuously.

## 2. Base image digest

`deploy/Containerfile.secure` pins
`docker.io/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`.
That value is the **manifest-list** (multi-architecture index) digest of the
`3.12-slim` tag, recorded on 01/12/2026 through the `mirror.gcr.io` mirror of
Docker Hub (Docker Hub itself rate-limited the machine that recorded it). It was
not compared against Docker Hub directly, so the operator confirms it once
before the first build **(validate on host)**:

```bash
podman pull docker.io/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
podman pull docker.io/library/python:3.12-slim          # by tag, from Docker Hub
podman image inspect --format '{{.Digest}}' docker.io/library/python:3.12-slim
# Both pulls must succeed and the printed digest must equal the pinned one
# (if the tag has moved on since 01/12/2026, see "Refresh" below).
```
A pull by digest succeeding proves the registry serves content with exactly that
hash; the by-tag comparison proves it is (or was) the official `3.12-slim`
index. If `{{.Digest}}` shows a per-architecture manifest digest instead, compare
with `podman manifest inspect docker.io/library/python:3.12-slim` /
`skopeo inspect --format '{{.Digest}}' docker://docker.io/library/python:3.12-slim`,
which print the index digest.

**Refresh** (monthly, or when a Python/Debian security update is announced):
```bash
skopeo inspect --format '{{.Digest}}' docker://docker.io/library/python:3.12-slim
# or: podman pull docker.io/library/python:3.12-slim && podman image inspect --format '{{.Digest}}' docker.io/library/python:3.12-slim
```
Replace the digest in `deploy/Containerfile.secure` (keep the `3.12` line unless
the lock is regenerated for another Python), record the date here, rebuild, run
the test suite and `deploy/verify-isolation.py` again. Never use a digest
copied from an unauthenticated third-party page.

## 3. Physical disk quota for the broker state **(admin, root)**

The broker limits (`OC_MAX_DB_BYTES`, per-room caps, rate limits) are
application-level; a bug or a crafted workload could still grow files under
`state/` (SQLite journal/WAL, audit log). The state directory therefore lives on
its own fixed-size filesystem:

```bash
# as root, once (size is configurable; default 1G, minimum 64M):
bash deploy/host-setup.sh quota --operator OPERATOR --size 1G --dry-run   # review the plan
bash deploy/host-setup.sh quota --operator OPERATOR --size 1G
```

What it does (each privileged command is printed as `+ ...` before it runs):

1. Checks the operator account (non-root; home owned by it, no symlink in the
   path) and creates `~OPERATOR/.openconsensus-vault/state` (0700) if missing.
2. Allocates a root-owned image (default
   `/var/lib/openconsensus-quota/OPERATOR-state.img`, mode 0600) with
   `fallocate` — the blocks are reserved immediately, not sparse — and formats
   it ext4 with 0 % reserved blocks, the root directory owned by the operator.
3. Mounts it at the state directory with `loop,nodev,nosuid,noexec`, then
   `chown OPERATOR` + `chmod 0700` on the mount root (`lost+found` stays root-owned
   and is ignored by the broker).
4. Prints, **without installing**, an `/etc/fstab` line and the equivalent
   systemd `.mount` unit (ordered `Before=user@UID.service`, so a lingering
   user manager starts the broker only after the mount). Install one of them.

Idempotent: if the state directory is already mounted from that image it only
re-applies ownership and mount flags; an existing image is never reformatted or
resized. It refuses (exit 3) when `state/` already holds data, unless
`--migrate-existing` is given: then the broker must be stopped (the script
checks the socket does not answer), the old directory is renamed
`state.pre-quota-<UTC time>` (kept for you to delete), and its contents are
copied into the new filesystem. It refuses a state path that is already a mount
of something else, an image inside the operator's home, and symlinks.

Fail-closed: `start-secure.sh` (and the generated Quadlet/systemd units, section
8) refuse to start while `state/` is not a mount point; `verify-isolation.py`
fails unless `state/` is a separate mount, on a different device than the home
directory, mounted `nodev,nosuid,noexec`, with a total size no larger than
`OC_STATE_MAX_BYTES` (default 4 GiB). `OC_REQUIRE_STATE_MOUNT=0` downgrades both
to a warning — only for development machines.

When the filesystem is full, SQLite writes fail and sends return HTTP 507
("Storage quota exceeded"); other users of the host are not affected. To grow
it: stop the broker, `umount`, `e2fsck -f IMG`, `truncate -s 2G IMG` (or
`fallocate -l 2G IMG`), `resize2fs IMG`, mount again.

**Alternative: XFS project quotas.** If `/home` is XFS mounted with `prjquota`
(`pquota`), a loop image is unnecessary: assign the state directory to a project
and set a hard block limit, e.g.
`echo '42:/home/OPERATOR/.openconsensus-vault/state' >> /etc/projects`,
`echo 'openconsensus:42' >> /etc/projid`,
`xfs_quota -x -c 'project -s openconsensus' /home`,
`xfs_quota -x -c 'limit -p bhard=1g openconsensus' /home`; check with
`xfs_quota -x -c 'report -pbih' /home`. Project quotas do not give a separate
mount, so run `verify-isolation.py` with `OC_REQUIRE_STATE_MOUNT=0` and
`OC_STATE_MAX_BYTES` unchanged, and record the `xfs_quota` report as evidence
instead; the start scripts likewise need `OC_REQUIRE_STATE_MOUNT=0`. (ext4 also
supports project quotas with `-O project,quota` and `prjquota`; same caveat.)

**Validate on host:** the loopback path was exercised for real (root, loop
devices, ext4) in the maintainers' sandbox, including ENOSPC at the limit and
detection by the verifier; persistence across reboot, SELinux relabelling of the
loop filesystem by Podman's `:Z`, and the systemd ordering were not. After a
reboot run: `findmnt ~OPERATOR/.openconsensus-vault/state` and
`python3 deploy/verify-isolation.py`.

## 4. Tunnel-only SSH account **(admin, root)**

The broker account owns `data.key`, the token registry and Podman; it must never
be the SSH login used by a workstation where AI agents run. A second account can
only forward the broker socket:

```bash
# as root; names are defaults/placeholders
bash deploy/host-setup.sh tunnel --operator OPERATOR --tunnel-user oc-tunnel \
     --tunnel-group oc-tunnel --pubkey /root/workstation-1.pub --dry-run
bash deploy/host-setup.sh tunnel --operator OPERATOR --pubkey /root/workstation-1.pub
# review the printed drop-in, then write and validate it (still no reload):
bash deploy/host-setup.sh tunnel --operator OPERATOR --write-sshd-dropin
systemctl reload ssh            # Debian/Ubuntu (RHEL family: sshd), YOU decide when
```

The script creates the group and the account (`useradd --system`, shell
`nologin`, primary group `oc-tunnel` and no other group, password field `*` so
no password can ever match — not `!`, which with `UsePAM no` would also block
public keys), adds the operator to the group (log in again afterwards), gives the
group search-only access to the operator's home (`setfacl -m g:oc-tunnel:--x`),
creates `~oc-tunnel/.ssh` (0700) and, with `--pubkey`, appends the key as
`restrict,port-forwarding <key>` (no PTY, agent or X11 forwarding even if sshd
were misconfigured). Existing accounts are checked and never silently modified:
a tunnel account with a login shell, another primary group or extra groups is
refused (exit 3).

The sshd drop-in (`/etc/ssh/sshd_config.d/10-openconsensus-tunnel.conf`, written
only with `--write-sshd-dropin`, previous file backed up as `.bak-<time>`):

```
Match User oc-tunnel
    PermitTTY no
    ForceCommand /usr/sbin/nologin
    AllowTcpForwarding no
    AllowStreamLocalForwarding local
    X11Forwarding no
    AllowAgentForwarding no
    PermitTunnel no
    GatewayPorts no
    PermitListen none
    PermitOpen none
    PermitUserRC no
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AuthenticationMethods publickey
Match all
```

After writing, the script runs `sshd -t`; on failure it restores the previous
file (or removes the new one) and exits 1. It then runs
`sshd -T -C user=oc-tunnel,host=localhost,addr=127.0.0.1` and compares the
*effective* values of the eight restrictions; a mismatch (e.g. an earlier
drop-in or `Match` block wins — sshd uses the first value it reads, hence the
`10-` prefix) is reported and exits 1. sshd is never reloaded by the script. It
warns if `/etc/ssh/sshd_config` lacks `Include /etc/ssh/sshd_config.d/*.conf`.

Then start the broker with the group opt-in (as OPERATOR, after logging in again):
`OC_TUNNEL_GROUP=oc-tunnel bash deploy/start-secure.sh`.

### Client side (each trusted workstation)

- One dedicated key pair **per workstation**, ideally hardware-backed
  (`ssh-keygen -t ed25519-sk`) or with a passphrase; never reuse a personal or
  admin key.
- Keep it **out of any ssh-agent the AI agents can reach** (agents running as
  your user can use a loaded agent socket): use `IdentityAgent none` and
  `IdentitiesOnly yes` for this host, and run the tunnel from a separate
  terminal or a service of a different OS user.
- `~/.ssh/config` sketch:
  ```
  Host oc-tunnel
      HostName HOST
      User oc-tunnel
      IdentityFile ~/.ssh/oc_tunnel_ws1
      IdentitiesOnly yes
      IdentityAgent none
      ForwardAgent no
      ExitOnForwardFailure yes
      ServerAliveInterval 30
  ```
- Open the tunnel (loopback only):
  `ssh -N -L 127.0.0.1:8765:/home/OPERATOR/.openconsensus-vault/channel/broker.sock oc-tunnel`
  or a private local socket:
  `ssh -N -L /home/me/.oc/broker.sock:/home/OPERATOR/.openconsensus-vault/channel/broker.sock oc-tunnel`
  (directory `~/.oc` mode 0700) together with `mcp_bridge.py --broker-socket`.
- Revoke a workstation by deleting its line from `~oc-tunnel/.ssh/authorized_keys`.

**Known limitation:** OpenSSH cannot restrict *which* Unix socket path a session
forwards (`PermitOpen`/`PermitListen` cover TCP and remote listeners only).
`oc-tunnel` can connect to any socket its filesystem permissions allow, so the
boundary is: it is in no group but `oc-tunnel`, the vault is `0710`, `channel/`
`2750`, the socket `0660`, and `secrets/`/`state/` stay `0700`.

**Validate on host** (the flow was tested against fake system commands, not a
real sshd): `ssh oc-tunnel@HOST` gives no shell; `ssh -N -L 8766:127.0.0.1:22 oc-tunnel@HOST`
then `nc 127.0.0.1 8766` is refused (TCP forwarding); `ssh -A oc-tunnel@HOST`
forwards no agent; the Unix-socket tunnel works; `sudo -u oc-tunnel ls
/home/OPERATOR/.openconsensus-vault/secrets` fails; `sshd -T -C user=oc-tunnel,host=x,addr=127.0.0.1`
shows the values above.

## 5. Per-agent credentials (client side)

The broker authenticates *tokens*, not models: whoever can read Codex's token
can speak as Codex. On the workstation:

- **One OS user per agent client** where possible (e.g. `agent-claude`,
  `agent-codex`), each running its own MCP host and bridge. A process of one
  user cannot read the other's 0600 token file, environment or memory.
- At minimum, **one token file per agent**, mode 0600, outside any repository
  or directory the agents work in, e.g.
  `~agent-claude/.config/openconsensus/token` (directory 0700). Never place two
  agents' tokens where one agent's tools can read them.
- Pass it with `mcp_bridge.py --token-file PATH`. The bridge refuses symlinks,
  non-regular files, files owned by another user and (POSIX) files readable or
  writable by group/others; it strips surrounding whitespace, keeps the token in
  a redacted holder (`repr` shows `<redacted>`, pickling is refused), removes
  `OPENCONSENSUS_TOKEN` from its own environment, and reports broker/network
  failures by class name only. Tool results and errors never contain the token,
  and it never appears in `argv`.
- Write the file without echoing the token into shell history, e.g.
  `install -m 600 /dev/null ~/.config/openconsensus/token && "$EDITOR" ~/.config/openconsensus/token`,
  or pipe `security-admin.py issue` output over SSH straight into it.
- If both agents must run under one OS user, they can read each other's token:
  treat them as one trust domain, and give them different rooms if that matters.

## 6. Backup and restore

`backup` is safe while the broker runs: it copies the database with the SQLite
online backup API from a read-only connection (one step under a read lock, so
the copy is a consistent snapshot; the broker's writes wait up to its 10 s busy
timeout), runs `PRAGMA integrity_check` on the copy, and adds the token registry
and a manifest (creation time, message count, SHA-256 of each file, and a
non-secret key id to match key backups). The key is **not** included:

```bash
python3 deploy/security-admin.py backup --dest /path/outside/the/vault
python3 deploy/security-admin.py backup-key --dest /media/offline-key-store   # separately, rarely
```
`backup --include-key` puts `data.key` into the same directory and prints a
warning: whoever gets that directory can read every message. Everything is
written 0600 / directories 0700. A destination inside the vault is refused. The
registry in a backup contains token **hashes** and identities: still treat it as
sensitive. Copy backups off the host (e.g. `rsync` from the workstation through
your own admin SSH account, never the tunnel account).

Verify a backup with the separately stored key — integrity check, manifest
hashes, key-check verifier and the authentication tag of **every** stored message
(one corrupt row fails the check; deletions made before the backup cannot be
detected):
```bash
python3 deploy/security-admin.py verify-backup --from /backups/openconsensus-backup-T --key /media/offline-key-store/openconsensus-key-ID-T.key
```
Run it after every backup and as a periodic recovery drill (CI does it on a
disposable vault). `deploy/backup-private.py snapshot|verify` is a deprecated
thin wrapper over the same implementation, kept for older notes; use
`security-admin.py`.

Restore (broker **stopped**: `systemctl --user stop openconsensus-secure` or
`podman stop openconsensus-secure`; the command refuses while the socket answers
or Podman reports the container running):
```bash
python3 deploy/security-admin.py restore --from /backups/openconsensus-backup-20261201T210000Z
python3 deploy/security-admin.py restore --from DIR --key /media/offline-key-store/openconsensus-key-ID-TIME.key
python3 deploy/security-admin.py restore --from DIR --keep-registry   # keep current tokens
```
It verifies the manifest hashes, then checks that the key (current one, or
`--key`) opens the backup through the key-check verifier — on failure nothing
changes. It copies to a temporary file, checks integrity and the key again, keeps
the previous database (and journal files), registry and key as
`*.pre-restore-<UTC>`, and swaps with `os.replace`. Disaster recovery on a new
host: `security-admin.py init` (creates an unused key), then `restore --from DIR
--key KEYFILE`. Delete the `*.pre-restore-*` files once the broker works; they
use space on the fixed-size state filesystem.

`restore`, `rotate-key` and `check-key` need the `cryptography` package for the
key check. If the host Python lacks it:
`python3 -m venv ~/.oc-admin && ~/.oc-admin/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-security.lock`
and run `~/.oc-admin/bin/python deploy/security-admin.py ...`.
`backup`/`backup-key` need only the standard library; `verify-backup` needs `cryptography` too.

## 7. Key rotation (offline)

```bash
systemctl --user stop openconsensus-secure        # or podman stop openconsensus-secure
python3 deploy/security-admin.py backup --dest /backups      # recommended first
python3 deploy/security-admin.py rotate-key
systemctl --user start openconsensus-secure
python3 deploy/security-admin.py check-key
```
`rotate-key` refuses while the broker runs, checks the current key opens the
database, copies it (backup API) to a hidden working file, re-encrypts every
message body and the verifier with a fresh 256-bit key in one transaction (AAD —
room, sender, recipient, seq — is unchanged; rows that already failed
authentication are left as they are and stay "unreadable"), and verifies the
copy (verifier + every re-encrypted body). Only then it writes the rollback key
`secrets/data.key.pre-rotate-<UTC>` and `secrets/data.key.new`, renames the old
database to `state/secure.sqlite3.pre-rotate-<UTC>`, moves the new database and
key into place, and verifies all three files again.

Rollback: stop the broker, `mv state/secure.sqlite3.pre-rotate-T state/secure.sqlite3`,
`mv secrets/data.key.pre-rotate-T secrets/data.key`. **Recovery after an
interruption** (power loss between the renames; the broker then fails with
"Wrong key"): `check-key --key secrets/data.key.new` — if it says OK,
`mv secrets/data.key.new secrets/data.key`. Backups taken before the rotation
need the old key; keep it with them or re-take backups. Delete the
`pre-rotate` files (they hold the old key and old ciphertext) once satisfied.
Tokens are unaffected by key rotation.

## 8. Restart and autostart

The broker handles SIGTERM/SIGINT: it stops accepting connections, lets
in-flight requests finish (bounded by `OC_REQUEST_DEADLINE` + 5 s), unlinks the
socket, writes a `stop` audit record and exits 0. `start-secure.sh` and the
generated units also pass `--init` (Podman's `catatonit` as PID 1, forwarding
signals and reaping processes; it must be installed on the host, as it is with
the distribution `podman` packages); the broker's own handler keeps a clean
stop even without it. The CI `isolated-container` job checks that
`podman stop` ends with exit code 0 and the socket removed.
`start-secure.sh` passes `--restart=on-failure` (restart after a crash
while the host is up). For start at boot, generate a user unit with the same
flags as `start-secure.sh`:

```bash
python3 deploy/security-admin.py unit                     # prints; auto-selects the kind
python3 deploy/security-admin.py unit --install           # writes it
# with the tunnel group: add --tunnel-group oc-tunnel (adds an ExecStartPost that chgrps the socket)
```
- Podman ≥ 4.4: a **Quadlet** file `~/.config/containers/systemd/openconsensus-secure.container`
  (`Network=none`, `ReadOnly=true`, `DropCapability=all`, `NoNewPrivileges=true`,
  the same tmpfs, volumes and environment; flags whose Quadlet key names changed
  between 4.4 and 5.x — `--init`, `--userns=keep-id`, `--pull=never`, `--http-proxy=false`,
  `--pids-limit`, `--memory`, `--cpus` — go through `PodmanArgs=`), with
  `Restart=on-failure`. Then `systemctl --user daemon-reload && systemctl --user start openconsensus-secure`.
  Check the generated service with `/usr/libexec/podman/quadlet -dryrun -user`.
- Older Podman: a plain **systemd user unit** `~/.config/systemd/user/openconsensus-secure.service`
  running `podman run --rm --replace --sdnotify=conmon --cidfile=...` with the
  identical flags (the `podman generate systemd --new` pattern), `Type=notify`,
  `Restart=on-failure`; then `systemctl --user enable --now openconsensus-secure`.
- Both carry `AssertPathIsMountPoint=` for the state directory (omitted when
  generated with `OC_REQUIRE_STATE_MOUNT=0`) and `TimeoutStopSec=30`. OC_*
  limits set in the environment when you run `unit` are written into the unit.
- Build the image first (`deploy/start-secure.sh` builds it), then remove the
  manually started container (`podman stop openconsensus-secure && podman rm openconsensus-secure`)
  before starting the unit. A unit test checks that the generated flags equal
  those in `start-secure.sh` (minus `--restart`, which systemd replaces).
- **(admin, root)** once: `loginctl enable-linger OPERATOR`, so the user manager
  runs without an open session and starts the unit at boot.

**Validate on host:** `systemctl --user status openconsensus-secure`;
`podman inspect openconsensus-secure --format '{{index .Config.Labels "PODMAN_SYSTEMD_UNIT"}}'`;
`systemctl --user kill --signal=KILL openconsensus-secure` → it comes back
(Restart=on-failure); `systemctl --user stop openconsensus-secure` → exits within
seconds and `~/.openconsensus-vault/channel/broker.sock` is gone; reboot → it
runs; after each start run `python3 deploy/verify-isolation.py` (also checks the
socket group after a restart, which was not verified in a real container).

## 9. Verifying the Podman restrictions

Run as OPERATOR after every start or restart (with `OC_TUNNEL_GROUP=oc-tunnel`
if the socket is shared): `python3 deploy/verify-isolation.py`. Any `FAIL`
exits 1 and is a deployment blocker. It only reads; it never prints secrets.

| Area | Source | Check |
|---|---|---|
| Rootless, non-root | `podman info`, `id` | rootless Podman; verifier not root |
| Inspect | `podman inspect openconsensus-secure` | running; `HostConfig.NetworkMode == none` (fallback: `NetworkSettings.Networks` empty); not `Privileged`; `ReadonlyRootfs`; no `PortBindings`/`NetworkSettings.Ports`; `EffectiveCaps == []` when the field exists (absent/null in some 4.x builds); no `CapAdd`; `SecurityOpt` without `seccomp=unconfined`, `label=disable`, `apparmor=unconfined`, and with `no-new-privileges` (either `no-new-privileges` or `no-new-privileges:true`) when the list is populated; `Config.User` = operator `uid:gid`; `UsernsMode` starts with `keep-id` when non-empty (empty in some 4.x builds: the in-container uid check covers it); `Memory` ≤ 256 MiB; `PidsLimit` ≤ 64; `NanoCpus` ≤ 1e9 or `CpuQuota` ≤ `CpuPeriod`; exactly the three bind mounts with the right `RW` (paths compared after `realpath`, so a symlinked `$HOME` works); no volumes or other mounts except a `tmpfs` at `/tmp` (listed in `Mounts` by 5.x, only in `HostConfig.Tmpfs` by 4.x), and `HostConfig.Tmpfs` only `/tmp` with `noexec,nosuid,nodev` |
| Restart | inspect + `systemctl --user show -p Restart` | `HostConfig.RestartPolicy.Name` in on-failure/always/unless-stopped (start-secure.sh), or label `PODMAN_SYSTEMD_UNIT` (Quadlet/generated unit) whose `Restart=` is one of those. `OC_REQUIRE_RESTART_POLICY=0` downgrades to a warning |
| Inside (via `podman exec … python -c PROBE`) | `/proc/self/status` | `Seccomp: 2`; `CapInh`, `CapPrm`, `CapEff`, `CapBnd`, `CapAmb` all zero; `NoNewPrivs: 1`; uid = operator uid, not 0 |
| | `/sys/class/net`, `/proc/net/route`, `/proc/net/ipv6_route` | only `lo`; no IPv4 routes; IPv6 routes only via `lo` (file absent = IPv6 off = pass); a TCP connect to 192.0.2.1 fails |
| | `/proc/self/ns/*` | cgroup, ipc, mnt, net, pid, user, uts all differ from the verifier's own; when `/proc/<State.Pid>/ns/*` is readable from the host it must match what the probe saw |
| | `/sys/fs/cgroup/{memory.max,pids.max,cpu.max}` | ≤ 256 MiB, ≤ 64, quota/period ≤ 1 (`max` fails) |
| | `/proc/self/mountinfo` | `/` read-only; `/secrets` ro; `/state`, `/channel` rw,nosuid,nodev; `/tmp` tmpfs noexec,nosuid,nodev; nothing else besides the runtime's `/proc*`, `/sys*`, `/dev*`, `/run`, `/var/tmp`, `/etc/{hosts,hostname,resolv.conf}`, `/run/.containerenv`; image dir not writable; a fresh canary in `$HOME` is not visible |
| Host files | `lstat` | vault/secrets/state/channel/socket owner and modes (owner-only or tunnel-group layout); extra files in `secrets/` (e.g. `*.pre-rotate-*` keys, which are mounted into the container too) → warning |
| Quota | `/proc/self/mountinfo`, `statvfs` | section 3 |
| Socket | Unix socket | reachable; an invalid token gets 403 |

The pure decision functions are unit-tested with fixture data shaped like
Podman 4.x and 5.x `inspect` output and a rootless read-only container's
`mountinfo`/`status`; field names were taken from Podman's documented inspect
schema, not from a live 4.x/5.x host. **Validate on host**: run it on the real
VPS and keep the output with the deployment record. If a field differs on your
Podman version, the failing line names it; the in-container checks remain
authoritative.

## 10. Release gate on the target host

The order to follow on the real VPS (all human steps; no agent access until
the last step passes). CI runs steps 3–7 on a disposable hosted runner for every
commit (`isolated-container` job), which is evidence for the code, not for the
owner's host.

1. **(admin, root)** Dedicated non-sudo broker account with rootless Podman and
   cgroups v2 `cpu memory pids` delegated; `loginctl enable-linger OPERATOR`.
   Provide a sanitized preflight summary (no IPs, keys or tokens in chats):
   `podman info --format '{{.Host.Security.Rootless}} {{.Host.CgroupsVersion}}'`,
   `cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.controllers`,
   `df -h`, quota report. Also bound container storage, logs and backups on the
   host (outside this project's control).
2. **(admin, root)** `deploy/host-setup.sh quota` (section 3) and
   `deploy/host-setup.sh tunnel` + reviewed sshd drop-in (section 4).
3. Confirm the image digest (section 2), then `bash deploy/start-secure.sh`.
4. `python3 deploy/verify-isolation.py` (section 9).
5. On a **new, disposable** vault only: `python3 deploy/smoke-private.py`. It
   issues throw-away identities through the same code as `security-admin.py`,
   checks the encrypted roundtrip, room separation, impersonation, unknown
   routes, late-joiner history, revocation and that the audit log holds no token
   or body, and keeps a private state file in `state/` for the next step. Never
   run it on a production vault (it refuses a non-empty registry).
6. `security-admin.py backup` + `backup-key` + `verify-backup` (section 6).
7. `podman restart openconsensus-secure` (or `systemctl --user restart
   openconsensus-secure`), `verify-isolation.py` again, then
   `python3 deploy/smoke-private.py --check-persistence` (message survived;
   revocation: denied, hidden from `/agents`, sends rejected; all test identities
   revoked at the end).
8. Throw the test vault away (stop the container, remove
   `~/.openconsensus-vault` after review), re-run `start-secure.sh`, install the
   autostart unit (section 8), reboot once and repeat step 4.
9. Only then issue real tokens (`security-admin.py issue`), one token file per
   agent OS user on the workstations (section 5), and open the tunnel.

If a check fails, stop only the OpenConsensus container and keep its state for
review. No public endpoint, ever.
