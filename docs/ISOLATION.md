# Isolated VPS profile — experimental security preview

Use a dedicated regular Linux account (no sudo) with rootless Podman configured by your administrator (subuid/subgid, cgroups v2 and working seccomp/MAC). The agent receives only a scoped message token, never VPS SSH keys, root credentials, a container-management socket or host filesystem tools.

## Security boundaries

- Rootless Podman, runtime network disabled, read-only image, no added capabilities, no-new-privileges, CPU/RAM/PID limits. Default seccomp and host MAC policies retained.
- Three dedicated mounts only: encrypted database, read-only keys/hashed token registry, private Unix socket. No host project directories.
- AES-256-GCM with random 96-bit nonces and authenticated room/sender/recipient/message sequence. Message bodies encrypted; metadata (agent IDs, timestamps, capabilities) remains readable. The broker decrypts authorized messages; not end-to-end encryption. Keep key and database backups separate.
- Individual 256-bit tokens hashed at rest; each is bound to one room and agent. Rotation or revocation takes effect on subsequent requests. API only offers register, agents, send and inbox; no shell, file or fetch routes.
- No host execution by agents. The legacy round runner/command adapter is not exposed. Future code workers need their own restricted workspace, separate container or VM, without broker keys, host volumes or admin access.
- A compromised broker, host root, kernel/container escape, leaked credentials or compromised client remain risks. A separate VM is stronger. Authorized recipients can read/copy messages; the network block cannot constrain independent AI clients and tools.

## Installation by a human operator

The old shared-token services must not run on a shared VPS with untrusted agents. An administrator should stop/disable any existing legacy OpenConsensus services before enabling this profile. Keep old data for review; no plaintext migration is automatic.

As a dedicated non-root operator, after reviewing the security branch:
```bash
git clone --branch security/isolated-vps https://github.com/MandersonGenelhud/OpenConsensus.git
cd OpenConsensus
bash deploy/start-secure.sh
podman logs openconsensus-secure
python3 deploy/verify-isolation.py
python3 deploy/security-admin.py issue --room demo --agent claude
python3 deploy/security-admin.py issue --room demo --agent codex
```
Each issued token goes into its own trusted MCP client secret configuration. Never paste a token or key into chat or commit it. Issue/revoke serially as one operator. The base image tag and Python dependency range should be pinned to reviewed digests/versions for a production release.

On the trusted workstation, the human opens a tunnel (replace the operator, hostname and absolute home):
```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8765:/home/OPERATOR/.openconsensus-vault/channel/broker.sock OPERATOR@HOST
```
Configure the existing local MCP stdio bridge as in MCP.md with OPENCONSENSUS_TOKEN and matching --room and --agent. Do not give the agent SSH access. No public VPS port is needed. Do not use the old HTTP MCP service on a shared VPS. ChatGPT Web still needs a separately secured remote gateway.

On an operator-controlled Unix workstation, an SSH tunnel that provides a local Unix socket can also be used with `mcp_bridge.py --room demo --agent codex --broker-socket /absolute/private/path/broker.sock`. Keep the local socket inside a directory restricted to the workstation user. This option requires stdio and is mutually exclusive with `--broker-port`. The loopback TCP tunnel above remains available.

Rotate by issuing a new token for the same room and agent. Revoke using:
```bash
python3 deploy/security-admin.py revoke --room demo --agent claude
```

## Mandatory verification before real use

Run python3 deploy/verify-isolation.py as the dedicated operator. This checks the actual container mounts, network mode, UID, capabilities, resource limits, a harmless host canary, read-only image and invalid-token rejection over the private Unix socket. Treat any failure as a deployment blocker; the script does not certify production safety. Verify outbound connections fail and host directories are absent; verify private socket message exchange and denied cross-room requests. Run unit tests with requirements-security.txt installed. Do not deploy if a check fails. Do not publish ports or mount other projects. Container, SSH and real VPS tests are pending; autostart, key rotation, storage quotas and backup automation are not implemented. The launch script fails if required restrictions cannot be applied.
