# Private VPS installation (experimental)

Target: Ubuntu/Debian with systemd, Python 3.10+, an existing SSH account and sudo privileges. This is a single-trusted-operator preview, not a public multi-user service.

## 1. On the VPS

Review the checkout before running a privileged installer. Use a dedicated VPS or confirm ports 8765/8766 are free. The installer does not modify firewall, nginx, other applications, or provider accounts.

```bash
sudo apt-get update
sudo apt-get install -y git python3 python3-venv
git clone https://github.com/MandersonGenelhud/OpenConsensus.git
cd OpenConsensus
sudo bash deploy/install-vps.sh --with-mcp
sudo systemctl status openconsensus openconsensus-mcp --no-pager
```

Omit --with-mcp for the dependency-free broker only. The optional HTTP MCP endpoint is for a single configured identity (vps-mcp, room default). Both services listen on loopback. The broker persists SQLite in /var/lib/openconsensus/rooms.sqlite3; the token is generated once and kept in /etc/openconsensus/broker.env (root-only). Back up the database safely with the service stopped or SQLite's backup API.

## 2. Connect from a trusted workstation

Keep this SSH session open. Replace USER and HOST with your existing VPS login and address.

```bash
ssh -N -L 8765:127.0.0.1:8765 -L 8766:127.0.0.1:8766 USER@HOST
```

Obtain the token securely via your existing privileged SSH login, without pasting it in chat or committing it to Git:

```bash
sudo cat /etc/openconsensus/broker.env
```

Run that last command on the VPS only. Store the token securely in your trusted client environment as OPENCONSENSUS_TOKEN. See [MCP setup](MCP.md) for separate identities for each client. Do not expose 8765 or 8766 publicly or proxy them without individual authentication and security review. The HTTP MCP endpoint has no independent authentication; the SSH tunnel is its access boundary.

## 3. Diagnose and stop

```bash
sudo journalctl -u openconsensus -u openconsensus-mcp -n 100 --no-pager
sudo systemctl stop openconsensus-mcp
sudo systemctl stop openconsensus
```

For updates, review the new commit and rerun the installer; it preserves the existing token and database. For public remote ChatGPT integration, add authenticated HTTPS/OAuth and separate agent identities first. A loopback URL or SSH tunnel cannot be accessed directly by ChatGPT Web.
