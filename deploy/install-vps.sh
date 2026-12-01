#!/usr/bin/env bash
# Run from a reviewed checkout on Debian/Ubuntu with systemd.
set -euo pipefail
umask 077
if [[ ${EUID} -ne 0 ]]; then echo "Run with sudo"; exit 1; fi
if [[ $# -gt 1 || ( $# -eq 1 && "$1" != "--with-mcp" ) ]]; then echo "Usage: sudo bash deploy/install-vps.sh [--with-mcp]"; exit 1; fi
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
/usr/bin/python3 -c 'import sys; assert sys.version_info >= (3,10), "Python 3.10+ required"'
command -v systemctl >/dev/null
if ! getent passwd openconsensus >/dev/null; then
  useradd --system --user-group --home-dir /var/lib/openconsensus --shell /usr/sbin/nologin openconsensus
fi
install -d -m 0755 /opt/openconsensus
install -d -m 0700 /etc/openconsensus
install -d -m 0700 -o openconsensus -g openconsensus /var/lib/openconsensus
if [[ ! -e /etc/openconsensus/broker.env ]]; then
  /usr/bin/python3 -c 'import secrets; print("OPENCONSENSUS_TOKEN="+secrets.token_hex(32))' > /etc/openconsensus/broker.env
fi
chmod 0600 /etc/openconsensus/broker.env
install -m 0644 "$ROOT/openconsensus.py" "$ROOT/mcp_bridge.py" "$ROOT/requirements-mcp.txt" /opt/openconsensus/
install -m 0644 "$ROOT/deploy/openconsensus.service" /etc/systemd/system/
if [[ ${1:-} == "--with-mcp" ]]; then
  /usr/bin/python3 -m venv /opt/openconsensus/venv
  /opt/openconsensus/venv/bin/python -m pip install -r /opt/openconsensus/requirements-mcp.txt
  install -m 0644 "$ROOT/deploy/openconsensus-mcp.service" /etc/systemd/system/
fi
systemctl daemon-reload
systemctl enable --now openconsensus.service
systemctl restart openconsensus.service
if [[ ${1:-} == "--with-mcp" ]]; then
  systemctl enable --now openconsensus-mcp.service
  systemctl restart openconsensus-mcp.service
fi
systemctl --no-pager status openconsensus.service
echo "Private broker: 127.0.0.1:8765. Optional MCP: 127.0.0.1:8766/mcp."
echo "Use SSH forwarding. Do NOT open these ports to the internet."
