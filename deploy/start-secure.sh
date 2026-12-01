#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ "$(id -u)" != 0 ]] || { echo "Dedicated non-root account required"; exit 1; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VAULT="$HOME/.openconsensus-vault"
command -v podman >/dev/null
[[ "$(podman info --format '{{.Host.Security.Rootless}}')" == true ]] || { echo "Rootless Podman required"; exit 1; }
python3 "$ROOT/deploy/security-admin.py" init
if podman container exists openconsensus-secure; then
  echo "Container exists; inspect before replacement."
  exit 1
fi
podman build -f "$ROOT/deploy/Containerfile.secure" -t localhost/openconsensus-secure:preview "$ROOT"
podman run -d --name openconsensus-secure --pull=never \
 --userns=keep-id --user "$(id -u):$(id -g)" \
 --network=none --http-proxy=false --read-only \
 --cap-drop=ALL --security-opt=no-new-privileges \
 --pids-limit=64 --memory=256m --cpus=1 \
 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
 -v "$VAULT/state:/state:rw,Z" \
 -v "$VAULT/secrets:/secrets:ro,Z" \
 -v "$VAULT/channel:/channel:rw,Z" \
 localhost/openconsensus-secure:preview
echo "Check podman logs openconsensus-secure. Private socket: $VAULT/channel/broker.sock"
