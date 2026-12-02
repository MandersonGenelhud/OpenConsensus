#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ "$(id -u)" != 0 ]] || { echo "Dedicated non-root account required"; exit 1; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VAULT="$HOME/.openconsensus-vault"
SOCK="$VAULT/channel/broker.sock"
# Optional: OC_TUNNEL_GROUP=<dedicated group> lets a separate tunnel-only account
# reach the socket (see docs/ISOLATION.md). Unset = owner-only (default).
TUNNEL_GROUP="${OC_TUNNEL_GROUP:-}"
command -v podman >/dev/null
[[ "$(podman info --format '{{.Host.Security.Rootless}}')" == true ]] || { echo "Rootless Podman required"; exit 1; }
if [[ -n "$TUNNEL_GROUP" ]]; then
  python3 "$ROOT/deploy/security-admin.py" init --tunnel-group "$TUNNEL_GROUP"
  SOCKET_MODE=0660
else
  python3 "$ROOT/deploy/security-admin.py" init
  SOCKET_MODE=0600
fi
# Physical disk quota (deploy/host-setup.sh quota): refuse to start while the
# state directory is not its own mount, so a failed mount fails closed instead
# of letting the database grow on the home filesystem.
if [[ "${OC_REQUIRE_STATE_MOUNT:-1}" != 0 ]] && ! mountpoint -q "$VAULT/state"; then
  echo "$VAULT/state is not a separate mount (run deploy/host-setup.sh quota as root,"
  echo "or set OC_REQUIRE_STATE_MOUNT=0 to start without a physical quota)."
  exit 1
fi
if podman container exists openconsensus-secure; then
  echo "Container exists; inspect before replacement."
  exit 1
fi
# Broker limits (optional, operator environment only; defaults in secure_broker.py).
ENV_ARGS=(-e "OC_SOCKET_MODE=$SOCKET_MODE")
for name in OC_MAX_CONNECTIONS OC_REQUEST_DEADLINE OC_MAX_DB_BYTES OC_MAX_ROOM_MESSAGES OC_SEND_RATE OC_SEND_WINDOW OC_RETENTION_DAYS OC_RETENTION_INTERVAL OC_AUDIT OC_MAX_WAITERS OC_BOARD_WRITERS; do
  if [[ -n "${!name:-}" ]]; then
    ENV_ARGS+=(-e "$name=${!name}")
  fi
done
podman build -f "$ROOT/deploy/Containerfile.secure" -t localhost/openconsensus-secure:preview "$ROOT"
podman run -d --name openconsensus-secure --pull=never --init \
 --userns=keep-id --user "$(id -u):$(id -g)" \
 --network=none --http-proxy=false --read-only \
 --cap-drop=ALL --security-opt=no-new-privileges \
 --pids-limit=64 --memory=256m --cpus=1 \
 --restart=on-failure \
 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
 "${ENV_ARGS[@]}" \
 -v "$VAULT/state:/state:rw,Z,nosuid,nodev,noexec" \
 -v "$VAULT/secrets:/secrets:ro,Z,nosuid,nodev,noexec" \
 -v "$VAULT/channel:/channel:rw,Z,nosuid,nodev,noexec" \
 localhost/openconsensus-secure:preview
for _ in $(seq 1 30); do
  if [[ -S "$SOCK" ]]; then break; fi
  sleep 0.5
done
[[ -S "$SOCK" ]] || { echo "Socket not created; check podman logs openconsensus-secure"; podman stop openconsensus-secure >/dev/null || true; exit 1; }
if [[ -n "$TUNNEL_GROUP" ]]; then
  # The group is applied here, on the host side, where the operator really is a
  # member of it. Inside the rootless container the tunnel group is not mapped.
  bash "$ROOT/deploy/socket-group.sh" "$SOCK" "$TUNNEL_GROUP"
  echo "After any broker restart, run deploy/verify-isolation.py again."
fi
echo "Check podman logs openconsensus-secure. Private socket: $SOCK"
