#!/usr/bin/env bash
# Host-side helper (operator account): give the broker socket to the tunnel
# group once it exists. Used by start-secure.sh and the generated autostart
# units. Inside the rootless container the tunnel group is not mapped, so the
# broker cannot chgrp the socket itself.
#   socket-group.sh SOCKET GROUP
set -euo pipefail
SOCK="${1:?socket path}"
GROUP="${2:?group}"
[[ "$GROUP" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "invalid group"; exit 2; }
for _ in $(seq 1 40); do
  if [[ -S "$SOCK" ]]; then break; fi
  sleep 0.5
done
[[ -S "$SOCK" && ! -L "$SOCK" ]] || { echo "Socket not created: $SOCK"; exit 1; }
chgrp -- "$GROUP" "$SOCK"
chmod 0660 -- "$SOCK"
echo "Socket shared with group $GROUP (0660)."
