#!/usr/bin/env bash
# OpenConsensus host preparation. ADMINISTRATOR (root) ONLY, run by a human.
# Never give this script, root or sudo to an agent or to the broker account.
#
#   host-setup.sh quota  --operator USER [--size 1G] [--image PATH] [--home DIR]
#                        [--migrate-existing] [--dry-run]
#       Fixed-size ext4 loopback filesystem mounted (nodev,nosuid,noexec) at
#       ~USER/.openconsensus-vault/state, owned by USER, so the broker database
#       cannot fill the host disk. Prints (does not install) the fstab line and
#       the equivalent systemd mount unit for persistence.
#
#   host-setup.sh tunnel --operator USER [--tunnel-user oc-tunnel]
#                        [--tunnel-group oc-tunnel] [--pubkey FILE]
#                        [--write-sshd-dropin] [--sshd-dropin-dir DIR] [--dry-run]
#       Tunnel-only SSH account: no usable password, nologin shell, member of
#       the tunnel group only. Prints the sshd "Match User" drop-in; writes it
#       only with --write-sshd-dropin, then validates with `sshd -t` and
#       `sshd -T -C`. sshd is NEVER reloaded by this script.
#
#   host-setup.sh print-sshd [--tunnel-user oc-tunnel]
#       Print the sshd drop-in only (no root needed).
#
# Every privileged action is printed as "+ command" before it runs; --dry-run
# prints the same plan and changes nothing. Re-running is safe (idempotent).
# See docs/OPERATIONS.md, sections 3 and 4.
set -euo pipefail
umask 077

DRY=0
MIN_BYTES=$((64 * 1024 * 1024))
MAX_BYTES=$((1024 * 1024 * 1024 * 1024))
DROPIN_NAME="10-openconsensus-tunnel.conf"

die() { echo "ERROR: $1" >&2; exit "${2:-1}"; }
note() { echo "NOTE: $*"; }
run() {
  printf '+'; printf ' %q' "$@"; printf '\n'
  if [[ "$DRY" == 0 ]]; then "$@"; fi
}
usage() { sed -n '2,26p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2; }

valid_name() { [[ "$1" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; }

passwd_field() {  # passwd_field USER FIELD(1-based)
  getent passwd "$1" | cut -d: -f"$2"
}

nologin_path() {
  local p
  for p in /usr/sbin/nologin /sbin/nologin; do
    if [[ -x "$p" ]]; then echo "$p"; return; fi
  done
  command -v nologin || die "nologin not found"
}

size_bytes() {  # 512M / 1G / 2048M -> bytes
  [[ "$1" =~ ^([1-9][0-9]{0,6})([MG])$ ]] || die "--size must look like 512M or 1G"
  local n="${BASH_REMATCH[1]}" unit="${BASH_REMATCH[2]}"
  if [[ "$unit" == G ]]; then echo $((n * 1024 * 1024 * 1024)); else echo $((n * 1024 * 1024)); fi
}

# A path is "plain" if it is absolute and has no symlink component.
plain_path() {
  [[ "$1" == /* ]] || return 1
  local real
  real="$(realpath -e -- "$1" 2>/dev/null)" || return 1
  [[ "$real" == "$1" ]]
}

require_root() {
  if [[ "$(id -u)" != 0 && "$DRY" == 0 ]]; then
    die "run as root (administrator); use --dry-run to only print the plan"
  fi
}

# ---------------------------------------------------------------- operator
resolve_operator() {
  [[ -n "${OPERATOR:-}" ]] || die "--operator USER is required"
  valid_name "$OPERATOR" || die "invalid operator name"
  getent passwd "$OPERATOR" >/dev/null || die "unknown operator account: $OPERATOR"
  OP_UID="$(passwd_field "$OPERATOR" 3)"
  OP_GID="$(passwd_field "$OPERATOR" 4)"
  [[ "$OP_UID" != 0 ]] || die "the operator must be a dedicated non-root account"
  OP_HOME="${HOME_OVERRIDE:-$(passwd_field "$OPERATOR" 6)}"
  plain_path "$OP_HOME" || die "operator home must be an existing absolute path without symlinks: $OP_HOME"
  [[ "$(stat -c %u -- "$OP_HOME")" == "$OP_UID" ]] || die "operator home is not owned by $OPERATOR"
  VAULT="$OP_HOME/.openconsensus-vault"
  STATE="$VAULT/state"
}

ensure_operator_dir() {  # ensure_operator_dir PATH : 0700, operator-owned, not a symlink
  local d="$1"
  if [[ -e "$d" || -L "$d" ]]; then
    [[ -d "$d" && ! -L "$d" ]] || die "$d exists and is not a plain directory"
    plain_path "$d" || die "$d has a symlink component"
    [[ "$(stat -c %u -- "$d")" == "$OP_UID" ]] || die "$d is not owned by $OPERATOR"
  else
    run install -d -m 0700 -o "$OP_UID" -g "$OP_GID" -- "$d"
  fi
}

broker_answers() {  # true if something accepts connections on the broker socket
  local sock="$VAULT/channel/broker.sock"
  [[ -S "$sock" ]] || return 1
  command -v python3 >/dev/null || return 0  # cannot tell: assume running
  python3 - "$sock" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2)
try:
    s.connect(sys.argv[1])
except OSError:
    sys.exit(1)
finally:
    s.close()
PY
}

# ------------------------------------------------------------------- quota
cmd_quota() {
  require_root
  resolve_operator
  local bytes image_dir backing src opts
  bytes="$(size_bytes "$SIZE")"
  (( bytes >= MIN_BYTES && bytes <= MAX_BYTES )) || die "--size must be between 64M and 1024G"
  IMAGE="${IMAGE:-/var/lib/openconsensus-quota/$OPERATOR-state.img}"
  [[ "$IMAGE" == /* && "$IMAGE" == *.img ]] || die "--image must be an absolute path ending in .img"
  image_dir="$(dirname -- "$IMAGE")"
  case "$image_dir/" in
    "$OP_HOME"/*) die "--image must live outside the operator's home (root-owned)";;
  esac

  ensure_operator_dir "$VAULT"
  ensure_operator_dir "$STATE"

  # Already mounted?
  if src="$(findmnt -n -o SOURCE --mountpoint "$STATE" 2>/dev/null)" && [[ -n "$src" ]]; then
    backing="$(losetup -n -O BACK-FILE -- "$src" 2>/dev/null | sed 's/[[:space:]]*$//' || true)"
    [[ "$backing" == "$IMAGE" ]] || die "$STATE is already a mount of $src (backing: ${backing:-none}), not $IMAGE; refusing" 3
    echo "OK: $STATE is already mounted from $IMAGE"
    opts="$(findmnt -n -o OPTIONS --mountpoint "$STATE")"
    if ! [[ ",$opts," == *,nodev,* && ",$opts," == *,nosuid,* && ",$opts," == *,noexec,* ]]; then
      run mount -o remount,nodev,nosuid,noexec -- "$STATE"
    fi
    run chown "$OP_UID:$OP_GID" -- "$STATE"
    run chmod 0700 -- "$STATE"
    print_persistence
    return
  fi

  # Not mounted: the mountpoint must be empty unless migration was requested.
  local has_data=0 backup=""
  if [[ -d "$STATE" && -n "$(find "$STATE" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
    has_data=1
    [[ "$MIGRATE" == 1 ]] || die "$STATE already contains data. Stop the broker, back it up, then re-run with --migrate-existing (data is copied into the new filesystem; the old directory is kept as state.pre-quota-*)" 3
    if broker_answers; then
      die "the broker socket still answers; stop the broker (podman stop openconsensus-secure) before migrating" 3
    fi
  fi

  if [[ -e "$IMAGE" || -L "$IMAGE" ]]; then
    [[ -f "$IMAGE" && ! -L "$IMAGE" ]] || die "$IMAGE exists and is not a regular file"
    [[ "$(stat -c %u -- "$IMAGE")" == 0 ]] || die "$IMAGE must be owned by root"
    note "reusing existing image $IMAGE ($(stat -c %s -- "$IMAGE") bytes; not reformatted, not resized)"
    if command -v blkid >/dev/null; then
      [[ "$(blkid -p -o value -s TYPE -- "$IMAGE" 2>/dev/null || true)" == ext4 ]] || die "$IMAGE is not an ext4 image"
    fi
  else
    if [[ ! -d "$image_dir" ]]; then
      run install -d -m 0700 -o root -g root -- "$image_dir"
    fi
    # fallocate reserves the blocks now: the space is really set aside.
    run fallocate -l "$bytes" -- "$IMAGE"
    run chmod 0600 -- "$IMAGE"
    run mkfs.ext4 -q -F -m 0 -L oc-state -E "root_owner=$OP_UID:$OP_GID" -- "$IMAGE"
  fi

  if [[ "$has_data" == 1 ]]; then
    backup="$VAULT/state.pre-quota-$(date -u +%Y%m%dT%H%M%SZ)"
    run mv -- "$STATE" "$backup"
    run install -d -m 0700 -o "$OP_UID" -g "$OP_GID" -- "$STATE"
  fi
  run mount -o loop,nodev,nosuid,noexec -- "$IMAGE" "$STATE"
  run chown "$OP_UID:$OP_GID" -- "$STATE"
  run chmod 0700 -- "$STATE"
  if [[ -n "$backup" ]]; then
    run cp -a -- "$backup/." "$STATE/"
    note "previous contents kept in $backup (on the home filesystem). Delete it once the broker works: rm -r -- '$backup'"
  fi
  echo "OK: $STATE is a $SIZE ext4 filesystem (nodev,nosuid,noexec) owned by $OPERATOR"
  print_persistence
}

print_persistence() {
  local unit
  unit="$(systemd-escape -p --suffix=mount -- "$STATE" 2>/dev/null || echo "<systemd-escape -p --suffix=mount $STATE>")"
  cat <<EOF

-- Persistence (NOT installed; review, then choose ONE) --------------------
(a) /etc/fstab line:
$IMAGE $STATE ext4 loop,nodev,nosuid,noexec,nofail,x-systemd.before=user@$OP_UID.service 0 2

(b) systemd mount unit /etc/systemd/system/$unit :
[Unit]
Description=OpenConsensus broker state (fixed size) for $OPERATOR
Before=user@$OP_UID.service

[Mount]
What=$IMAGE
Where=$STATE
Type=ext4
Options=loop,nodev,nosuid,noexec

[Install]
WantedBy=multi-user.target

    then: systemctl daemon-reload && systemctl enable $unit
The broker refuses to start while the state directory is not a mount point
(OC_REQUIRE_STATE_MOUNT=1, the default), so a failed mount fails closed.
---------------------------------------------------------------------------
EOF
}

# ------------------------------------------------------------------ tunnel
render_dropin() {
  local nologin
  nologin="$(nologin_path)"
  cat <<EOF
# Managed by OpenConsensus deploy/host-setup.sh. Tunnel-only account: it may
# only forward a local Unix socket (ssh -N -L 127.0.0.1:PORT:/path/broker.sock).
# OpenSSH cannot restrict WHICH socket path is forwarded: filesystem
# permissions are the boundary, so keep $TUNNEL_USER out of every other group.
Match User $TUNNEL_USER
    PermitTTY no
    ForceCommand $nologin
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
EOF
}

sshd_bin() { command -v sshd 2>/dev/null || { [[ -x /usr/sbin/sshd ]] && echo /usr/sbin/sshd; } || die "sshd not found"; }

check_effective_sshd() {  # check_effective_sshd SSHD : compare `sshd -T` for the tunnel user
  local sshd="$1" eff key want got bad=0 nologin
  nologin="$(nologin_path)"
  eff="$("$sshd" -T -C "user=$TUNNEL_USER,host=localhost,addr=127.0.0.1" 2>/dev/null)" || { echo "FAIL: sshd -T -C failed"; return 1; }
  while read -r key want; do
    got="$(awk -v k="$key" 'tolower($1)==k {sub(/^[^ ]+ /,""); print; exit}' <<<"$eff")"
    if [[ "${got,,}" == "${want,,}" ]]; then
      echo "PASS: effective $key $got"
    else
      echo "FAIL: effective $key is '${got:-unset}', expected '$want'"; bad=1
    fi
  done <<EOF
permittty no
forcecommand $nologin
allowtcpforwarding no
allowstreamlocalforwarding local
x11forwarding no
allowagentforwarding no
permittunnel no
gatewayports no
EOF
  return "$bad"
}

cmd_tunnel() {
  require_root
  resolve_operator
  valid_name "$TUNNEL_USER" || die "invalid --tunnel-user"
  valid_name "$TUNNEL_GROUP" || die "invalid --tunnel-group"
  [[ "$TUNNEL_USER" != "$OPERATOR" ]] || die "the tunnel account must differ from the operator account"
  local nologin tgid thome
  nologin="$(nologin_path)"

  # Group
  if getent group "$TUNNEL_GROUP" >/dev/null; then
    echo "OK: group $TUNNEL_GROUP exists"
  else
    run groupadd --system -- "$TUNNEL_GROUP"
  fi
  tgid="$(getent group "$TUNNEL_GROUP" | cut -d: -f3 || true)"
  if [[ -n "$tgid" && "$tgid" == "$OP_GID" ]]; then die "the tunnel group must not be the operator's primary group"; fi

  # Account: existing accounts are checked, never silently changed.
  if getent passwd "$TUNNEL_USER" >/dev/null; then
    [[ "$(passwd_field "$TUNNEL_USER" 3)" != 0 ]] || die "$TUNNEL_USER is uid 0"
    [[ "$(passwd_field "$TUNNEL_USER" 4)" == "$tgid" ]] || die "$TUNNEL_USER exists with another primary group; fix it by hand or choose another name" 3
    case "$(passwd_field "$TUNNEL_USER" 7)" in
      */nologin|/bin/false|/usr/bin/false) ;;
      *) die "$TUNNEL_USER exists with a login shell; refusing" 3;;
    esac
    [[ "$(id -G -- "$TUNNEL_USER")" == "$tgid" ]] || die "$TUNNEL_USER belongs to other groups ($(id -nG -- "$TUNNEL_USER")); it must be in $TUNNEL_GROUP only" 3
    echo "OK: account $TUNNEL_USER exists (nologin, group $TUNNEL_GROUP only)"
  else
    run useradd --system --create-home --gid "$TUNNEL_GROUP" --shell "$nologin" -- "$TUNNEL_USER"
  fi
  # '*' = no password can ever match. Not '!' (locked): with UsePAM no, sshd
  # refuses even public-key logins for locked accounts.
  run usermod -p '*' -- "$TUNNEL_USER"

  # Operator joins the group (needed to chgrp the socket); traverse-only home.
  if id -nG -- "$OPERATOR" 2>/dev/null | tr ' ' '\n' | grep -qx -- "$TUNNEL_GROUP"; then
    echo "OK: $OPERATOR is already in $TUNNEL_GROUP"
  else
    run usermod -aG "$TUNNEL_GROUP" -- "$OPERATOR"
    note "$OPERATOR must log in again for the new group to apply"
  fi
  if command -v setfacl >/dev/null; then
    run setfacl -m "g:$TUNNEL_GROUP:--x" -- "$OP_HOME"
  else
    note "setfacl not found (install the 'acl' package): the tunnel group needs search (x) permission on $OP_HOME and nothing more. Do NOT chmod it world-readable."
  fi

  # ~tunnel/.ssh
  thome="$(passwd_field "$TUNNEL_USER" 6 2>/dev/null || true)"
  [[ -n "$thome" ]] || thome="/home/$TUNNEL_USER"  # dry-run before useradd
  run install -d -m 0700 -o "$TUNNEL_USER" -g "$TUNNEL_GROUP" -- "$thome/.ssh"
  local ak="$thome/.ssh/authorized_keys"
  if [[ -n "${PUBKEY:-}" ]]; then
    install_pubkey "$ak"
  elif [[ ! -e "$ak" ]]; then
    run install -m 0600 -o "$TUNNEL_USER" -g "$TUNNEL_GROUP" /dev/null "$ak"
    note "no --pubkey given: add one key per workstation to $ak as 'restrict,port-forwarding <public key>'"
  fi

  # sshd drop-in
  if [[ "$WRITE_DROPIN" == 1 ]]; then
    write_dropin
  else
    echo
    echo "-- sshd drop-in for $DROPIN_DIR/$DROPIN_NAME (NOT written; re-run with --write-sshd-dropin) --"
    render_dropin
    echo "---------------------------------------------------------------------------"
  fi
  echo "Done. sshd was NOT reloaded."
}

install_pubkey() {
  local ak="$1" key line
  [[ -f "$PUBKEY" && ! -L "$PUBKEY" ]] || die "--pubkey must be a regular file"
  [[ "$(grep -cv '^[[:space:]]*$' -- "$PUBKEY")" == 1 ]] || die "--pubkey must contain exactly one public key"
  key="$(grep -v '^[[:space:]]*$' -- "$PUBKEY")"
  [[ "$key" =~ ^(ssh-ed25519|sk-ssh-ed25519@openssh\.com|ecdsa-sha2-nistp(256|384|521)|sk-ecdsa-sha2-nistp256@openssh\.com|ssh-rsa)\ [A-Za-z0-9+/=]+(\ .*)?$ ]] \
    || die "--pubkey must be a single OpenSSH public key without options"
  if command -v ssh-keygen >/dev/null; then
    ssh-keygen -l -f "$PUBKEY" >/dev/null || die "ssh-keygen rejected --pubkey"
  fi
  line="restrict,port-forwarding $key"
  if [[ -f "$ak" ]] && grep -qF -- "$(cut -d' ' -f2 <<<"$key")" "$ak"; then
    echo "OK: key already in $ak"
    return
  fi
  local tmp
  tmp="$(mktemp)"
  { [[ -f "$ak" ]] && cat -- "$ak"; printf '%s\n' "$line"; } > "$tmp"
  run install -m 0600 -o "$TUNNEL_USER" -g "$TUNNEL_GROUP" -- "$tmp" "$ak"
  rm -f -- "$tmp"
}

write_dropin() {
  local target="$DROPIN_DIR/$DROPIN_NAME" tmp backup="" sshd main="${SSHD_MAIN_CONFIG:-/etc/ssh/sshd_config}"
  [[ -d "$DROPIN_DIR" ]] || die "$DROPIN_DIR does not exist"
  if [[ -f "$main" ]] && ! grep -Eq "^[[:space:]]*Include[[:space:]]+$DROPIN_DIR/\*\.conf" "$main"; then
    note "$main has no 'Include $DROPIN_DIR/*.conf' line: the drop-in will be ignored until you add it (before any Match block)"
  fi
  tmp="$(mktemp)"
  render_dropin > "$tmp"
  if [[ -f "$target" ]] && cmp -s -- "$tmp" "$target"; then
    echo "OK: $target is already up to date"
    rm -f -- "$tmp"
  else
    if [[ -e "$target" ]]; then
      backup="$target.bak-$(date -u +%Y%m%dT%H%M%SZ)"
      run cp -p -- "$target" "$backup"
    fi
    run install -m 0644 -o root -g root -- "$tmp" "$target"
    rm -f -- "$tmp"
  fi
  [[ "$DRY" == 0 ]] || return 0
  sshd="$(sshd_bin)"
  if ! run "$sshd" -t; then
    echo "FAIL: sshd -t rejected the configuration; restoring" >&2
    if [[ -n "$backup" ]]; then run mv -f -- "$backup" "$target"; else run rm -f -- "$target"; fi
    exit 1
  fi
  if ! check_effective_sshd "$sshd"; then
    echo "FAIL: effective settings for $TUNNEL_USER differ (another Match block or an earlier drop-in wins?). The file was left in place for review; sshd was NOT reloaded." >&2
    exit 1
  fi
  echo "sshd -t passed. Reload sshd yourself after review: systemctl reload ssh   (or: systemctl reload sshd)"
}

# -------------------------------------------------------------------- main
[[ $# -ge 1 ]] || usage
ACTION="$1"; shift
OPERATOR="" SIZE="1G" IMAGE="" HOME_OVERRIDE="" MIGRATE=0
TUNNEL_USER="oc-tunnel" TUNNEL_GROUP="oc-tunnel" PUBKEY="" WRITE_DROPIN=0
DROPIN_DIR="/etc/ssh/sshd_config.d"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --operator) OPERATOR="${2:?}"; shift 2;;
    --size) SIZE="${2:?}"; shift 2;;
    --image) IMAGE="${2:?}"; shift 2;;
    --home) HOME_OVERRIDE="${2:?}"; shift 2;;
    --migrate-existing) MIGRATE=1; shift;;
    --tunnel-user) TUNNEL_USER="${2:?}"; shift 2;;
    --tunnel-group) TUNNEL_GROUP="${2:?}"; shift 2;;
    --pubkey) PUBKEY="${2:?}"; shift 2;;
    --write-sshd-dropin) WRITE_DROPIN=1; shift;;
    --sshd-dropin-dir) DROPIN_DIR="${2:?}"; shift 2;;
    --dry-run) DRY=1; shift;;
    -h|--help) usage;;
    *) die "unknown option: $1" 2;;
  esac
done
case "$ACTION" in
  quota) cmd_quota;;
  tunnel) cmd_tunnel;;
  print-sshd) valid_name "$TUNNEL_USER" || die "invalid --tunnel-user"; render_dropin;;
  -h|--help|help) usage;;
  *) die "unknown action: $ACTION" 2;;
esac
