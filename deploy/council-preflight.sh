#!/usr/bin/env bash
# Read-only snapshot; run as the dedicated broker operator, on the target host.
# Never dump registry rows, systemd environment, container network details or secrets.
set -u
export LC_ALL=C
blocked=0
check() {
    local name="$1" status="$2"
    if [[ "$status" -eq 0 ]]; then
        printf '%s: pass\n' "$name"
    else
        printf '%s: not_verified\n' "$name"
        blocked=1
    fi
}
vault="${HOME}/.openconsensus-vault"
rootless_v2() {
    [[ "$(podman info --format '{{.Host.Security.Rootless}} {{.Host.CgroupsVersion}}')" == 'true v2' ]]
}
private_container() {
    local ports
    [[ "$(podman inspect --format '{{.State.Status}} {{.HostConfig.NetworkMode}}' openconsensus-secure)" == 'running none' ]] &&
    ports="$(podman port openconsensus-secure)" || return 1
    [[ -z "$ports" ]]
}
mount_check() {
    local options
    options="$(findmnt -n -o OPTIONS --mountpoint "$vault/state")" || return 1
    [[ ",$options," == *,nodev,* && ",$options," == *,nosuid,* && ",$options," == *,noexec,* ]]
}
private_state() {
    [[ -d "$vault/state" && ! -L "$vault/state" &&
        "$(stat -c '%u:%a' "$vault/state")" == "$(id -u):700" ]]
}
printf 'read_only: true\n'
printf 'checked_utc: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
test "$(id -u)" -ne 0
check non_root "$?"
rootless_v2 >/dev/null 2>&1
check rootless_podman_cgroups_v2 "$?"
private_container >/dev/null 2>&1
check broker_running_networkless_no_ports "$?"
test -S "$vault/channel/broker.sock"
check socket_present "$?"
private_state >/dev/null 2>&1
check private_state_permissions "$?"
mount_check >/dev/null 2>&1
check state_mount_restricted "$?"
printf 'worker_clients_restart_backup_and_full_isolation: not_checked\n'
printf 'deployment_authorized: false\n'
exit "$blocked"
