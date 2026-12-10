#!/usr/bin/env bash
# Event-driven companion to the calendar coordinator.
#
# Default mode reacts to local dotfile changes; --remote mode reacts to a wake
# from the Pi or VPS watchers. Either way a run only happens when the relevant
# host set differs from the last published baseline, so spurious triggers are
# cheap no-ops. An active coordinator run is waited out, the drift check is
# repeated after the wait, and rounds repeat until state converges. Remote-only
# drift is also reconciled by the calendar runs.
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/sync-dotfiles-coordinator.sh"

settle_seconds=5
lock_wait_seconds=180
max_rounds=5

# Drift checks return 0 when a run is needed and 1 when the host set already
# matches the published baseline.
local_drift() {
  local work paths
  if [[ ! -d $baseline_root || ! -f $baseline_manifest ]]; then
    return 0
  fi
  work="$(mktemp -d "$state_root/watch.XXXXXX")"
  paths="$work/paths"
  if ! collect_paths "$paths" "$baseline_root" "$mac_root" >/dev/null 2>&1; then
    find "$work" -delete
    return 0
  fi
  build_hash_manifest "$baseline_root" "$work/baseline.tsv" "$paths"
  build_hash_manifest "$mac_root" "$work/mac.tsv" "$paths"
  if cmp -s "$work/baseline.tsv" "$work/mac.tsv"; then
    find "$work" -delete
    return 1
  fi
  find "$work" -delete
  return 0
}

remote_drift() {
  local work reachable=1
  if [[ ! -d $baseline_root || ! -f $baseline_manifest ]]; then
    return 0
  fi
  work="$(mktemp -d "$state_root/watch.XXXXXX")"
  ssh -T -o BatchMode=yes -o ConnectTimeout=5 -p "$pi_port" "$pi_target" true 2>/dev/null || reachable=0
  ssh -T -o BatchMode=yes -o ConnectTimeout=5 -p "$vps_port" "$vps_target" true 2>/dev/null || reachable=0
  if ((reachable == 0)); then
    log "watch: a remote host is unreachable; deferring to the calendar run"
    find "$work" -delete
    return 1
  fi
  snapshot_remote "$pi_target" "$pi_port" "$pi_root" "$work/pi"
  snapshot_remote "$vps_target" "$vps_port" "$vps_root" "$work/vps"
  collect_paths "$work/paths" "$baseline_root" "$work/pi" "$work/vps" >/dev/null 2>&1 || true
  build_hash_manifest "$baseline_root" "$work/baseline.tsv" "$work/paths"
  build_hash_manifest "$work/pi" "$work/pi.tsv" "$work/paths"
  build_hash_manifest "$work/vps" "$work/vps.tsv" "$work/paths"
  local rc=1
  cmp -s "$work/baseline.tsv" "$work/pi.tsv" || rc=0
  cmp -s "$work/baseline.tsv" "$work/vps.tsv" || rc=0
  find "$work" -delete
  return "$rc"
}

drift_check() {
  case "$1" in
    remote) remote_drift ;;
    *) local_drift ;;
  esac
}

wait_for_lock() {
  local waited=0
  while [[ -d $lock_path.d ]]; do
    sleep 2
    waited=$((waited + 2))
    if ((waited >= lock_wait_seconds)); then
      log "watch: coordinator still active after ${waited}s; deferring to the next run"
      return 1
    fi
  done
  return 0
}

main() {
  local mode=local round=0
  case "${1:-}" in
    --remote) mode=remote ;;
    '') ;;
    *) printf 'usage: %s [--remote]\n' "$0" >&2; return 2 ;;
  esac
  sleep "$settle_seconds"
  while drift_check "$mode"; do
    if ((round >= max_rounds)); then
      log "watch: ${round} rounds without convergence; deferring to the calendar run"
      return 1
    fi
    wait_for_lock || return 0
    if ! drift_check "$mode"; then
      log "watch: converged while waiting for the active run; nothing to do"
      return 0
    fi
    round=$((round + 1))
    log "watch: ${mode} drift detected; running generation (round ${round})"
    if ! "$SCRIPT_DIR/sync-dotfiles.sh"; then
      log "watch: coordinator reported a non-success result; leaving reconciliation to the next run"
      return 1
    fi
  done
  log "watch: ${mode} state matches the published baseline; nothing to do"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
