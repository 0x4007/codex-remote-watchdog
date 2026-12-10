#!/usr/bin/env bash
set -Eeuo pipefail

# Guarded receiver for a coordinator-resolved generation. It never chooses a
# winner and never compares mtimes: the Mac coordinator has already resolved
# the aggregate. The receiver only accepts a fresh generation when every
# destination precondition still matches, then validates and promotes the
# exact payload with rollback available.

readonly requested_mode=${1:-}
readonly requested_target=${2:-pi}
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  if [[ $# -eq 0 ]]; then
    printf '%s\n' 'sync-dotfiles: coordinator-owned receiver; no payload supplied, exiting' >&2
    exit 0
  fi
  [[ $requested_mode == '--resolved' && ( $requested_target == 'mac' || $requested_target == 'pi' || $requested_target == 'vps' ) ]] || {
    printf '%s\n' 'usage: sync-dotfiles-resolved --resolved <mac|pi|vps>' >&2
    exit 64
  }
fi

if [[ $requested_target == 'mac' ]]; then
  readonly destination_root='/Users/nv'
  readonly state_root='/Users/nv/.local/state/sync-dotfiles/aggregate'
  readonly backup_root="$state_root/backups"
  readonly shell_user='nv'
  readonly retired_paths=( '.bash_profile' '.bash_login' '.bashrc.local' '.bash.d' )
elif [[ $requested_target == 'pi' ]]; then
  readonly destination_root='/home/pi'
  readonly state_root='/home/pi/ops/state/sync-dotfiles/aggregate'
  readonly backup_root='/home/pi/ops/backups/sync-dotfiles/aggregate'
  readonly shell_user='pi'
  readonly retired_paths=( '.bash_profile' '.bash_login' '.bashrc.local' '.bash.d' )
else
  readonly destination_root="${HOME:?HOME is required}"
  readonly state_root="$destination_root/.local/state/sync-dotfiles/aggregate"
  readonly backup_root="$state_root/backups"
  readonly shell_user='codex'
  readonly retired_paths=( '.bash_profile' '.bash_login' '.bashrc.local' '.bash.d' )
fi

readonly lock_path="$state_root/lock"
readonly generation_path="$state_root/last-generation"
readonly log_path="$state_root/sync.log"
readonly managed_files=( '.profile' '.bashrc' '.bash/.functions' '.bash/.keys' '.codex/AGENTS.md' )

work_directory=''
backup_directory=''
promotion_started=0
lock_directory=''
VALIDATION_CODE=''
VALIDATION_DETAIL=''

log() {
  local line
  line="$(date -u '+%Y-%m-%dT%H:%M:%SZ') sync-dotfiles-resolved[$requested_target]: $*"
  printf '%s\n' "$line"
  printf '%s\n' "$line" >> "$log_path" 2>/dev/null || true
}

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -- "$1" | awk '{print $1}'
  else
    shasum -a 256 -- "$1" | awk '{print $1}'
  fi
}

path_hash() {
  local relative=$1 file="$destination_root/$1"
  if [[ ! -e $file && ! -L $file ]]; then
    printf '%s\n' '-'
  elif [[ -L $file || ! -f $file ]]; then
    printf '%s\n' '!INVALID!'
  else
    hash_file "$file"
  fi
}

safe_relative() {
  local relative=$1
  [[ -n $relative && $relative != /* && $relative != *$'\t'* && $relative != *$'\n'* ]] || return 1
  [[ /$relative/ != */../* && /$relative/ != */./* && $relative != *//* ]] || return 1
  [[ $relative != '.' && $relative != '..' && $relative != ../* && $relative != */../* && $relative != */.. ]] || return 1
  case "$relative" in
    .profile|.bashrc|.bash/.functions|.bash/.keys|.codex/AGENTS.md|.codex/agents/*) return 0 ;;
    *) return 1 ;;
  esac
}

validate_tree_shape() {
  local root=$1 relative file
  for relative in .bash .codex .codex/agents; do
    if [[ -L "$root/$relative" ]]; then
      VALIDATION_CODE='STARTUP_INVALID'
      VALIDATION_DETAIL="allowlist directory is a symlink: $relative"
      return 1
    fi
  done
  if find "$root/.codex/agents" -type l -print -quit 2>/dev/null | grep -q .; then
    VALIDATION_CODE='STARTUP_INVALID'
    VALIDATION_DETAIL='payload contains an unsafe symlink'
    return 1
  fi
  for relative in '.profile' '.bashrc' '.bash/.functions' '.bash/.keys'; do
    file="$root/$relative"
    if [[ ! -f $file || -L $file || ! -r $file ]]; then
      VALIDATION_CODE='STARTUP_INVALID'
      VALIDATION_DETAIL="missing or unsafe required file: $relative"
      return 1
    fi
  done
  if [[ ! -d "$root/.codex/agents" || -L "$root/.codex/agents" ]]; then
    VALIDATION_CODE='STARTUP_INVALID'
    VALIDATION_DETAIL='missing or unsafe required directory: .codex/agents'
    return 1
  fi
  if [[ $requested_target != 'mac' ]]; then
    for relative in "${retired_paths[@]}"; do
      if [[ -e "$root/$relative" || -L "$root/$relative" ]]; then
        VALIDATION_CODE='SOURCE_CYCLE'
        VALIDATION_DETAIL="retired startup path is present: $relative"
        return 1
      fi
    done
  fi
  if grep -Fq '.bashrc.local' "$root/.profile" "$root/.bashrc" "$root/.bash/.functions" "$root/.bash/.keys"; then
    VALIDATION_CODE='SOURCE_CYCLE'
    VALIDATION_DETAIL='startup file references .bashrc.local'
    return 1
  fi
  if grep -Eq '^[[:space:]]*git[[:space:]]*\(\)[[:space:]]*\{' "$root/.bash/.functions"; then
    VALIDATION_CODE='STARTUP_INVALID'
    VALIDATION_DETAIL='git() declaration collides with the destination shell alias'
    return 1
  fi
  relative='.codex/AGENTS.md'
  file="$root/$relative"
  if [[ ! -f $file || -L $file || ! -r $file ]]; then
    VALIDATION_CODE='STARTUP_INVALID'
    VALIDATION_DETAIL="missing or unsafe required file: $relative"
    return 1
  fi
  if [[ ! -d "$root/.codex/agents" || -L "$root/.codex/agents" ]]; then
    VALIDATION_CODE='STARTUP_INVALID'
    VALIDATION_DETAIL='missing or unsafe required directory: .codex/agents'
    return 1
  fi
  for relative in '.profile' '.bashrc' '.bash/.functions' '.bash/.keys'; do
    /bin/bash -n "$root/$relative" >/dev/null 2>&1 || {
      VALIDATION_CODE='STARTUP_INVALID'
      VALIDATION_DETAIL="shell syntax rejected: $relative"
      return 1
    }
  done
  # Inspect syntax only: sync must never execute the files it copies.
  return 0
}

# Compatibility test helper used by the Pi startup regression scripts. This
# validates only the shell startup chain; it does not pull, resolve, or
# promote any payload.
validate_startup_root() {
  local root=$1 relative
  VALIDATION_CODE=''
  VALIDATION_DETAIL=''
  for relative in '.profile' '.bashrc' '.bash/.functions' '.bash/.keys'; do
    if [[ ! -f "$root/$relative" || -L "$root/$relative" || ! -r "$root/$relative" ]]; then
      VALIDATION_CODE='STARTUP_INVALID'
      VALIDATION_DETAIL="missing required startup file: $relative"
      return 1
    fi
  done
  if [[ $requested_target != 'mac' ]]; then
    for relative in '.bash_profile' '.bash_login' '.bashrc.local' '.bash.d'; do
      if [[ -e "$root/$relative" || -L "$root/$relative" ]]; then
        VALIDATION_CODE='SOURCE_CYCLE'
        VALIDATION_DETAIL="retired startup path is present: $relative"
        return 1
      fi
    done
  fi
  if grep -Fq '.bashrc.local' "$root/.profile" "$root/.bashrc" "$root/.bash/.functions" "$root/.bash/.keys"; then
    VALIDATION_CODE='SOURCE_CYCLE'
    VALIDATION_DETAIL='startup file references .bashrc.local'
    return 1
  fi
  if grep -Eq '^[[:space:]]*git[[:space:]]*\(\)[[:space:]]*\{' "$root/.bash/.functions"; then
    VALIDATION_CODE='STARTUP_INVALID'
    VALIDATION_DETAIL='git() declaration collides with the safepi alias'
    return 1
  fi
  for relative in '.profile' '.bashrc' '.bash/.functions' '.bash/.keys'; do
    if ! /bin/bash -n "$root/$relative" >/dev/null 2>&1; then
      VALIDATION_CODE='STARTUP_INVALID'
      VALIDATION_DETAIL="shell syntax rejected: $relative"
      return 1
    fi
  done
  # Inspect syntax only: sync must never execute the files it copies.
  return 0
}

cleanup() {
  [[ -n ${work_directory:-} && -d $work_directory ]] && rm -rf "$work_directory"
  [[ -n ${lock_directory:-} && -d $lock_directory ]] && rmdir "$lock_directory" 2>/dev/null || true
  rm -f "$destination_root/.profile.sync-new" "$destination_root/.bashrc.sync-new" \
    "$destination_root/.bash/.functions.sync-new" "$destination_root/.bash/.keys.sync-new" \
    "$destination_root/.codex/AGENTS.md.sync-new"
  rm -rf "$destination_root/.codex/agents.sync-new" "$destination_root/.codex/agents.sync-old"
}

restore_backup() {
  local relative
  [[ -n $backup_directory && -d $backup_directory ]] || return 1
  for relative in "${managed_files[@]}"; do rm -f "$destination_root/${relative:?}"; done
  rm -rf "$destination_root/.codex/agents"
  if [[ $requested_target != 'mac' ]]; then
    for relative in "${retired_paths[@]}"; do
      rm -rf "$destination_root/${relative:?}"
    done
  fi
  for relative in "${managed_files[@]}" '.codex/agents' "${retired_paths[@]}"; do
    if [[ -e "$backup_directory/$relative" || -L "$backup_directory/$relative" ]]; then
      mkdir -p "$(dirname "$destination_root/$relative")"
      cp -a "$backup_directory/$relative" "$destination_root/$relative"
    fi
  done
}

backup_current() {
  local relative
  backup_directory="$backup_root/$generation"
  mkdir -p "$backup_directory"
  chmod 700 "$backup_root" "$backup_directory"
  for relative in "${managed_files[@]}" '.codex/agents' "${retired_paths[@]}"; do
    if [[ -e "$destination_root/$relative" || -L "$destination_root/$relative" ]]; then
      mkdir -p "$(dirname "$backup_directory/$relative")"
      cp -a "$destination_root/$relative" "$backup_directory/$relative"
    fi
  done
}

read_manifest() {
  local manifest=$1 path hash kind
  while IFS=$'\t' read -r kind hash _mtime _mode path; do
    [[ -n $path ]] || continue
    safe_relative "$path" || return 1
    [[ $kind == 'f' || $kind == 'a' ]] || return 1
    [[ $hash =~ ^[0-9a-f-]{1,64}$ ]] || return 1
  done < "$manifest"
  for path in "${managed_files[@]}"; do
    awk -F '\t' -v expected_path="$path" '$5 == expected_path {found=1} END {exit found ? 0 : 1}' "$manifest" || return 1
  done
}

verify_payload_tree() {
  local root=$1 manifest=$2 path expected actual file kind
  read_manifest "$manifest" || return 1
  while IFS=$'\t' read -r kind expected _mtime _mode path; do
    file="$root/$path"
    if [[ $expected == '-' ]]; then
      [[ ! -e $file && ! -L $file ]] || return 1
    else
      [[ -f $file && ! -L $file ]] || return 1
      actual=$(hash_file "$file")
      [[ $actual == "$expected" ]] || return 1
    fi
  done < "$manifest"
  while IFS= read -r -d '' file; do
    path=${file#"$root/"}
    [[ $path == .sync-dotfiles/* ]] && continue
    safe_relative "$path" || return 1
    awk -F '\t' -v expected_path="$path" '$5 == expected_path {found=1} END {exit found ? 0 : 1}' "$manifest" || return 1
  done < <(find "$root" -type f -print0)
  return 0
}

verify_preconditions() {
  local preconditions=$1 expected path current
  while IFS=$'\t' read -r expected path; do
    safe_relative "$path" || return 1
    current=$(path_hash "$path")
    if [[ $current != "$expected" ]]; then
      log "rejected: precondition changed for $path (expected=$expected current=$current)" >&2
      return 1
    fi
  done < "$preconditions"
}

publish_exact() {
  local root=$1 relative source candidate
  mkdir -p "$destination_root/.bash" "$destination_root/.codex"
  for relative in "${managed_files[@]}"; do
    source="$root/$relative"
    candidate="$destination_root/$relative.sync-new"
    rm -f "$candidate"
    if [[ -f $source ]]; then
      mkdir -p "$(dirname "$candidate")"
      cp -p "$source" "$candidate"
      [[ $relative != '.bash/.keys' ]] || chmod 600 "$candidate"
    fi
  done
  rm -rf "$destination_root/.codex/agents.sync-new" "$destination_root/.codex/agents.sync-old"
  mkdir -p "$destination_root/.codex/agents.sync-new"
  cp -a "$root/.codex/agents/." "$destination_root/.codex/agents.sync-new/"

  promotion_started=1
  for relative in "${managed_files[@]}"; do
    if [[ -e "$destination_root/$relative.sync-new" ]]; then
      mv "$destination_root/$relative.sync-new" "$destination_root/$relative"
    else
      rm -f "$destination_root/$relative"
    fi
  done
  if [[ -e "$destination_root/.codex/agents" || -L "$destination_root/.codex/agents" ]]; then
    mv "$destination_root/.codex/agents" "$destination_root/.codex/agents.sync-old"
  fi
  mv "$destination_root/.codex/agents.sync-new" "$destination_root/.codex/agents"
  rm -rf "$destination_root/.codex/agents.sync-old"
  if [[ $requested_target != 'mac' ]]; then
    for relative in "${retired_paths[@]}"; do rm -rf "$destination_root/${relative:?}"; done
  fi
  chmod 600 "$destination_root/.bash/.keys"
}

main() {
  local archive manifest generation target stage_root
  mkdir -p "$state_root" "$backup_root"
  chmod 700 "$state_root" "$backup_root"
  : >> "$log_path"
  chmod 600 "$log_path"
  if command -v flock >/dev/null 2>&1; then
    exec 9> "$lock_path"
    if ! flock -n 9; then
      log 'another resolved receiver holds the lock; sync will not restart applications'
      return 0
    fi
  else
    lock_directory="$state_root/receiver.lock.d"
    if ! mkdir "$lock_directory" 2>/dev/null; then
      log 'another resolved receiver is already running; exiting'
      return 0
    fi
  fi
  work_directory=$(mktemp -d "$state_root/work.XXXXXX")
  chmod 700 "$work_directory"
  archive="$work_directory/payload.tar"
  cat > "$archive"
  while IFS= read -r entry; do
    [[ $entry != /* && $entry != *$'..'* ]] || { log "rejected: unsafe archive entry" >&2; return 1; }
    entry=${entry%/}
    case "$entry" in
      .bash|.codex|.codex/agents|.sync-dotfiles|.sync-dotfiles/schema|.sync-dotfiles/generation|.sync-dotfiles/target|.sync-dotfiles/manifest.tsv|.sync-dotfiles/precondition.tsv) ;;
      *) safe_relative "$entry" || { log "rejected: archive path is outside dotfile allowlist: $entry" >&2; return 1; } ;;
    esac
  done < <(tar -tf "$archive")
  if tar -tvf "$archive" | awk 'substr($0,1,1) != "-" && substr($0,1,1) != "d" {bad=1} END {exit bad ? 0 : 1}'; then
    log 'rejected: archive contains a link or special file' >&2
    return 1
  fi
  stage_root="$work_directory/root"
  mkdir -p "$stage_root"
  if tar --no-same-owner -xpf "$archive" -C "$stage_root" 2>/dev/null; then
    :
  else
    tar -xpf "$archive" -C "$stage_root"
  fi
  [[ -f "$stage_root/.sync-dotfiles/schema" && $(<"$stage_root/.sync-dotfiles/schema") == 1 ]] || { log 'rejected: unsupported payload schema' >&2; return 1; }
  generation=$(<"$stage_root/.sync-dotfiles/generation")
  target=$(<"$stage_root/.sync-dotfiles/target")
  [[ $target == "$requested_target" && $generation =~ ^[0-9]{8}T[0-9]{6}Z-[0-9]+$ ]] || { log 'rejected: invalid target or generation' >&2; return 1; }
  if [[ -f $generation_path ]]; then
    local last_generation
    last_generation=$(<"$generation_path")
    if [[ "$generation" < "$last_generation" || "$generation" == "$last_generation" ]]; then
      log "rejected: stale generation $generation (last=$last_generation)" >&2
      return 1
    fi
  fi
  manifest="$stage_root/.sync-dotfiles/manifest.tsv"
  verify_payload_tree "$stage_root" "$manifest" || { log 'rejected: payload manifest/content mismatch' >&2; return 1; }
  for entry in .bash .codex .codex/agents; do
    [[ ! -L "$destination_root/$entry" ]] || { log "rejected: allowlist directory is a symlink: $entry" >&2; return 1; }
  done
  verify_preconditions "$stage_root/.sync-dotfiles/precondition.tsv" || return 1
  validate_tree_shape "$stage_root" || { log "rejected: candidate validation $VALIDATION_CODE: $VALIDATION_DETAIL" >&2; return 1; }
  backup_current
  if ! publish_exact "$stage_root"; then
    restore_backup || true
    log 'rejected: promotion failed and previous files were restored' >&2
    return 1
  fi
  if ! validate_tree_shape "$destination_root"; then
    restore_backup || true
    log "rejected: post-promotion validation $VALIDATION_CODE: $VALIDATION_DETAIL" >&2
    return 1
  fi
  : "$promotion_started" # retained for the ERR rollback trap
  printf '%s\n' "$generation" > "$generation_path"
  chmod 600 "$generation_path"
  log "accepted generation $generation"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  trap cleanup EXIT
  trap 'if ((promotion_started == 1)); then restore_backup || true; fi' ERR
  main
fi
