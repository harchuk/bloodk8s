#!/usr/bin/env bash
# Persistent fresh-runtime activation. Never downgrade or migrate legacy
# sandboxes implicitly. The dedicated runtime owner must stop all workloads.
set -euo pipefail
home=/var/lib/bloodk8s/network
marker="$home/guarded-v1"
validate() {
  [[ -f "$marker" && ! -L "$marker" &&
     $(stat -c '%u:%a:%h' "$marker") == 0:600:1 &&
     $(cat "$marker") == bloodk8s-guarded-v1 ]] || {
    echo "Invalid guarded runtime marker; refuse downgrade" >&2; exit 1;
  }
}
case "${1:-check}" in
  check)
    if [[ -e "$marker" || -L "$marker" ]]; then validate; echo guarded; else echo legacy; fi
    ;;
  enable)
    [[ $EUID -eq 0 ]] || { echo 'Guarded activation requires root' >&2; exit 1; }
    if [[ -e "$marker" || -L "$marker" ]]; then validate; exit; fi
    [[ ${BLOODK8S_GUARDED_RUNTIME:-} == 1 ]] || { echo 'Explicit fresh guarded runtime activation required' >&2; exit 1; }
    # Even a stopped legacy containerd can have surviving workload/shim state.
    # Require a fresh dedicated runtime instead of assuming socket absence
    # proves there are no old unguarded sandboxes.
    for path in /var/lib/bloodk8s/containerd /run/bloodk8s/containerd-state; do
      if [[ -d "$path" ]]; then
        entry=$(find "$path" -mindepth 1 -print -quit)
        if [[ -n "$entry" ]]; then
          echo "Existing runtime state at $path; guarded activation requires a fresh dedicated runtime" >&2; exit 1
        fi
      elif [[ -e "$path" || -L "$path" ]]; then
        echo "Unexpected runtime state path $path" >&2; exit 1
      fi
    done
    [[ ! -e /run/bloodk8s/containerd.sock && ! -L /run/bloodk8s/containerd.sock ]] || {
      echo 'Existing dedicated containerd socket; stop and migrate explicitly' >&2; exit 1;
    }
    install -d -m 0700 "$home"
    (umask 077; set -o noclobber; printf 'bloodk8s-guarded-v1\n' > "$marker")
    validate
    ;;
  *) echo 'Usage: guarded-mode.sh [check|enable]' >&2; exit 2;;
esac
