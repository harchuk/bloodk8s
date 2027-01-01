#!/usr/bin/env bash
# Local administrator bearer file provisioning; never log its contents.
set -euo pipefail
umask 077
state="${BLOODK8S_STATE_DIR:-/var/lib/bloodk8s/control-plane}"
die() { echo "$*" >&2; exit 1; }
[[ ! -L "$state" ]] || die "Refusing symlink state directory"
if [[ "${1:-}" == init ]]; then mkdir -p -- "$state"; fi
[[ -d "$state" && ! -L "$state" ]] || die "Missing or invalid state directory"
[[ "$(stat -c '%u:%a' -- "$state")" == "$EUID:700" ]] || die "State directory must be owned by the control-plane user and mode 0700"
if [[ "${1:-}" == rotate ]]; then
    [[ $# == 1 ]] || die "Usage: $0 init|read|rotate"
    root="$(cd "$(dirname "$0")/.." && pwd)"
    exec python3 "$root/scripts/auth-admin-rotate.py" --state-dir "$state"
fi
file="$state/auth.token"
if [[ "${1:-}" == init && ! -e "$file" && ! -L "$file" ]]; then
    for marker in ha-auth.shared ha-auth.pending ha.role; do
        [[ ! -e "$state/$marker" && ! -L "$state/$marker" ]] || die "Frozen HA API credential missing; restore exact operator policy"
    done
    tmp="$(mktemp -- "$state/.auth-token.XXXXXX")"
    trap 'rm -f -- "$tmp"' EXIT
    token="$(od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]')"
    [[ "$token" =~ ^[0-9a-f]{64}$ ]] || die "Cannot generate administrator credential"
    printf '%s\n' "$token" >"$tmp"
    # Atomic no-clobber install. A concurrent initializer may win.
    ln -T -- "$tmp" "$file" || [[ -e "$file" && ! -L "$file" ]]
    rm -f -- "$tmp"
    trap - EXIT
fi
[[ -f "$file" && ! -L "$file" ]] || die "Missing or invalid administrator credential"
[[ "$(stat -c '%u:%a:%s' -- "$file")" == "$EUID:600:65" ]] || die "Credential must be owned by the control-plane user, mode 0600, and 64 hex characters plus LF"
token="$(cat -- "$file")"
[[ "$token" =~ ^[0-9a-f]{64}$ ]] || die "Invalid administrator credential format"
case "${1:-}" in
    init) ;;
    read) printf '%s\n' "$token" ;;
    *) die "Usage: $0 init|read|rotate" ;;
esac
