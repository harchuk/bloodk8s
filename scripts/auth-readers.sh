#!/usr/bin/env bash
# Local operator-managed principals. No API writes or credential logging.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
state="${BLOODK8S_STATE_DIR:-/var/lib/bloodk8s/control-plane}"
die() { echo "$*" >&2; exit 1; }
usage() { die "Usage: $0 check | add NAME NAMESPACE [TTL_SECONDS] | add-rbac NAME [TTL_SECONDS] | add-metrics NAME [TTL_SECONDS] | add-leader NAME [TTL_SECONDS] | rotate NAME [TTL_SECONDS] | remove NAME | status NAME | read NAME | metrics-token NAME | leader-token NAME"; }
label() { [[ "$1" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; }
expiry_valid() { [[ "$1" =~ ^[1-9][0-9]{0,9}$ ]] && (( $1 <= 4102444800 )); }
wall() {
    local now
    now="$(date +%s)" || die "Cannot read wall clock"
    [[ "$now" =~ ^[1-9][0-9]{0,9}$ ]] || die "Invalid wall clock"
    printf '%s\n' "$now"
}
deadline() {
    local now ttl="$1" value
    [[ "$ttl" =~ ^[1-9][0-9]{0,7}$ ]] && (( ttl <= 31536000 )) || die "TTL must be 1–31536000 seconds"
    now="$(wall)" || return 1
    value=$((now+ttl))
    expiry_valid "$value" || die "Expiry outside supported interval"
    printf '%s\n' "$value"
}
active() {
    local expiry="$1" now
    [[ "$expiry" == 0 ]] && return 0
    now="$(wall)" || return 1
    (( now < expiry ))
}
# Validate private state before opening the stable lock, then reread admin
# while locked so offline administrator rotation cannot race this table.
bash "$root/scripts/auth-token.sh" read >/dev/null
file="$state/auth.readers"
lock="$state/auth-readers.lock"
if [[ -e "$lock" || -L "$lock" ]]; then
    [[ -f "$lock" && ! -L "$lock" ]] || die "Invalid policy lock file"
fi
exec 8>>"$lock"
[[ "$(stat -c '%u:%a:%h' -- "$lock")" == "$EUID:600:1" ]] || die "Invalid policy lock ownership or mode"
flock -x 8
admin="$(bash "$root/scripts/auth-token.sh" read)"
declare -A grants=() tokens=() namespaces=() expires=()
declare -a ordered=()
if [[ -e "$file" || -L "$file" ]]; then
    [[ -f "$file" && ! -L "$file" ]] || die "Invalid reader policy file"
    [[ "$(stat -c '%u:%a:%h' -- "$file")" == "$EUID:600:1" ]] || die "Reader policy must be caller-owned mode 0600 and not linked"
    [[ "$(stat -c '%s' -- "$file")" -le 13200 ]] || die "Reader policy exceeds maximum size"
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ ^([a-z0-9-]+)\ ([a-z0-9-]+)\ ([a-f0-9]{64})(\ ([1-9][0-9]{0,9}))?$ ]] || die "Malformed reader policy"
        name="${BASH_REMATCH[1]}" ns="${BASH_REMATCH[2]}" token="${BASH_REMATCH[3]}" expiry="${BASH_REMATCH[5]:-0}"
        label "$name" && { label "$ns" || [[ "$ns" == - || "$ns" == -- || "$ns" == --- ]]; } || die "Invalid reader policy names"
        [[ "$expiry" == 0 ]] || expiry_valid "$expiry" || die "Invalid reader expiry"
        [[ "$name" != local && "$token" != "$admin" && ! -v grants[$name] && ! -v tokens[$token] && "${#ordered[@]}" -lt 64 ]] || die "Duplicate or reserved reader policy"
        grants[$name]="$token"; tokens[$token]=1; namespaces[$name]="$ns"; expires[$name]="$expiry"; ordered+=("$name")
    done <"$file"
fi
new_token() {
    local token
    token="$(od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]')"
    [[ "$token" =~ ^[0-9a-f]{64}$ && "$token" != "$admin" && ! -v tokens[$token] ]] || die "Cannot generate unique credential"
    printf '%s\n' "$token"
}
save() {
    local tmp n
    tmp="$(mktemp -- "$state/.auth-readers.XXXXXX")"
    trap 'rm -f -- "$tmp"' EXIT
    for n in "${ordered[@]}"; do
        [[ -v grants[$n] ]] || continue
        if [[ "${expires[$n]}" == 0 ]]; then
            printf '%s %s %s\n' "$n" "${namespaces[$n]}" "${grants[$n]}" >>"$tmp"
        else
            printf '%s %s %s %s\n' "$n" "${namespaces[$n]}" "${grants[$n]}" "${expires[$n]}" >>"$tmp"
        fi
    done
    # No token in argv, environment or logs. Flush the complete private table,
    # atomically publish it, then fsync the containing directory. A failure
    # after rename can have committed; check authoritative policy before retry.
    python3 - "$tmp" "$file" <<'PY'
import os,stat,sys
source,dest=sys.argv[1:]
try:
    fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1:
            raise OSError("unsafe policy staging file")
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(source,dest)
    parent=os.open(os.path.dirname(dest),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try: os.fsync(parent)
    finally: os.close(parent)
except OSError:
    sys.exit("Policy publication failed; inspect authoritative credential state before retry")
PY
    trap - EXIT
}
known() { label "$1" && [[ -v grants[$1] ]]; }
# Initial HA policy is provisioned before either candidate starts. Do
# not rotate/revoke one replica independently while a peer could take over.
case "${1:-}" in
    add|add-rbac|add-metrics|add-leader|rotate|remove)
        for marker in ha-auth.shared ha-auth.pending ha.role; do
            [[ ! -e "$state/$marker" && ! -L "$state/$marker" ]] || die "Frozen HA API policy; unilateral mutation refused"
        done
        ;;
esac
case "${1:-}" in
    check) [[ $# == 1 ]] || usage ;;
    add|add-rbac|add-metrics|add-leader)
        ttl="" expiry=0
        if [[ "$1" == add ]]; then
            [[ $# == 3 || $# == 4 ]] || usage
            label "$3" || die "Namespace must be a DNS label"
            scope="$3"; ttl="${4:-}"
            [[ $# == 3 || -n "$ttl" ]] || usage
        else
            [[ $# == 2 || $# == 3 ]] || usage
            scope=-
            if [[ "$1" == add-metrics ]]; then scope=--; fi
            if [[ "$1" == add-leader ]]; then scope=---; fi
            ttl="${3:-}"
            [[ $# == 2 || -n "$ttl" ]] || usage
        fi
        label "$2" || die "Name must be a DNS label"
        [[ "$2" != local && ! -v grants[$2] && "${#ordered[@]}" -lt 64 ]] || die "Reserved, duplicate, or too many readers"
        [[ -z "$ttl" ]] || expiry="$(deadline "$ttl")"
        token="$(new_token)"
        grants[$2]="$token"; namespaces[$2]="$scope"; expires[$2]="$expiry"; ordered+=("$2")
        save
        ;;
    rotate)
        [[ $# == 2 || $# == 3 ]] || usage
        known "$2" || die "Unknown reader"
        expiry="${expires[$2]}"
        if [[ $# == 3 ]]; then expiry="$(deadline "$3")"
        elif ! active "$expiry"; then die "Expired principal requires explicit new TTL"; fi
        token="$(new_token)"
        grants[$2]="$token"; expires[$2]="$expiry"
        save
        ;;
    remove)
        [[ $# == 2 ]] || usage
        known "$2" || die "Unknown reader"
        unset 'grants[$2]' 'namespaces[$2]' 'expires[$2]'
        save
        ;;
    status)
        [[ $# == 2 ]] || usage
        known "$2" || die "Unknown reader"
        expiry="${expires[$2]}"; condition=active
        active "$expiry" || condition=expired
        printf '%s scope=%s expiry=%s %s\n' "$2" "${namespaces[$2]}" "$expiry" "$condition"
        ;;
    read)
        [[ $# == 2 ]] || usage
        known "$2" || die "Unknown reader"
        active "${expires[$2]}" || die "Principal expired"
        printf '%s %s\n' "${namespaces[$2]}" "${grants[$2]}"
        ;;
    leader-token)
        [[ $# == 2 ]] || usage
        known "$2" && [[ "${namespaces[$2]}" == --- ]] || die "Unknown leader probe identity"
        active "${expires[$2]}" || die "Principal expired"
        printf '%s\n' "${grants[$2]}"
        ;;
    metrics-token)
        [[ $# == 2 ]] || usage
        known "$2" && [[ "${namespaces[$2]}" == -- ]] || die "Unknown monitoring identity"
        active "${expires[$2]}" || die "Principal expired"
        printf '%s\n' "${grants[$2]}"
        ;;
    *) usage ;;
esac
