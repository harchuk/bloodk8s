#!/usr/bin/env bash
# Local operator-managed namespace-reader credentials. No API writes.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
state="${BLOODK8S_STATE_DIR:-/var/lib/bloodk8s/control-plane}"
die() { echo "$*" >&2; exit 1; }
usage() { die "Usage: $0 check | add NAME NAMESPACE | add-rbac NAME | add-metrics NAME | remove NAME | read NAME | metrics-token NAME"; }
label() { [[ "$1" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; }
admin="$(bash "$root/scripts/auth-token.sh" read)"
file="$state/auth.readers"
lock="$state/auth-readers.lock"
[[ ! -L "$lock" ]] || die "Refusing symlink policy lock"
exec 8>>"$lock"
[[ "$(stat -c '%u:%a' -- "$lock")" == "$EUID:600" ]] || die "Invalid policy lock ownership or mode"
flock -x 8
declare -A grants=() tokens=() namespaces=()
declare -a ordered=()
if [[ -e "$file" || -L "$file" ]]; then
    [[ -f "$file" && ! -L "$file" ]] || die "Invalid reader policy file"
    [[ "$(stat -c '%u:%a' -- "$file")" == "$EUID:600" ]] || die "Reader policy must be owned by the control-plane user and mode 0600"
    [[ "$(stat -c '%s' -- "$file")" -le 12416 ]] || die "Reader policy exceeds maximum size"
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ ^([a-z0-9-]+)\ ([a-z0-9-]+)\ ([a-f0-9]{64})$ ]] || die "Malformed reader policy"
        name="${BASH_REMATCH[1]}" ns="${BASH_REMATCH[2]}" token="${BASH_REMATCH[3]}"
        label "$name" && { label "$ns" || [[ "$ns" == - || "$ns" == -- ]]; } || die "Invalid reader policy names"
        [[ "$name" != local && "$token" != "$admin" && ! -v grants[$name] && ! -v tokens[$token] && "${#ordered[@]}" -lt 64 ]] || die "Duplicate or reserved reader policy"
        grants[$name]="$token"; tokens[$token]=1; namespaces[$name]="$ns"; ordered+=("$name")
    done <"$file"
fi
save() {
    local tmp n
    tmp="$(mktemp -- "$state/.auth-readers.XXXXXX")"
    trap 'rm -f -- "$tmp"' EXIT
    for n in "${ordered[@]}"; do
        [[ -v grants[$n] ]] || continue
        printf '%s %s %s\n' "$n" "${namespaces[$n]}" "${grants[$n]}" >>"$tmp"
    done
    mv -T -- "$tmp" "$file"
    trap - EXIT
}
case "${1:-}" in
    check) [[ $# == 1 ]] || usage ;;
    add|add-rbac|add-metrics)
        if [[ "$1" == add ]]; then
            [[ $# == 3 ]] || usage
            label "$3" || die "Namespace must be a DNS label"
            scope="$3"
        else
            [[ $# == 2 ]] || usage
            scope=-
            if [[ "$1" == add-metrics ]]; then scope=--; fi
        fi
        label "$2" || die "Name must be a DNS label"
        [[ "$2" != local && ! -v grants[$2] && "${#ordered[@]}" -lt 64 ]] || die "Reserved, duplicate, or too many readers"
        token="$(od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]')"
        [[ "$token" =~ ^[0-9a-f]{64}$ && "$token" != "$admin" && ! -v tokens[$token] ]] || die "Cannot generate unique credential"
        grants[$2]="$token"; namespaces[$2]="$scope"; ordered+=("$2")
        save
        ;;
    remove)
        [[ $# == 2 ]] || usage
        label "$2" && [[ -v grants[$2] ]] || die "Unknown reader"
        unset 'grants[$2]' 'namespaces[$2]'
        save
        ;;
    read)
        [[ $# == 2 ]] || usage
        label "$2" && [[ -v grants[$2] ]] || die "Unknown reader"
        printf '%s %s\n' "${namespaces[$2]}" "${grants[$2]}"
        ;;
    metrics-token)
        [[ $# == 2 ]] || usage
        label "$2" && [[ -v grants[$2] && "${namespaces[$2]}" == -- ]] || die "Unknown monitoring identity"
        printf '%s\n' "${grants[$2]}"
        ;;
    *) usage ;;
esac
