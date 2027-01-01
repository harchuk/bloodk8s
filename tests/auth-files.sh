#!/usr/bin/env bash
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
export BLOODK8S_STATE_DIR="$work/first"
bash "$root/scripts/auth-token.sh" init
[[ "$(stat -c '%a' "$BLOODK8S_STATE_DIR")" == 700 ]]
[[ "$(stat -c '%a' "$BLOODK8S_STATE_DIR/auth.token")" == 600 ]]
first="$(bash "$root/scripts/auth-token.sh" read)"
[[ "${#first}" == 64 ]]
bash "$root/scripts/auth-token.sh" init
[[ "$first" == "$(bash "$root/scripts/auth-token.sh" read)" ]]
export BLOODK8S_STATE_DIR="$work/second"
bash "$root/scripts/auth-token.sh" init
[[ "$first" != "$(bash "$root/scripts/auth-token.sh" read)" ]]
chmod 644 "$BLOODK8S_STATE_DIR/auth.token"
if bash "$root/scripts/auth-token.sh" init >/dev/null 2>&1; then
    echo "accepted world-readable secret" >&2; exit 1
fi
chmod 600 "$BLOODK8S_STATE_DIR/auth.token"
rm -- "$BLOODK8S_STATE_DIR/auth.token"
ln -s "$work/first/auth.token" "$BLOODK8S_STATE_DIR/auth.token"
if bash "$root/scripts/auth-token.sh" init >/dev/null 2>&1; then
    echo "accepted symlink secret" >&2; exit 1
fi
echo "PASS: private random credentials, retained across starts, insecure and symlink files rejected"
