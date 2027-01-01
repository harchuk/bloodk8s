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
# Independently managed namespace credentials are never inherited from admin.
export BLOODK8S_STATE_DIR="$work/first"
bash "$root/scripts/auth-readers.sh" check
bash "$root/scripts/auth-readers.sh" add alice default
bash "$root/scripts/auth-readers.sh" add bob other
bash "$root/scripts/auth-readers.sh" add-rbac casey
c="$(bash "$root/scripts/auth-readers.sh" read casey)"
[[ "$c" == -\ * ]]
if bash "$root/scripts/auth-readers.sh" add accidental - >/dev/null 2>&1; then exit 1; fi
bash "$root/scripts/auth-readers.sh" remove casey
bash "$root/scripts/auth-readers.sh" add-metrics monitor
m="$(bash "$root/scripts/auth-readers.sh" read monitor)"
[[ "$m" == --\ * ]]
[[ "${m#* }" == "$(bash "$root/scripts/auth-readers.sh" metrics-token monitor)" ]]
if bash "$root/scripts/auth-readers.sh" metrics-token alice >/dev/null 2>&1; then exit 1; fi
if bash "$root/scripts/auth-readers.sh" add accidental -- >/dev/null 2>&1; then exit 1; fi
bash "$root/scripts/auth-readers.sh" remove monitor
if bash "$root/scripts/auth-readers.sh" metrics-token monitor >/dev/null 2>&1; then exit 1; fi
[[ "$(stat -c '%a' "$BLOODK8S_STATE_DIR/auth.readers")" == 600 ]]
a="$(bash "$root/scripts/auth-readers.sh" read alice)"
b="$(bash "$root/scripts/auth-readers.sh" read bob)"
[[ "$a" == default\ * && "$b" == other\ * && "${a#* }" != "${b#* }" && "${a#* }" != "$first" ]]
bash "$root/scripts/auth-readers.sh" rotate alice
a_rotated="$(bash "$root/scripts/auth-readers.sh" read alice)"
[[ "$a_rotated" == default\ * && "$a_rotated" != "$a" ]]
[[ "$(bash "$root/scripts/auth-readers.sh" status alice)" == 'alice scope=default expiry=0 active' ]]
[[ "$b" == "$(bash "$root/scripts/auth-readers.sh" read bob)" ]]
[[ "$first" == "$(bash "$root/scripts/auth-token.sh" read)" ]]
bash "$root/scripts/auth-readers.sh" add-rbac expiring 30
expiry_before="$(bash "$root/scripts/auth-readers.sh" status expiring)"
old_expiring="$(bash "$root/scripts/auth-readers.sh" read expiring)"
bash "$root/scripts/auth-readers.sh" rotate expiring
[[ "$expiry_before" == "$(bash "$root/scripts/auth-readers.sh" status expiring)" ]]
[[ "$old_expiring" != "$(bash "$root/scripts/auth-readers.sh" read expiring)" ]]
# Synthetic expired policy fixture: valid persisted row, no token export.
sed -i -E 's/^(expiring - [a-f0-9]{64}) [0-9]+$/\1 1/' "$BLOODK8S_STATE_DIR/auth.readers"
chmod 600 "$BLOODK8S_STATE_DIR/auth.readers"
bash "$root/scripts/auth-readers.sh" check
[[ "$(bash "$root/scripts/auth-readers.sh" status expiring)" == 'expiring scope=- expiry=1 expired' ]]
if bash "$root/scripts/auth-readers.sh" read expiring >/dev/null 2>&1; then exit 1; fi
if bash "$root/scripts/auth-readers.sh" rotate expiring >/dev/null 2>&1; then exit 1; fi
bash "$root/scripts/auth-readers.sh" rotate expiring 60
[[ "$(bash "$root/scripts/auth-readers.sh" read expiring)" == -\ * ]]
if bash "$root/scripts/auth-readers.sh" rotate expiring 0 >/dev/null 2>&1; then exit 1; fi
if bash "$root/scripts/auth-readers.sh" add-metrics invalid 31536001 >/dev/null 2>&1; then exit 1; fi
bash "$root/scripts/auth-readers.sh" remove expiring

if bash "$root/scripts/auth-readers.sh" add alice other >/dev/null 2>&1; then exit 1; fi
if bash "$root/scripts/auth-readers.sh" add local default >/dev/null 2>&1; then exit 1; fi
if bash "$root/scripts/auth-readers.sh" add bad bad/namespace >/dev/null 2>&1; then exit 1; fi
bash "$root/scripts/auth-readers.sh" remove alice
if bash "$root/scripts/auth-readers.sh" read alice >/dev/null 2>&1; then exit 1; fi
[[ "$b" == "$(bash "$root/scripts/auth-readers.sh" read bob)" ]]
(
    flock -x 7
    if bash "$root/scripts/auth-token.sh" rotate >/dev/null 2>&1; then
        echo "Administrator rotation accepted active cluster lock" >&2; exit 1
    fi
) 7>"$BLOODK8S_STATE_DIR/cluster.lock"
[[ "$first" == "$(bash "$root/scripts/auth-token.sh" read)" ]]
bash "$root/scripts/auth-token.sh" rotate >/dev/null
rotated_admin="$(bash "$root/scripts/auth-token.sh" read)"
[[ "$rotated_admin" != "$first" && "${#rotated_admin}" == 64 ]]
[[ "$b" == "$(bash "$root/scripts/auth-readers.sh" read bob)" ]]
chmod 644 "$BLOODK8S_STATE_DIR/auth.readers"
if bash "$root/scripts/auth-token.sh" rotate >/dev/null 2>&1; then exit 1; fi
[[ "$rotated_admin" == "$(bash "$root/scripts/auth-token.sh" read)" ]]
if bash "$root/scripts/auth-readers.sh" check >/dev/null 2>&1; then exit 1; fi
chmod 600 "$BLOODK8S_STATE_DIR/auth.readers"
printf 'malformed\n' >>"$BLOODK8S_STATE_DIR/auth.readers"
if bash "$root/scripts/auth-readers.sh" check >/dev/null 2>&1; then exit 1; fi
rm -- "$BLOODK8S_STATE_DIR/auth.readers"
ln -s "$BLOODK8S_STATE_DIR/auth.token" "$BLOODK8S_STATE_DIR/auth.readers"
if bash "$root/scripts/auth-readers.sh" check >/dev/null 2>&1; then exit 1; fi
echo "PASS: private random credentials, retained across starts, insecure and symlink files rejected"
