#!/usr/bin/env bash
# Disposable standalone native/TLS opt-in profile; actual API not fake CRI readiness.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
server="$(realpath "${BLOODK8S_BIN:-$root/bin/bloodk8s}")"
tls="$(realpath "$root/bin/blood-tls")"
cri="$(realpath "${BLOOD_CRI_BIN:-$root/bin/blood-cri}")"
[[ -x "$server" && -x "$tls" && -x "$cri" ]]
[[ ! -e /run/bloodk8s/containerd.sock && ! -L /run/bloodk8s/containerd.sock ]]
python3 - <<'PYPORT'
import socket
for port in (8080,6443):
    with socket.socket() as s:
        s.settimeout(.2);assert s.connect_ex(("127.0.0.1",port))!=0,"refuse existing listener"
PYPORT
work="$(mktemp -d)";state="$work/state";pid=""
mkdir -m700 "$state" "$work/bin"
cleanup(){
    local rc=$?
    if [[ -n "$pid" ]];then kill "$pid" 2>/dev/null||true;wait "$pid" 2>/dev/null||true;fi
    if ((rc));then tail -30 "$work/server.log" >&2||true;fi
    rm -rf "$work"
}
trap cleanup EXIT
export BLOODK8S_STATE_DIR="$state" KUBECONFIG="$work/admin-kubeconfig" PATH="$work/bin:$PATH"
unset BLOODK8S_CRI_ENDPOINT BLOODK8S_NETWORK_SYNC
export BLOODK8S_TEST_CRI_BIN="$cri" BLOODK8S_TEST_CRI_SOCKET="unix://$work/missing.sock"
cat >"$work/bin/blood-cri" <<'SH'
#!/usr/bin/env bash
exec "$BLOODK8S_TEST_CRI_BIN" --endpoint "$BLOODK8S_TEST_CRI_SOCKET" "$@"
SH
chmod +x "$work/bin/blood-cri"
bash "$root/scripts/kubeconfig.sh" >"$KUBECONFIG"
for user in rate-a rate-b;do bash "$root/scripts/auth-readers.sh" add-rbac "$user";done
bash "$root/scripts/auth-readers.sh" add-metrics rate-metrics
bash "$root/scripts/auth-readers.sh" add-metrics rate-metrics-peer
bash "$root/scripts/auth-readers.sh" add-leader rate-probe
# Invalid opt-in must fail startup rather than silently weakening profile.
set +e
(cd "$state";BLOODK8S_PRINCIPAL_RATE_LIMIT=invalid timeout 8 "$server") >"$work/invalid.log" 2>&1
rc=$?
set -e
[[ "$rc" != 0 && "$rc" != 124 ]]
export BLOODK8S_PRINCIPAL_RATE_LIMIT=1
(cd "$state";exec flock -n -F "$state/cluster.lock" bash "$root/scripts/serve-api.sh" "$server" "$tls") >"$work/server.log" 2>&1 & pid=$!
for _ in $(seq 1 100);do
    kill -0 "$pid" 2>/dev/null || { echo "API exited" >&2;exit 1; }
    if curl --cacert "$state/api.crt" -fsS --max-time 1 https://127.0.0.1:6443/healthz >/dev/null 2>&1;then break;fi
    sleep .1
done
grep -Fx 'Authenticated principal rate profile v1 enabled' "$work/server.log"
python3 "$root/tests/principal-rate-standalone.py" "$state"
echo 'PASS: actual opt-in principal limiter, shared TLS/native/deferred log, independent actor, exact Retry-After, live watch cap/release and rotation'
