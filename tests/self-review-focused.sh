#!/usr/bin/env bash
# Actual Blood API + kubectl, deliberately without containerd. Not runtime E2E.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
k="${KUBECTL:-kubectl}"
server="$(realpath "${BLOODK8S_BIN:-$root/bin/bloodk8s}")"
tls="$(realpath "$root/bin/blood-tls")"
cri="$(realpath "${BLOOD_CRI_BIN:-$root/bin/blood-cri}")"
[[ -x "$server" && -x "$cri" && -x "$tls" ]] || { echo "Run scripts/build.sh first or set binary paths" >&2; exit 1; }
command -v "$k" >/dev/null
"$k" version --client -o json | python3 -c 'import sys,json; assert json.load(sys.stdin)["clientVersion"]["gitVersion"]==sys.argv[1], "pin expected kubectl version"' "${BLOODK8S_TEST_KUBECTL_VERSION:-v1.30.0}"
[[ ! -e /run/bloodk8s/containerd.sock && ! -L /run/bloodk8s/containerd.sock ]] || { echo "Refusing API-only test with a configured runtime socket" >&2; exit 1; }
python3 - <<'PY'
import socket
for port in (8080,6443):
    with socket.socket() as s:
        s.settimeout(0.5)
        if s.connect_ex(("127.0.0.1",port)) == 0:
            raise SystemExit(f"Refusing test: localhost:{port} already in use")
PY
work="$(mktemp -d)"
pid=""
cleanup() {
    local status=$?
    if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    if ((status)); then tail -80 "$work/server.log" >&2 || true; fi
    rm -rf "$work"
}
trap cleanup EXIT
export KUBECONFIG="$work/kubeconfig"
export PATH="$work/bin:$PATH"
unset BLOODK8S_NETWORK_SYNC BLOODK8S_CRI_ENDPOINT
mkdir "$work/bin"
# Use real transport directed to a unique missing socket; no mocked CRI responses.
export BLOODK8S_TEST_CRI_BIN="$cri"
export BLOODK8S_TEST_CRI_SOCKET="unix://$work/missing-cri.sock"
cat >"$work/bin/blood-cri" <<'SH'
#!/usr/bin/env bash
exec "$BLOODK8S_TEST_CRI_BIN" --endpoint "$BLOODK8S_TEST_CRI_SOCKET" "$@"
SH
chmod +x "$work/bin/blood-cri"
export BLOODK8S_STATE_DIR="$work"
bash "$root/scripts/kubeconfig.sh" >"$KUBECONFIG"
printf 'Authorization: Bearer %s\n' "$(bash "$root/scripts/auth-token.sh" read)" >"$work/auth-header"
kc() { "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
start() {
    (cd "$work"; exec bash "$root/scripts/serve-api.sh" "$server" "$tls") >>"$work/server.log" 2>&1 &
    pid=$!
    for _ in $(seq 1 80); do
        kill -0 "$pid" 2>/dev/null || { echo "Server exited" >&2; return 1; }
        if curl --cacert "$work/api.crt" -fsS --max-time 1 https://127.0.0.1:6443/healthz >/dev/null 2>&1; then return 0; fi
        sleep 0.1
    done
    echo "API startup timed out" >&2; return 1
}
stop() { kill "$pid"; wait "$pid" 2>/dev/null || true; pid=""; }
start
bash "$root/tests/self-review-live.sh" "$work"
bash "$root/tests/openapi-v3-live.sh" "$work"
stop
python3 "$root/scripts/api-tls-rotate.py" rotate
bash "$root/scripts/kubeconfig.sh" >"$KUBECONFIG"
start
bash "$root/tests/self-review-live.sh" "$work"
echo "PASS: isolated real SelfSubjectAccessReview and OpenAPI before/after native restart with rotated TLS"
