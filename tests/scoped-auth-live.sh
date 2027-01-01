#!/usr/bin/env bash
# Invoked only by integration-api.sh with a dedicated test state and admin
# kubeconfig. This exercises real scoped kubectl credentials, not a mock.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${1:?test state required}"
[[ "$BLOODK8S_STATE_DIR" == "$work" && "$KUBECONFIG" == "$work/kubeconfig" ]]
k="${KUBECTL:-kubectl}"
base=https://127.0.0.1:6443
admin() { "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
reader() { "$k" --kubeconfig "$work/alice-kubeconfig" --request-timeout=10s --cache-dir="$work/alice-cache" "$@"; }
other() { "$k" --kubeconfig "$work/bob-kubeconfig" --request-timeout=10s --cache-dir="$work/bob-cache" "$@"; }
reader_code() { curl --cacert "$work/api.crt" --header "@$work/alice-header" --max-time 5 -sS -o "$work/scope-result" -w '%{http_code}' "$@"; }
deny() {
    if reader "$@" >"$work/scope-error" 2>&1; then
        echo "Unexpected reader success: $*" >&2; exit 1
    fi
    grep -Eqi 'forbidden|Request outside assigned namespace-reader permissions' "$work/scope-error" || { echo "Expected Forbidden: $*" >&2; cat "$work/scope-error" >&2; exit 1; }
    echo "Denied: $*"
}

admin create namespace scoped-reader
admin create deployment isolated-nginx -n scoped-reader --image=nginx --replicas=1
bash "$root/scripts/auth-readers.sh" add alice default
bash "$root/scripts/auth-readers.sh" add bob scoped-reader
bash "$root/scripts/kubeconfig.sh" alice >"$work/alice-kubeconfig"
bash "$root/scripts/kubeconfig.sh" bob >"$work/bob-kubeconfig"
grant="$(bash "$root/scripts/auth-readers.sh" read alice)"
read -r ns token <<<"$grant"
printf 'Authorization: Bearer %s\n' "$token" >"$work/alice-header"
unset token grant
reader get namespaces/default -o name | grep -Fx namespace/default
reader get deployment nginx -o name | grep -Fx deployment.apps/nginx
reader get pods -o json | python3 -c 'import json,sys; v=json.load(sys.stdin)["items"]; assert v and all(row["metadata"]["namespace"]=="default" for row in v)'
other get deployment isolated-nginx -o name | grep -Fx deployment.apps/isolated-nginx
if other get deployment nginx -n default >"$work/scope-error" 2>&1; then exit 1; fi
grep -qi forbidden "$work/scope-error" || { cat "$work/scope-error" >&2; exit 1; }
echo "Second reader restricted to its namespace"
deny get nodes
deny get namespaces
deny get deployment -A
deny get pods -n scoped-reader
deny get namespace scoped-reader
deny create deployment forbidden --image=nginx
deny delete deployment nginx
deny scale deployment nginx --replicas=5
[[ "$(reader_code -X POST -H 'Content-Type: application/json' -d '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"denied"},"spec":{"containers":[{"name":"nginx","image":"nginx"}]}}' "$base/api/v1/namespaces/default/pods")" == 403 ]]
grep -q '"reason":"Forbidden"' "$work/scope-result"
# Only the permitted namespace stream can be opened; no cross-namespace leak.
reader get --raw '/api/v1/namespaces/default/pods?watch=1&timeoutSeconds=1' | python3 -c 'import json,sys; rows=[json.loads(x) for x in sys.stdin if x.strip()]; assert rows and all(x["object"]["metadata"]["namespace"]=="default" for x in rows)'
for path in '/api/v1/pods?watch=true' '/api/v1/namespaces/scoped-reader/pods?watch=true' '/metrics' '/readyz' '/api/v1/namespaces/default/pods/any/log' '/apis/apps/v1/namespaces/default/deployments/nginx/scale'; do
    [[ "$(reader_code "$base$path")" == 403 ]]
    grep -q '"reason":"Forbidden"' "$work/scope-result"
done
# Try path escape variants both through TLS and directly against the native
# backend, including encoded separators and dot segments. Neither can expose
# the other namespace or its workloads.
for endpoint in "$base" http://127.0.0.1:8080; do
    for path in '/api/v1/namespaces/scoped-reader/pods' '/api/v1/namespaces/default/../scoped-reader/pods' '/api/v1/namespaces/default/%2e%2e/scoped-reader/pods' '/api/v1/namespaces/default%2f..%2fscoped-reader/pods' '/apis/apps/v1/namespaces/default/../scoped-reader/deployments'; do
        code="$(reader_code --path-as-is "$endpoint$path")"
        [[ "$code" != 200 ]] || { echo "Namespace escape accepted: $path" >&2; exit 1; }
        ! grep -q 'isolated-nginx' "$work/scope-result"
    done
done
# Invalid policy data fails closed for all reader credentials, while the
# bootstrap administrator remains usable for emergency recovery.
cp "$work/auth.readers" "$work/readers-backup"
printf 'malformed\n' >>"$work/auth.readers"
[[ "$(reader_code "$base/api")" == 401 ]]
admin get deployment nginx -o name | grep -Fx deployment.apps/nginx
mv -T "$work/readers-backup" "$work/auth.readers"
bash "$root/scripts/auth-readers.sh" remove alice
[[ "$(reader_code "$base/api")" == 401 ]]
other get deployment isolated-nginx -o name | grep -Fx deployment.apps/isolated-nginx
bash "$root/scripts/auth-readers.sh" remove bob
admin delete deployment isolated-nginx -n scoped-reader
for _ in $(seq 1 30); do
    if admin get pods,replicasets -n scoped-reader -o name | grep -q .; then sleep 1; else break; fi
done
admin delete namespace scoped-reader
echo "PASS: real kubectl scoped namespace access, watch isolation, forbidden writes/subresources, path traversal rejection, independent revocation"
