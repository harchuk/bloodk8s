#!/usr/bin/env bash
# Actual native TLS and pinned kubectl; no workload status is synthesized.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${1:?integration state required}"
[[ "$BLOODK8S_STATE_DIR" == "$work" && "$KUBECONFIG" == "$work/kubeconfig" ]]
stage="${2:-before-restart}"
k="${KUBECTL:-kubectl}"
base=https://127.0.0.1:6443
api="$base/apis/rbac.authorization.k8s.io/v1"
a=cluster-rbac-a
b=cluster-rbac-b
role=cluster-rbac-reader
name=cluster-rbac-user
watch_pid=""
trap 'if [[ -n "$watch_pid" ]]; then kill "$watch_pid" 2>/dev/null || true; wait "$watch_pid" 2>/dev/null || true; fi' EXIT
admin(){ "$k" --request-timeout=10s --cache-dir="$work/crbac-admin-cache" "$@"; }
user(){ "$k" --kubeconfig "$work/crbac-kubeconfig" --cache-dir="$work/crbac-cache" --request-timeout=10s "$@"; }
deny(){
    if user "$@" >"$work/crbac-error" 2>&1; then echo "Unauthorized cluster RBAC operation succeeded: $*" >&2; exit 1; fi
    grep -Eqi 'forbidden|Request outside assigned permissions' "$work/crbac-error" || { cat "$work/crbac-error" >&2; exit 1; }
}
code(){ curl --cacert "$work/api.crt" --header "@$work/auth-header" --max-time 5 -sS -o "$work/crbac-response" -w '%{http_code}' "$@"; }
grant(){
    admin create clusterrolebinding "$role" --clusterrole="$role" --user="$name"
}
user_config(){
    bash "$root/scripts/kubeconfig.sh" "$name" >"$work/crbac-kubeconfig"
    python3 - "$work/crbac-kubeconfig" "$work/crbac-header" <<'PY'
import re,sys
from pathlib import Path
token=re.search(r'token: "([0-9a-f]{64})"',Path(sys.argv[1]).read_text()).group(1)
Path(sys.argv[2]).write_text("Authorization: Bearer "+token+"\n")
PY
}
start_watch(){
    local path="$1"
    curl --cacert "$work/api.crt" --header "@$work/crbac-header" -NfsS --max-time 15 \
        "$base$path?watch=true&resourceVersion=0&timeoutSeconds=12" >"$work/crbac-watch" &
    watch_pid=$!
    for _ in $(seq 1 60);do grep -q '"type":"ADDED"' "$work/crbac-watch" && break;sleep .1;done
    grep -q '"type":"ADDED"' "$work/crbac-watch"
}
finish_watch(){
    wait "$watch_pid";watch_pid=""
    python3 - "$work/crbac-watch" <<'PY'
import json,sys
rows=[json.loads(line) for line in open(sys.argv[1]) if line.strip()]
assert rows[-1]["type"]=="ERROR" and rows[-1]["object"]["code"]==403, rows[-1]
assert not any(row.get("object",{}).get("data",{}).get("v")=="post-revoke" for row in rows)
PY
}
if [[ "$stage" == after-restart ]];then
    user_config
    admin get clusterrole "$role" -o json >"$work/crbac-role-after"
    admin get clusterrolebinding "$role" -o json >"$work/crbac-binding-after"
    python3 - "$work" <<'PY'
import json,sys,pathlib
p=pathlib.Path(sys.argv[1])
for kind in ("role","binding"):
    before=json.loads((p/f"crbac-{kind}-before").read_text())
    after=json.loads((p/f"crbac-{kind}-after").read_text())
    assert before==after, (kind,before["metadata"],after["metadata"])
PY
    user get configmap probe -n "$a" -o name | grep -Fx configmap/probe
    user get configmaps -A -o json | python3 -c 'import json,sys; assert {"cluster-rbac-a","cluster-rbac-b"} <= {v["metadata"]["namespace"] for v in json.load(sys.stdin)["items"]}'
    user get nodes -o name
    deny patch clusterrole "$role" --type=merge -p '{"rules":[]}'
    admin delete clusterrolebinding "$role"
    deny get configmaps -A
    user get configmap probe -n "$a" -o name | grep -Fx configmap/probe
    admin delete clusterrole "$role"
    deny get configmaps -n "$a"
    admin delete rolebinding "$role" -n "$a"
    admin delete configmap probe -n "$a"
    admin delete configmap probe -n "$b"
    admin delete namespace "$a" "$b"
    bash "$root/scripts/auth-readers.sh" remove "$name"
    echo "PASS: persisted ClusterRole and ClusterRoleBinding identity and grants after actual native restart; immediate grant revocation and cleanup"
    exit 0
fi
[[ "$stage" == before-restart ]]
admin api-resources --api-group=rbac.authorization.k8s.io --namespaced=false -o name | grep -Fx clusterroles.rbac.authorization.k8s.io
admin api-resources --api-group=rbac.authorization.k8s.io --namespaced=false -o name | grep -Fx clusterrolebindings.rbac.authorization.k8s.io
admin explain clusterrole.rules --output=plaintext-openapiv2 | grep -F 'Explicit group'
admin explain clusterrolebinding.roleRef --output=plaintext-openapiv2 | grep -F 'Immutable cluster-scoped'
admin create namespace "$a"
admin create namespace "$b"
admin create configmap probe -n "$a" --from-literal=v=initial
admin create configmap probe -n "$b" --from-literal=v=initial
bash "$root/scripts/auth-readers.sh" add-rbac "$name"
user_config
deny get nodes
deny get configmaps -n "$a"
deny get configmaps -A
# Standard imperative creates; exact separate resource groups via native discovery.
admin create clusterrole "$role" --verb=get,list,watch --resource=configmaps,nodes,namespaces,clusterroles.rbac.authorization.k8s.io
admin create rolebinding "$role" --clusterrole="$role" --user="$name" -n "$a"
user get configmap probe -n "$a" -o name | grep -Fx configmap/probe
deny get configmaps -n "$b"
deny get configmaps -A
deny get nodes
deny get namespace "$a"
deny get clusterroles
deny get --raw /api/v1/configmaps?watch=true
deny get --raw "/api/v1/namespaces/$a/pods/probe/log"
deny create namespace crbac-escalation
deny create clusterrole crbac-escalation --verb=get --resource=nodes
deny create clusterrolebinding crbac-escalation --clusterrole="$role" --user="$name"
grant
user get nodes -o json | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["kind"] in ("NodeList","List") and isinstance(v["items"],list)'
user get --raw /api/v1/nodes | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["kind"]=="NodeList" and isinstance(v["items"],list)'
user get namespace "$a" -o name | grep -Fx "namespace/$a"
user get configmap probe -n "$b" -o name | grep -Fx configmap/probe
user get clusterroles -o name | grep -Fx "clusterrole.rbac.authorization.k8s.io/$role"
user get configmaps -A -o json | python3 -c 'import json,sys; assert {"cluster-rbac-a","cluster-rbac-b"} <= {v["metadata"]["namespace"] for v in json.load(sys.stdin)["items"]}'
deny patch clusterrole "$role" --type=merge -p '{"rules":[]}'
deny delete clusterrole "$role"
deny patch clusterrolebinding "$role" --type=merge -p '{"subjects":[]}'
deny delete clusterrolebinding "$role"
deny patch configmap probe -n "$a" --type=merge -p '{"data":{"v":"forbidden"}}'
deny get --raw /apis/apps/v1/namespaces/default/deployments/nginx/scale
# Admin can grant the exact scale subresource independently, not the
# parent or its labels/last-applied annotations. Mutate a dedicated fixture.
admin create deployment crbac-scale-probe -n "$a" --image=busybox:1.36 --replicas=0
admin annotate deployment crbac-scale-probe -n "$a" example.com/scale-private=synthetic-private-scale 'kubectl.kubernetes.io/last-applied-configuration={"synthetic":"private-scale"}'
admin create clusterrole crbac-scale --verb=get,patch --resource=deployments/scale
admin create rolebinding crbac-scale --clusterrole=crbac-scale --user="$name" -n "$a"
scale_path="/apis/apps/v1/namespaces/$a/deployments/crbac-scale-probe/scale"
user get --raw "$scale_path" | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["kind"]=="Scale" and set(v["metadata"])=={"name","namespace","uid","resourceVersion","creationTimestamp"} and v["spec"]["replicas"]==0'
deny get deployment crbac-scale-probe -n "$a"
ucode(){ curl --cacert "$work/api.crt" --header "@$work/crbac-header" --max-time 5 -sS -o "$work/crbac-scale-response" -w '%{http_code}' "$@"; }
for payload in '{"metadata":{"annotations":{"example.com/scale-private":"synthetic-private-scale"}},"spec":{"replicas":1}}' '{"metadata":{"annotations":{"example.com/scale-private":"wrong-guess"}},"spec":{"replicas":1}}' '{"metadata":{"labels":null},"spec":{"replicas":1}}';do
    [[ "$(ucode -X PATCH -H 'Content-Type: application/merge-patch+json' -d "$payload" "$base$scale_path")" == 422 ]]
done
admin get deployment crbac-scale-probe -n "$a" -o json | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["spec"]["replicas"]==0 and v["metadata"]["annotations"]["example.com/scale-private"]=="synthetic-private-scale"'
[[ "$(ucode -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"spec":{"replicas":1}}' "$base$scale_path")" == 200 ]]
python3 - "$work/crbac-scale-response" <<'PYSCALE'
import json,sys
v=json.load(open(sys.argv[1]))
assert v["spec"]["replicas"]==1 and set(v["metadata"])=={"name","namespace","uid","resourceVersion","creationTimestamp"}
PYSCALE
admin get deployment crbac-scale-probe -n "$a" -o json | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["spec"]["replicas"]==1 and v["metadata"]["annotations"]["example.com/scale-private"]=="synthetic-private-scale"'
[[ "$(ucode -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"spec":{"replicas":0}}' "$base$scale_path")" == 200 ]]
deny get deployment crbac-scale-probe -n "$a"
admin delete rolebinding crbac-scale -n "$a"
admin delete clusterrole crbac-scale
deny get --raw "$scale_path"
admin delete deployment crbac-scale-probe -n "$a"
for _ in $(seq 1 30);do
    if admin get pods,replicasets -n "$a" -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]' 2>/dev/null;then break;fi
    sleep 1
done
admin get pods,replicasets -n "$a" -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]'
# No mutation even via unsupported administrative grants, immutable RoleRef, duplicate fields.
admin get clusterrole "$role" -o json >"$work/crbac-unchanged"
for rule in '{"apiGroups":["*"],"resources":["pods"],"verbs":["get"]}' '{"apiGroups":[""],"resources":["nodes"],"verbs":["delete"]}' '{"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles"],"verbs":["bind"]}' '{"nonResourceURLs":["/metrics"],"verbs":["get"]}' '{"apiGroups":[""],"resources":["pods"],"verbs":["get"],"resourceNames":["probe"]}'; do
    [[ "$(code -X PATCH -H 'Content-Type: application/merge-patch+json' -d "{\"rules\":[$rule]}" "$api/clusterroles/$role")" == 422 ]]
done
[[ "$(code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"aggregationRule":{"clusterRoleSelectors":[]}}' "$api/clusterroles/$role")" == 422 ]]
[[ "$(code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"metadata":{"namespace":"default"}}' "$api/clusterroles/$role")" == 422 ]]
[[ "$(code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"different"}}' "$api/clusterrolebindings/$role")" == 422 ]]
[[ "$(code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"cluster-rbac-reader"}}' "$api/clusterrolebindings/$role")" == 422 ]]
[[ "$(code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"different"}}' "$api/namespaces/$a/rolebindings/$role")" == 422 ]]
for subject in '{"apiGroup":"rbac.authorization.k8s.io","kind":"Group","name":"users"}' '{"apiGroup":"","kind":"ServiceAccount","name":"default","namespace":"default"}';do
    [[ "$(code -X PATCH -H 'Content-Type: application/merge-patch+json' -d "{\"subjects\":[$subject]}" "$api/clusterrolebindings/$role")" == 422 ]]
done
status="$(code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"rules":[],"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["list"]}]}' "$api/clusterroles/$role")"
[[ "$status" == 400 || "$status" == 422 ]]
admin get clusterrole "$role" -o json >"$work/crbac-unchanged-after"
cmp "$work/crbac-unchanged" "$work/crbac-unchanged-after"
# Native cluster management watch is real, including initial ADDED.
admin get --raw "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings?watch=true&resourceVersion=0&timeoutSeconds=1" | python3 -c 'import json,sys; assert any(v["type"]=="ADDED" and v["object"]["kind"]=="ClusterRoleBinding" for v in map(json.loads,sys.stdin))'
# Cross-namespace stream must terminate on ClusterRoleBinding revocation,
# not fall back to its still-applicable namespaced RoleBinding.
start_watch /api/v1/configmaps
admin delete clusterrolebinding "$role"
admin patch configmap probe -n "$b" --type=merge -p '{"data":{"v":"post-revoke"}}'
finish_watch
deny get configmaps -A
user get configmap probe -n "$a" -o name | grep -Fx configmap/probe
# Existing namespaced stream must also see rule removal before any later data.
start_watch "/api/v1/namespaces/$a/configmaps"
admin patch clusterrole "$role" --type=merge -p '{"rules":[]}'
admin patch configmap probe -n "$a" --type=merge -p '{"data":{"v":"post-revoke"}}'
finish_watch
deny get configmaps -n "$a"
python3 - "$work/crbac-unchanged" <<'PY' >"$work/crbac-rule-restore"
# Shell below uses a fresh admin resourceVersion; patch only rules.
import json,sys
print(json.dumps({"rules":json.load(open(sys.argv[1]))["rules"]}))
PY
admin patch clusterrole "$role" --type=merge --patch-file "$work/crbac-rule-restore"
grant
admin get clusterrole "$role" -o json >"$work/crbac-role-before"
admin get clusterrolebinding "$role" -o json >"$work/crbac-binding-before"
echo "PASS: ClusterRole/ClusterRoleBinding discovery, OpenAPI, exact namespace/cluster intersection, independent scale scope, admin-only grants, deny unsupported rules, immutable roleRef and live stream revocations"
