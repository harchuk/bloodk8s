#!/usr/bin/env bash
# Invoked by integration-api.sh against its private real native TLS API.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${1:?integration state required}"
[[ "$BLOODK8S_STATE_DIR" == "$work" && "$KUBECONFIG" == "$work/kubeconfig" ]]
k="${KUBECTL:-kubectl}"
base=https://127.0.0.1:6443
ns=rbac-test
admin() { "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
user() { "$k" --kubeconfig "$work/casey-kubeconfig" --request-timeout=10s --cache-dir="$work/casey-cache" "$@"; }
deny() {
    if user "$@" >"$work/rbac-error" 2>&1; then
        echo "Unauthorized RBAC operation succeeded: $*" >&2; exit 1
    fi
    grep -Eqi 'forbidden|Request outside assigned permissions' "$work/rbac-error" || { cat "$work/rbac-error" >&2; exit 1; }
}
admin_code() { curl --cacert "$work/api.crt" --header "@$work/auth-header" --max-time 5 -sS -o "$work/rbac-response" -w '%{http_code}' "$@"; }
admin api-resources --api-group=rbac.authorization.k8s.io -o name | grep -Fx roles.rbac.authorization.k8s.io
admin api-resources --api-group=rbac.authorization.k8s.io -o name | grep -Fx rolebindings.rbac.authorization.k8s.io
admin explain role.rules --output=plaintext-openapiv2 | grep -F 'Explicit group'
admin create namespace "$ns"
bash "$root/scripts/auth-readers.sh" add-rbac casey
bash "$root/scripts/kubeconfig.sh" casey >"$work/casey-kubeconfig"
deny get pods -n "$ns"
admin create role pod-getter -n "$ns" --verb=get --resource=pods
admin create rolebinding pod-getter -n "$ns" --role=pod-getter --user=casey
admin get role pod-getter -n "$ns" -o json | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["apiVersion"]=="rbac.authorization.k8s.io/v1" and v["rules"][0]["verbs"]==["get"]'
admin get rolebindings -n "$ns" -o json | python3 -c 'import json,sys; v=json.load(sys.stdin)["items"]; assert len(v)==1 and v[0]["subjects"][0]["name"]=="casey"'
# Explicit item reads grant neither collection list nor watch.
cat >"$work/rbac-pod.json" <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"test-pod"},"spec":{"containers":[{"name":"nginx","image":"nginx"}]}}
JSON
admin create -n "$ns" -f "$work/rbac-pod.json"
user get pod test-pod -n "$ns" -o name | grep -Fx pod/test-pod
deny get pods -n "$ns"
deny get --raw "/api/v1/namespaces/$ns/pods?watch=1&timeoutSeconds=1"
deny get pods -n default
deny create -n "$ns" -f "$work/rbac-pod.json"
# Independent grant, union of exact verbs and resources; no rights over RBAC.
admin create role pod-writer -n "$ns" --verb=list,watch,create,delete --resource=pods
admin create rolebinding pod-writer -n "$ns" --role=pod-writer --user=casey
user get pods -n "$ns" -o json | python3 -c 'import json,sys; v=json.load(sys.stdin)["items"]; assert len(v)==1 and v[0]["metadata"]["namespace"]=="rbac-test"'
user get --raw "/api/v1/namespaces/$ns/pods?watch=true&timeoutSeconds=1" | python3 -c 'import json,sys; v=[json.loads(x) for x in sys.stdin if x.strip()]; assert v and all(x["object"]["metadata"]["namespace"]=="rbac-test" for x in v)'
user delete pod test-pod -n "$ns"
user create -n "$ns" -f "$work/rbac-pod.json"
deny get deployments -n "$ns"
deny get pods -A
deny get roles -n "$ns"
admin create role role-viewer -n "$ns" --verb=get,list --resource=roles.rbac.authorization.k8s.io,rolebindings.rbac.authorization.k8s.io
admin create rolebinding role-viewer -n "$ns" --role=role-viewer --user=casey
user get roles -n "$ns" -o name | grep -Fx role.rbac.authorization.k8s.io/pod-getter
user get rolebindings -n "$ns" -o name | grep -Fx rolebinding.rbac.authorization.k8s.io/pod-getter
admin get rolebinding role-viewer -n "$ns" -o json | python3 -c 'import json,sys; v=json.load(sys.stdin); v["metadata"]["labels"]={"tested":"true"}; print(json.dumps(v))' | admin replace -f -
admin get rolebinding role-viewer -n "$ns" -o json | python3 -c 'import json,sys; assert json.load(sys.stdin)["metadata"]["labels"]["tested"]=="true"'
deny get roles -n default
deny create role escalation -n "$ns" --verb=get --resource=pods
deny create rolebinding escalation -n "$ns" --role=pod-writer --user=casey
deny patch role pod-getter -n "$ns" --type=merge -p '{"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get","list"]}]}'
deny delete rolebinding pod-writer -n "$ns"
# Even cluster admin cannot create unsupported wildcard/delegating grants.
rpath="$base/apis/rbac.authorization.k8s.io/v1/namespaces/$ns"
for rule in '{"apiGroups":["*"],"resources":["pods"],"verbs":["get"]}' '{"apiGroups":[""],"resources":["pods"],"verbs":["*"]}' '{"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles"],"verbs":["create"]}' '{"apiGroups":[""],"resources":["pods"],"verbs":["get"],"resourceNames":["test-pod"]}'; do
    [[ "$(admin_code -X POST -H 'Content-Type: application/json' -d "{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":\"Role\",\"metadata\":{\"name\":\"invalid\"},\"rules\":[$rule]}" "$rpath/roles")" == 422 ]]
done
[[ "$(admin_code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"pod-writer"}}' "$rpath/rolebindings/pod-getter")" == 422 ]]
# Role/BInding changes are effective on the very next request.
admin delete rolebinding pod-writer -n "$ns"
deny get pods -n "$ns"
user get pod test-pod -n "$ns" -o name | grep -Fx pod/test-pod
admin patch role pod-getter -n "$ns" --type=merge -p '{"rules":[]}'
deny get pod test-pod -n "$ns"
admin delete pod test-pod -n "$ns"
# Do not permit deleting namespace while Role or RoleBinding still exists.
if admin delete namespace "$ns" >"$work/rbac-error" 2>&1; then exit 1; fi
grep -qi 'Namespace not empty' "$work/rbac-error"
admin delete rolebinding pod-getter role-viewer -n "$ns"
admin delete role pod-getter pod-writer role-viewer -n "$ns"
admin delete namespace "$ns"
bash "$root/scripts/auth-readers.sh" remove casey
echo "PASS: native Role/RoleBinding CRUD discovery/OpenAPI, real kubectl exact verb grants, namespace isolation, write/delete, escalation rejection and immediate policy revocation"
