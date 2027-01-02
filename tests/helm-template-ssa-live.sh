#!/usr/bin/env bash
# Real pinned Helm renders locally; real kubectl SSA consumes the output.
# Not Helm install/upgrade/release Secret support or Argo CD conformance.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${1:?integration state directory required}"
[[ "$BLOODK8S_STATE_DIR" == "$work" && "$KUBECONFIG" == "$work/kubeconfig" ]]
helm="${HELM_TEST_BIN:?pinned Helm required}"
[[ "$("$helm" version --short)" == v4.3.3+gcd79a89 ]]
k="${KUBECTL:-kubectl}"
ns=helm-template-ssa
kc(){ "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
render(){ "$helm" template smoke "$root/tests/fixtures/helm-template-ssa" --namespace "$ns" --kube-version 1.30.0 --dry-run=client "$@"; }
apply(){ kc apply --server-side --field-manager=helm-render-gitops -f "$1"; }
kc create namespace "$ns"
render >"$work/helm-original.yaml"
apply "$work/helm-original.yaml"
get(){ kc -n "$ns" get service smoke --show-managed-fields -o json; }
get >"$work/helm-before"
apply "$work/helm-original.yaml"
get >"$work/helm-after"; cmp "$work/helm-before" "$work/helm-after"
render --set targetPort=8081 --set image=nginx:1.27-alpine --set message=changed >"$work/helm-changed.yaml"
apply "$work/helm-changed.yaml"
get >"$work/helm-after"
python3 - "$work/helm-before" "$work/helm-after" <<'PY'
import json,sys
with open(sys.argv[1]) as f:a=json.load(f)
with open(sys.argv[2]) as f:b=json.load(f)
assert a['metadata']['uid']==b['metadata']['uid'] and a['spec']['clusterIP']==b['spec']['clusterIP']
assert a['spec']['ports'][0]['targetPort']==8080 and b['spec']['ports'][0]['targetPort']==8081
assert any(e['manager']=='helm-render-gitops' for e in b['metadata']['managedFields'])
PY
[[ "$(kc -n "$ns" get configmap smoke -o jsonpath='{.data.message}')" == changed ]]
[[ "$(kc -n "$ns" get deployment smoke -o jsonpath='{.spec.template.spec.containers[0].image}')" == nginx:1.27-alpine ]]
kc delete -f "$work/helm-changed.yaml"
for _ in $(seq 1 40); do
    if kc -n "$ns" get pods,replicasets,endpoints,endpointslices -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]' >/dev/null 2>&1; then break; fi
    sleep .25
done
kc -n "$ns" get pods,replicasets,endpoints,endpointslices -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]'
kc delete namespace "$ns"
echo 'PASS: official checksum-pinned Helm v4.3.3 client template + real kubectl SSA create/update/no-op for supported ConfigMap, Deployment and Service'
