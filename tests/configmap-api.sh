#!/usr/bin/env bash
# Real TLS/kubectl API-only checks; the privileged suite proves runtime env.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
state=${1:?test state directory required}
phase=${2:-initial}
[[ "${BLOODK8S_STATE_DIR:-}" == "$state" && -d "$state" ]]
k="${KUBECTL:-kubectl}"
kc() { "$k" --request-timeout=10s --cache-dir="$state/cache" "$@"; }
[[ "$(kc config view -o jsonpath='{.clusters[0].cluster.server}')" == "https://127.0.0.1:6443" ]]
if [[ "$phase" == after-restart ]]; then
  kc get cm cm-api -o json >"$state/cm-after.json"
  python3 - "$state" <<'PY'
import json,sys,pathlib
d=pathlib.Path(sys.argv[1])
before=json.loads((d/"cm-before.json").read_text())
after=json.loads((d/"cm-after.json").read_text())
assert before==after
PY
  kc delete cm cm-api
  echo 'PASS: ConfigMap persists unchanged across real server restart'
  exit
fi
[[ "$phase" == initial ]]
kc api-resources | grep -E '^configmaps[[:space:]]+cm[[:space:]]+v1[[:space:]]+true[[:space:]]+ConfigMap'
kc create namespace cm-isolated
kc create cm cm-api --from-literal=key=before --from-literal=empty=
kc create cm cm-api -n cm-isolated --from-literal=key=isolated
[[ "$(kc get cm cm-api -o jsonpath='{.data.key}')" == before ]]
[[ "$(kc get cm cm-api -n cm-isolated -o jsonpath='{.data.key}')" == isolated ]]
[[ "$(kc get cm -A -o json | python3 -c 'import sys,json; print(len([v for v in json.load(sys.stdin)["items"] if v["metadata"]["name"]=="cm-api"]))')" == 2 ]]
kc get cm cm-api | grep -E 'cm-api[[:space:]]+2[[:space:]]+'
rv="$(kc get cm cm-api -o jsonpath='{.metadata.resourceVersion}')"
kc patch cm cm-api --type=merge -p '{"data":{"key":"updated"}}'
# Real watch reads the committed update with its resource version; no fake event.
curl --cacert "$state/api.crt" --header "@$state/auth-header" -fsS --max-time 5 "https://127.0.0.1:6443/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=$rv&timeoutSeconds=1" >"$state/cm-watch.jsonl"
python3 - "$state/cm-watch.jsonl" <<'PY'
import sys,json
assert any(e["type"]=="MODIFIED" and e["object"]["data"]["key"]=="updated" for e in map(json.loads,open(sys.argv[1])))
PY
kc get cm cm-api -o json | python3 -c 'import sys,json; d=json.load(sys.stdin); d["data"]["key"]="replace"; print(json.dumps(d))' | kc replace -f -
[[ "$(kc get cm cm-api -o jsonpath='{.data.key}')" == replace ]]
kc patch cm cm-api --type=merge -p '{"immutable":true}'
reject() {
  if "$@" >"$state/cm-reject.log" 2>&1; then
    echo 'Invalid ConfigMap/Pod operation unexpectedly accepted' >&2; return 1
  fi
  grep -Eq 'Immutable ConfigMap data|Unsupported or invalid field in object|Namespace not empty' "$state/cm-reject.log"
}
reject kc patch cm cm-api --type=merge -p '{"data":{"key":"forbidden"}}'
reject kc patch cm cm-api --type=merge -p '{"immutable":false}'
kc label cm cm-api updated=yes
kc get cm cm-api -o json >"$state/cm-before.json"
reject kc patch cm cm-api --type=merge -p '{"binaryData":{"raw":"dGVzdA=="}}'
reject kc patch cm cm-api --type=merge -p '{"data":{"bad":123}}'
reject kc patch cm cm-api --type=merge -p '{"data":{"../unsafe":"bad"}}'
reject kc delete namespace cm-isolated --wait=false
# Explicit RBAC grant is required; it does not permit outside namespace access.
bash "$root/scripts/auth-readers.sh" add-rbac cm-reader
bash "$root/scripts/kubeconfig.sh" cm-reader >"$state/cm-reader-kubeconfig"
reader() { "$k" --kubeconfig "$state/cm-reader-kubeconfig" --request-timeout=10s --cache-dir="$state/cm-reader-cache" "$@"; }
denied() { if reader "$@" >"$state/cm-denied.log" 2>&1; then echo 'ConfigMap unexpectedly disclosed' >&2; return 1; fi; grep -Eqi 'forbidden|Request outside assigned permissions' "$state/cm-denied.log"; }
denied get cm cm-api -n cm-isolated
kc create role cm-get -n cm-isolated --verb=get --resource=configmaps
kc create rolebinding cm-get -n cm-isolated --role=cm-get --user=cm-reader
[[ "$(reader get cm cm-api -n cm-isolated -o jsonpath='{.data.key}')" == isolated ]]
denied get cm cm-api -n default
denied get cm -n cm-isolated
denied patch cm cm-api -n cm-isolated --type=merge -p '{"data":{"key":"bad"}}'
kc delete rolebinding cm-get -n cm-isolated
denied get cm cm-api -n cm-isolated
kc delete role cm-get -n cm-isolated
bash "$root/scripts/auth-readers.sh" remove cm-reader
kc delete cm cm-api -n cm-isolated
kc delete namespace cm-isolated --wait=false
kc create -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"cm-refs-api"},"spec":{"containers":[{"name":"probe","image":"busybox:1.36.1","env":[{"name":"REQUIRED","valueFrom":{"configMapKeyRef":{"name":"unknown","key":"key"}}},{"name":"OPTIONAL","valueFrom":{"configMapKeyRef":{"name":"unknown","key":"key","optional":true}}}]}]}}
JSON
kc delete pod cm-refs-api
# Required Secret refs are now recognized but must be refused on this plaintext cluster.
if printf '%s\n' '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"cm-invalid"},"spec":{"containers":[{"name":"probe","image":"busybox:1.36.1","env":[{"name":"ENV","valueFrom":{"secretKeyRef":{"name":"secret","key":"a"}}}]}]}}' | kc create --validate=false -f - >"$state/cm-secret-reject.log" 2>&1; then
  echo 'Plaintext Secret consumer unexpectedly admitted' >&2; exit 1
fi
grep -F 'Secret consumer authorization or storage unavailable' "$state/cm-secret-reject.log"
for bad in '{"configMapKeyRef":{"name":"config","key":"a","optional":"yes"}}' '{"configMapKeyRef":{"name":"config","key":"a","namespace":"other"}}'; do
  printf '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"cm-invalid"},"spec":{"containers":[{"name":"probe","image":"busybox:1.36.1","env":[{"name":"ENV","valueFrom":%s}]}]}}\n' "$bad" | reject kc create --validate=false -f -
done
echo 'PASS: ConfigMap CRUD, discovery, watch, namespace isolation and strict admission via real kubectl'
