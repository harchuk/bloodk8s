#!/usr/bin/env bash
# Actual API/controller/watch integration with no runtime: endpoint views must
# be empty, never synthetic addresses, until real readiness is observed.
set -euo pipefail
work="$1"
base=https://127.0.0.1:6443
k="${KUBECTL:-kubectl}"
kc(){ "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
api(){ curl --cacert "$work/api.crt" --header "@$work/auth-header" --max-time 15 -fsS "$@"; }
kc api-resources --api-group=discovery.k8s.io | grep -F endpointslices
kc explain endpointslices.endpoints --output=plaintext | grep -F 'addresses'
kc get --raw /api/v1 | python3 -c 'import json,sys; r=next(x for x in json.load(sys.stdin)["resources"] if x["name"]=="endpoints");assert set(r["verbs"])=={"get","list","watch"}'
kc get --raw /apis/discovery.k8s.io/v1 | python3 -c 'import json,sys; r=next(x for x in json.load(sys.stdin)["resources"] if x["name"]=="endpointslices");assert set(r["verbs"])=={"get","list","watch"}'
kc create namespace endpoint-check
ep="$base/api/v1/namespaces/endpoint-check/endpoints"
es="$base/apis/discovery.k8s.io/v1/namespaces/endpoint-check/endpointslices"
rv="$(api "$ep" | python3 -c 'import json,sys;print(json.load(sys.stdin)["metadata"]["resourceVersion"])')"
rv2="$(api "$es" | python3 -c 'import json,sys;print(json.load(sys.stdin)["metadata"]["resourceVersion"])')"
api --no-buffer "$ep?watch=true&resourceVersion=$rv&timeoutSeconds=8" >"$work/endpoint-watch.jsonl" & epwatch=$!
api --no-buffer "$es?watch=true&resourceVersion=$rv2&timeoutSeconds=8" >"$work/slice-watch.jsonl" & eswatch=$!
cleanup(){ kill "$epwatch" "$eswatch" 2>/dev/null || true; wait "$epwatch" "$eswatch" 2>/dev/null || true; }
trap cleanup EXIT
sleep .3
kc -n endpoint-check create service clusterip web --tcp=80:8080
uid="$(kc -n endpoint-check get service web -o jsonpath='{.metadata.uid}')"
for _ in $(seq 1 40); do
  if kc -n endpoint-check get endpoints web -o json >"$work/current-endpoints.json" 2>/dev/null &&
     kc -n endpoint-check get endpointslices -l kubernetes.io/service-name=web -o json >"$work/current-slices.json" 2>/dev/null &&
     python3 -c 'import json,sys; assert len(json.load(sys.stdin)["items"])==1' <"$work/current-slices.json"; then break; fi
  sleep .1
done
python3 - "$work" "$uid" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]); uid=sys.argv[2]
e=json.loads((p/"current-endpoints.json").read_text())
s=json.loads((p/"current-slices.json").read_text())["items"]
assert e["metadata"]["ownerReferences"][0]["uid"]==uid
assert not e["subsets"]
assert len(s)==1 and s[0]["addressType"]=="IPv4"
assert not s[0]["endpoints"] and s[0]["metadata"]["ownerReferences"][0]["uid"]==uid
PY
kc -n endpoint-check get endpoints web
kc -n endpoint-check get endpointslices -l kubernetes.io/service-name=web
# API mutation of controller-owned data must fail.
if kc -n endpoint-check patch endpoints web --type=merge -p '{"subsets":[{"addresses":[{"ip":"10.244.0.99"}],"ports":[{"port":80}]}]}' >/dev/null 2>&1; then echo 'Endpoint mutation succeeded' >&2;exit 1;fi
name="$(kc -n endpoint-check get endpointslices -l kubernetes.io/service-name=web -o jsonpath='{.items[0].metadata.name}')"
if kc -n endpoint-check delete endpointslice "$name" --wait=false >/dev/null 2>&1; then echo 'EndpointSlice mutation succeeded' >&2;exit 1;fi
kc -n endpoint-check delete service web
for _ in $(seq 1 40); do
  if kc -n endpoint-check get endpoints,endpointslices -o json | python3 -c 'import json,sys;assert not json.load(sys.stdin)["items"]' 2>/dev/null; then break; fi
  sleep .1
done
kc -n endpoint-check get endpoints,endpointslices -o json | python3 -c 'import json,sys;assert not json.load(sys.stdin)["items"]'
wait "$epwatch" "$eswatch"
python3 - "$work" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
for name,kind in (("endpoint-watch","Endpoints"),("slice-watch","EndpointSlice")):
    events=[json.loads(x) for x in (p/(name+".jsonl")).read_text().splitlines()]
    assert [x["type"] for x in events]==["ADDED","DELETED"],events
    assert all(x["object"]["kind"]==kind for x in events)
    assert events[0]["object"]["metadata"]["uid"]==events[1]["object"]["metadata"]["uid"]
PY
trap - EXIT
kc delete namespace endpoint-check
echo 'PASS: native Endpoints/EndpointSlice discovery, durable empty views, watch and cleanup; mutations denied'
