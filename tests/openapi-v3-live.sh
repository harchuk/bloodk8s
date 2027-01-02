#!/usr/bin/env bash
# Real v3 discovery/schema transport and normal kubectl explain (not v2 fallback).
set -euo pipefail
work=$1
base=https://127.0.0.1:6443
k="${KUBECTL:-kubectl}"
api(){ curl --cacert "$work/api.crt" --header "@$work/auth-header" --max-time 10 -fsS "$@"; }
for path in /openapi/v3 /openapi/v3/api/v1 /openapi/v3/apis/apps/v1 /openapi/v3/apis/rbac.authorization.k8s.io/v1 /openapi/v3/apis/discovery.k8s.io/v1 /openapi/v3/apis/batch/v1 /openapi/v3/apis/storage.k8s.io/v1 /openapi/v3/apis/authorization.k8s.io/v1; do
  [[ "$(curl --cacert "$work/api.crt" -sS -o /dev/null -w '%{http_code}' "$base$path")" == 401 ]]
done
api -D "$work/v3-index.headers" "$base/openapi/v3" >"$work/v3-index.json"
python3 - "$work/v3-index.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
keys={"api/v1","apis/apps/v1","apis/rbac.authorization.k8s.io/v1","apis/discovery.k8s.io/v1","apis/batch/v1","apis/storage.k8s.io/v1","apis/authorization.k8s.io/v1"}
assert set(d["paths"])==keys
for k,v in d["paths"].items():
    assert v["serverRelativeURL"].startswith("/openapi/v3/"+k+"?hash=")
PY
grep -Eiq '^Content-Type: application/json' "$work/v3-index.headers"
for entry in api/v1 apis/apps/v1 apis/rbac.authorization.k8s.io/v1 apis/discovery.k8s.io/v1 apis/batch/v1 apis/storage.k8s.io/v1 apis/authorization.k8s.io/v1; do
  relative="$(python3 -c 'import json,sys;print(json.load(sys.stdin)["paths"][sys.argv[1]]["serverRelativeURL"])' "$entry" <"$work/v3-index.json")"
  label="${entry//\//-}"
  api -D "$work/v3-$label.headers" "$base$relative" >"$work/v3-$label.json"
  grep -Eiq '^Content-Type: application/json' "$work/v3-$label.headers"
  grep -Eiq '^Cache-Control:.*immutable' "$work/v3-$label.headers"
  python3 - "$entry" "$relative" "$work/v3-$label.json" <<'PY'
import hashlib,json,pathlib,sys
group,url,path=sys.argv[1:]
raw=pathlib.Path(path).read_bytes()
assert hashlib.sha256(raw).hexdigest()==url.split("hash=")[1]
doc=json.loads(raw)
assert doc["openapi"]=="3.0.0" and doc["paths"]
assert all(p.startswith("/"+group+"/") for p in doc["paths"])
schemas=doc["components"]["schemas"]
def check_refs(v):
    if isinstance(v,dict):
        if "$ref" in v:
            assert v["$ref"].startswith("#/components/schemas/")
            assert v["$ref"].split("/")[-1] in schemas
        assert not (v.get("in")=="query" and v.get("name")=="fieldValidation")
        for x in v.values(): check_refs(x)
    elif isinstance(v,list):
        for x in v: check_refs(x)
check_refs(doc)
if group=="apis/authorization.k8s.io/v1":
    assert set(doc["paths"])=={"/"+group+"/selfsubjectaccessreviews"}
    assert set(doc["paths"]["/"+group+"/selfsubjectaccessreviews"])=={"post"}
    review=schemas["io.bloodk8s.SelfSubjectAccessReview"]
    assert review["x-kubernetes-group-version-kind"][0]["kind"]=="SelfSubjectAccessReview"
    assert "io.bloodk8s.SelfSubjectAccessReviewList" not in schemas
    assert set(review["properties"]["spec"]["properties"])=={"resourceAttributes"}
    sys.exit(0)
list_operations=[o for methods in doc["paths"].values() for method,o in methods.items() if method=="get" and o["responses"].get("200",{}).get("content",{}).get("application/json",{}).get("schema",{}).get("$ref","").endswith("List")]
assert list_operations and all({"limit","continue","labelSelector","fieldSelector","resourceVersion","resourceVersionMatch"} <= {p["name"] for p in o["parameters"] if p["in"]=="query"} for o in list_operations)
kind={"api/v1":"Pod","apis/apps/v1":"Deployment","apis/rbac.authorization.k8s.io/v1":"Role","apis/discovery.k8s.io/v1":"EndpointSlice","apis/batch/v1":"Job","apis/storage.k8s.io/v1":"StorageClass"}[group]
assert "io.bloodk8s."+kind in schemas
assert schemas["io.bloodk8s."+kind]["x-kubernetes-group-version-kind"][0]["kind"]==kind
assert "continue" in schemas["io.bloodk8s."+kind+"List"]["properties"]["metadata"]["properties"]
PY
  code="$(curl --cacert "$work/api.crt" --header "@$work/auth-header" -sS -o /dev/null -D "$work/v3-redirect.headers" -w '%{http_code}' "$base/openapi/v3/$entry?hash=stale")"
  [[ "$code" == 301 ]]
  grep -Fqi "Location: $relative" "$work/v3-redirect.headers"
done
# No fabricated v3 protobuf response. v2 protobuf remains tested via kubectl
# manifest validation elsewhere in integration-api.sh.
for media in 'application/com.github.proto-openapi.spec.v3@v1.0+protobuf' 'application/json;q=0,*/*;q=1'; do
  [[ "$(curl --cacert "$work/api.crt" --header "@$work/auth-header" -sS -H "Accept: $media" -o /dev/null -w '%{http_code}' "$base/openapi/v3/api/v1")" == 406 ]]
done
"$k" --request-timeout=10s --cache-dir="$work/v3-explain-cache" -v=6 explain pod.spec.containers --output=plaintext >"$work/v3-explain.txt" 2>"$work/v3-explain.trace"
grep -F 'Container image, command' "$work/v3-explain.txt"
grep -F '/openapi/v3/api/v1?' "$work/v3-explain.trace"
if grep -q '/openapi/v2' "$work/v3-explain.trace"; then
  echo 'kubectl explain unexpectedly fell back to v2' >&2; exit 1
fi
"$k" --request-timeout=10s --cache-dir="$work/v3-explain-cache" explain deployment.spec.strategy --output=plaintext | grep -F 'RollingUpdate'
"$k" --request-timeout=10s --cache-dir="$work/v3-explain-cache" explain role.rules --output=plaintext | grep -F 'Explicit group'
echo 'PASS: real OpenAPI v3 discovery and content-hashed group JSON, client explain without v2 fallback'
