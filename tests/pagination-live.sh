#!/usr/bin/env bash
# Invoked against the disposable authenticated API by integration-api.sh.
set -euo pipefail
work=$1
base=https://127.0.0.1:6443
k="${KUBECTL:-kubectl}"
kc(){ "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
http(){ curl --cacert "$work/api.crt" --header "@$work/auth-header" --max-time 5 -sS -o "$work/page.json" -w '%{http_code}' "$@"; }
for name in page-a page-b page-c; do
  kc create namespace "$name"
  kc label namespace "$name" suite=page
done
# The normal kubectl pager must fetch all chunks, both object JSON and Table.
kc get namespaces -l suite=page --chunk-size=1 -o json | python3 -c 'import json,sys; assert sorted(x["metadata"]["name"] for x in json.load(sys.stdin)["items"])==["page-a","page-b","page-c"]'
kc get namespaces -l suite=page --chunk-size=1 --no-headers | awk '{print $1}' | sort >"$work/page-names"
printf 'page-a\npage-b\npage-c\n' | cmp - "$work/page-names"
path="$base/api/v1/namespaces"
[[ "$(http --get --data-urlencode 'labelSelector=suite=page' --data-urlencode 'limit=1' "$path")" == 200 ]]
cp "$work/page.json" "$work/page-first.json"
token="$(python3 -c 'import json,sys; p=json.load(sys.stdin); assert len(p["items"])==1 and "remainingItemCount" not in p["metadata"];print(p["metadata"]["continue"])' <"$work/page-first.json")"
rv="$(python3 -c 'import json,sys;print(json.load(sys.stdin)["metadata"]["resourceVersion"])' <"$work/page-first.json")"
[[ "$(http --get --data-urlencode 'labelSelector=suite=page' --data-urlencode 'limit=1' --data-urlencode "continue=$token" "$path")" == 200 ]]
cp "$work/page.json" "$work/page-second.json"
token2="$(python3 -c 'import json,sys; p=json.load(sys.stdin); assert len(p["items"])==1;print(p["metadata"]["continue"])' <"$work/page-second.json")"
[[ "$(http --get --data-urlencode 'labelSelector=suite=page' --data-urlencode 'limit=1' --data-urlencode "continue=$token2" "$path")" == 200 ]]
cp "$work/page.json" "$work/page-third.json"
python3 - "$work" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
pages=[json.loads((p/("page-"+x+".json")).read_text()) for x in ("first","second","third")]
assert len({x["metadata"]["resourceVersion"] for x in pages})==1,pages
assert sorted(x["items"][0]["metadata"]["name"] for x in pages)==["page-a","page-b","page-c"]
assert not pages[-1]["metadata"].get("continue"),pages[-1]
PY
# A forged token or altered scope cannot select a different list.
[[ "$(http --get --data-urlencode 'labelSelector=suite=page' --data-urlencode 'limit=1' --data-urlencode "continue=${token}x" "$path")" == 400 ]]
[[ "$(http --get --data-urlencode 'labelSelector=suite=other' --data-urlencode 'limit=1' --data-urlencode "continue=$token" "$path")" == 400 ]]
[[ "$(http --get --data-urlencode 'labelSelector=suite=page' --data-urlencode 'limit=2' --data-urlencode "continue=$token" "$path")" == 400 ]]
[[ "$(http "$path?limit=-1")" == 400 ]]
[[ "$(http "$path?limit=1&limit=2")" == 400 ]]
[[ "$(http "$path?resourceVersionMatch=Exact")" == 400 ]]
[[ "$(http "$path?resourceVersion=0&resourceVersionMatch=Exact")" == 400 ]]
[[ "$(http "$path?resourceVersion=$rv&resourceVersionMatch=Exact")" == 200 ]]
# Mutation invalidates an older snapshot, and stale optimistic updates conflict.
kc get namespace page-a -o json > "$work/stale.json"
old_rv="$(python3 -c 'import json,sys;print(json.load(sys.stdin)["metadata"]["resourceVersion"])' < "$work/stale.json")"
updated="$(python3 -c 'import json,sys;print(json.dumps({"metadata":{"resourceVersion":sys.argv[1],"labels":{"test":"updated"}}}))' "$old_rv")"
stale="$(python3 -c 'import json,sys;print(json.dumps({"metadata":{"resourceVersion":sys.argv[1],"labels":{"test":"stale"}}}))' "$old_rv")"
[[ "$(http -X PATCH -H 'Content-Type: application/merge-patch+json' -d "$updated" "$path/page-a")" == 200 ]]
[[ "$(http -X PATCH -H 'Content-Type: application/merge-patch+json' -d "$stale" "$path/page-a")" == 409 ]]
[[ "$(http -X PUT -H 'Content-Type: application/json' --data-binary "@$work/stale.json" "$path/page-a")" == 409 ]]
[[ "$(http -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"metadata":{"resourceVersion":null,"labels":{"test":"invalid"}}}' "$path/page-a")" == 422 ]]
[[ "$(kc get namespace page-a -o jsonpath='{.metadata.labels.test}')" == updated ]]
[[ "$(http --get --data-urlencode 'labelSelector=suite=page' --data-urlencode 'limit=1' --data-urlencode "continue=$token" "$path")" == 410 ]]
[[ "$(http "$path?resourceVersion=$rv&resourceVersionMatch=Exact")" == 410 ]]
[[ "$(http "$path?resourceVersion=$rv&resourceVersionMatch=NotOlderThan")" == 200 ]]
[[ "$(http "$path?resourceVersion=9223372036854775807&resourceVersionMatch=NotOlderThan")" == 504 ]]
# An unfiltered list includes remainingItemCount only on non-final pages.
[[ "$(http "$path?limit=1")" == 200 ]]
python3 -c 'import json,sys; p=json.load(sys.stdin); assert len(p["items"])==1 and p["metadata"]["remainingItemCount"]>=3 and p["metadata"]["continue"]' <"$work/page.json"
# A stale Scale PUT carries old metadata too: RV must win over metadata
# immutability checks and return Conflict, not 422.
kc create deployment page-scale --image=nginx --replicas=0
scale_path="$base/apis/apps/v1/namespaces/default/deployments/page-scale/scale"
[[ "$(http "$scale_path")" == 200 ]]
cp "$work/page.json" "$work/scale-before.json"
scale_rv="$(python3 -c 'import json,sys;print(json.load(sys.stdin)["metadata"]["resourceVersion"])' <"$work/scale-before.json")"
kc label deployment page-scale revision=changed
[[ "$(http -X PUT -H 'Content-Type: application/json' --data-binary "@$work/scale-before.json" "$scale_path")" == 409 ]]
stale_scale="$(python3 -c 'import json,sys;print(json.dumps({"metadata":{"resourceVersion":sys.argv[1]},"spec":{"replicas":1}}))' "$scale_rv")"
[[ "$(http -X PATCH -H 'Content-Type: application/merge-patch+json' -d "$stale_scale" "$scale_path")" == 409 ]]
[[ "$(kc get deployment page-scale -o jsonpath='{.spec.replicas}')" == 0 ]]
kc delete deployment page-scale
kc delete namespace page-a page-b page-c
echo 'PASS: real kubectl JSON/Table paging, cursor scope/expiry, exact read behavior and optimistic update conflicts'
