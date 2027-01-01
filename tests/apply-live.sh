#!/usr/bin/env bash
# Real client-side apply against the native API. No runtime required (replicas=0).
set -euo pipefail
work="${1:?state dir}"
k="${KUBECTL:-kubectl}"
kc(){ "$k" --request-timeout=15s "$@"; }
manifest="$work/apply-deploy.json"
kc create namespace apply-check
cat >"$manifest" <<'JSON'
{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"apply-probe","namespace":"apply-check","labels":{"test":"before"}},"spec":{"replicas":0,"selector":{"matchLabels":{"app":"apply-probe"}},"template":{"metadata":{"labels":{"app":"apply-probe"}},"spec":{"containers":[{"name":"main","image":"nginx:1.26","env":[{"name":"A","value":"one"},{"name":"B","value":"two"}]},{"name":"helper","image":"busybox:1.36"}]}}}}
JSON
kc apply -f "$manifest"
# Independent writer adds live-only environment data and metadata.
kc -n apply-check patch deployment apply-probe --type=strategic -p '{"metadata":{"annotations":{"other":"preserve"}},"spec":{"template":{"spec":{"containers":[{"name":"main","env":[{"name":"LIVE","value":"outside-apply"}]}]}}}}'
uid="$(kc -n apply-check get deployment apply-probe -o jsonpath='{.metadata.uid}')"
python3 - "$manifest" <<'PY'
import json,sys
p=sys.argv[1]
d=json.load(open(p))
d["metadata"]["labels"]["test"]="after"
c=d["spec"]["template"]["spec"]["containers"][0]
c.update(image="nginx:1.27",env=[{"name":"C","value":"three"},{"name":"B","value":"updated"}])
d["spec"]["template"]["spec"]["containers"]=[c]
with open(p,"w") as f:json.dump(d,f)
PY
kc apply -f "$manifest"
kc -n apply-check get deployment apply-probe -o json > "$work/applied.json"
python3 - "$work/applied.json" "$uid" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]));m=d["metadata"]
assert m["uid"]==sys.argv[2] and m["labels"]["test"]=="after" and m["annotations"]["other"]=="preserve",d
c=d["spec"]["template"]["spec"]["containers"]
assert len(c)==1 and c[0]["name"]=="main" and c[0]["image"]=="nginx:1.27",c
assert c[0]["env"]==[{"name":"C","value":"three"},{"name":"B","value":"updated"},{"name":"LIVE","value":"outside-apply"}],c
PY
kc apply -f "$manifest"
kc -n apply-check get deployment apply-probe -o json > "$work/reapplied.json"
python3 - "$work/applied.json" "$work/reapplied.json" <<'PYTEST'
import json,sys
a,b=[json.load(open(p)) for p in sys.argv[1:]]
assert a["spec"]==b["spec"],(a["spec"],b["spec"])
assert a["metadata"]["uid"]==b["metadata"]["uid"]
assert a["metadata"]["generation"]==b["metadata"]["generation"],(a["metadata"],b["metadata"])
PYTEST
if kc -n apply-check patch deployment apply-probe --type=strategic -p '{"metadata":{"resourceVersion":"1"},"spec":{"replicas":1}}' > "$work/apply-error" 2>&1; then echo "Stale strategic patch accepted"; exit 1; fi
grep -i 'conflict\|stale resourceVersion' "$work/apply-error"
if kc -n apply-check patch deployment apply-probe --type=strategic -p '{"spec":{"$unknown":true}}' > "$work/apply-error" 2>&1; then echo "Unknown directive accepted"; exit 1; fi
grep -i 'invalid' "$work/apply-error"
if kc apply --server-side -f "$manifest" > "$work/apply-error" 2>&1; then echo "Unimplemented SSA accepted"; exit 1; fi
grep -i 'unsupported\|media type\|Server-side apply not available' "$work/apply-error"
# JSON merge operations still work and do not mutate unaffected fields.
test "$(kc -n apply-check get deployment apply-probe -o jsonpath='{.spec.replicas}')" = 0
test "$(kc -n apply-check get deployment apply-probe -o jsonpath='{.metadata.uid}')" = "$uid"
kc delete -f "$manifest" --wait=false
if kc -n apply-check get deployment apply-probe >/dev/null 2>&1; then echo "Deployment still exists"; exit 1; fi
# Deployment deletion is acknowledged before the ownership controller has
# removed its ReplicaSet/Pods. Wait for real reconciliation, not a fixed sleep.
apply_children_gone() {
  kc -n apply-check get pods,replicasets -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]'
}
for _ in $(seq 1 40); do
  if apply_children_gone >/dev/null 2>&1; then break; fi
  sleep 0.25
done
apply_children_gone
kc delete namespace apply-check --wait=false
echo "PASS: native kubectl client-side apply, keyed strategic merge, repeat, conflicts and delete"
