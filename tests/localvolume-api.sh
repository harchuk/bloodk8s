#!/usr/bin/env bash
# Real native API, without a runtime owner or containerd. No fake Bound.
set -euo pipefail
state=${1:?}
phase=${2:-initial}
[[ "${BLOODK8S_STATE_DIR:-}" == "$state" ]]
k=${KUBECTL:-kubectl}
kc(){ "$k" --request-timeout=10s --cache-dir="$state/cache" "$@"; }
ns=pvc-api
if [[ "$phase" == after-restart ]]; then
  [[ "$(kc get pvc disk -n "$ns" -o jsonpath='{.metadata.uid}')" == "$(cat "$state/pvc-before")" ]]
  [[ "$(kc get pvc disk -n "$ns" -o jsonpath='{.status.phase}')" == Pending ]]
  kc delete pod use-disk -n "$ns" --wait=false
  kc delete pvc disk -n "$ns" --wait=false
  kc delete namespace "$ns" --wait=false
  echo 'PASS: Pending claim identity survives native restart; API cleanup'
  exit
fi
for _ in $(seq 1 30); do
  if kc get sc bloodk8s-local -o jsonpath='{.reclaimPolicy}' 2>/dev/null | grep -Fx Retain; then break; fi
  sleep .25
done
kc get sc bloodk8s-local -o json | python3 -c 'import json,sys; s=json.load(sys.stdin); assert s["volumeBindingMode"]=="Immediate" and s["allowVolumeExpansion"]==False'
kc api-resources --api-group=storage.k8s.io -o name | grep -Fx storageclasses.storage.k8s.io
kc get --raw /openapi/v3/apis/storage.k8s.io/v1 | python3 -c 'import json,sys; s=json.load(sys.stdin); assert "/apis/storage.k8s.io/v1/storageclasses" in s["paths"]'
kc create namespace "$ns"
claim='{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"disk"},"spec":{"accessModes":["ReadWriteOnce"],"storageClassName":"bloodk8s-local","resources":{"requests":{"storage":"1Mi"}}}}'
printf '%s' "$claim" | kc create -n "$ns" -f -
kc get pvc disk -n "$ns" -o jsonpath='{.metadata.uid}' >"$state/pvc-before"
kc get pvc disk -n "$ns" -o json | python3 -c 'import json,sys; p=json.load(sys.stdin); assert p["status"]["phase"]=="Pending" and not p["spec"].get("volumeName")'
kc get pv -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]'
reject(){ if "$@" >"$state/pvc-reject" 2>&1; then cat "$state/pvc-reject"; return 1; fi; }
reject kc patch pvc disk -n "$ns" --type=merge -p '{"spec":{"volumeName":"someone-else"}}'
reject kc patch pvc disk -n "$ns" --type=merge -p '{"spec":{"resources":{"requests":{"storage":"2Mi"}}}}'
reject kc patch pvc disk -n "$ns" --type=merge -p '{"status":{"phase":"Bound"}}'
kc label pvc disk -n "$ns" marker=updated
kc create -n "$ns" -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"use-disk"},"spec":{"volumes":[{"name":"storage","persistentVolumeClaim":{"claimName":"disk"}}],"containers":[{"name":"app","image":"busybox","volumeMounts":[{"name":"storage","mountPath":"/data"}]}]}}
JSON
kc get pod use-disk -n "$ns" -o json | python3 -c 'import json,sys; p=json.load(sys.stdin); assert p["status"]["phase"]=="Pending" and not p["spec"].get("nodeName")'
reject kc delete pvc disk -n "$ns" --wait=false
reject kc create -n "$ns" --validate=false -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"unsafe"},"spec":{"volumes":[{"name":"storage","hostPath":{"path":"/"}}],"containers":[{"name":"app","image":"busybox","volumeMounts":[{"name":"storage","mountPath":"/data"}]}]}}
JSON
reject kc create -n "$ns" --validate=false -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"unsafe"},"spec":{"volumes":[{"name":"storage","persistentVolumeClaim":{"claimName":"disk"}}],"containers":[{"name":"app","image":"busybox","volumeMounts":[{"name":"storage","mountPath":"/proc"}]}]}}
JSON
reject kc create -n "$ns" --validate=false -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"unsafe"},"spec":{"volumes":[{"name":"storage","secret":{"secretName":"secret"}}],"containers":[{"name":"app","image":"busybox","volumeMounts":[{"name":"storage","mountPath":"/data"}]}]}}
JSON
echo 'PASS: Real StorageClass/PVC API, Pending without runtime owner, strict mounts, spec/status immutability and claim in-use protection'
