#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
state=${1:?}
phase=${2:-initial}
[[ "${BLOODK8S_STATE_DIR:-}" == "$state" ]]
k=${KUBECTL:-kubectl}
kc(){ "$k" --request-timeout=10s --cache-dir="$state/cache" "$@"; }
ns=stateful-claims-api
wait_count(){
  local kind="$1" want="$2"
  for _ in $(seq 1 40); do
    if kc get "$kind" -n "$ns" -o json | python3 -c 'import json,sys; assert len(json.load(sys.stdin)["items"])==int(sys.argv[1])' "$want" 2>/dev/null; then return; fi
    sleep .25
  done
  return 1
}
if [[ "$phase" == after-restart ]]; then
  wait_count pvc 2
  [[ "$(kc get pvc disk-set-1 -n "$ns" -o jsonpath='{.metadata.uid}')" == "$(cat "$state/sts-claim-before")" ]]
  kc delete sts set -n "$ns" --wait=false
  wait_count pods 0
  wait_count pvc 2
  kc delete pvc disk-set-0 disk-set-1 -n "$ns" --wait=false
  kc delete svc peers -n "$ns"
  wait_count endpoints 0
  wait_count endpointslices 0
  kc delete namespace "$ns" --wait=false
  echo 'PASS: ordinal claim preserved through actual native restart and StatefulSet deletion'
  exit
fi
kc create namespace "$ns"
kc create -n "$ns" -f - <<'JSON'
{"apiVersion":"v1","kind":"Service","metadata":{"name":"peers"},"spec":{"clusterIP":"None","selector":{"app":"set"}}}
JSON
cat >"$state/sts-claim.json" <<'JSON'
{"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"set"},"spec":{"serviceName":"peers","replicas":2,"podManagementPolicy":"Parallel","selector":{"matchLabels":{"app":"set"}},"persistentVolumeClaimRetentionPolicy":{"whenDeleted":"Retain","whenScaled":"Retain"},"template":{"metadata":{"labels":{"app":"set"}},"spec":{"containers":[{"name":"app","image":"busybox:1.36.1","volumeMounts":[{"name":"disk","mountPath":"/data"}]}]}},"volumeClaimTemplates":[{"metadata":{"name":"disk"},"spec":{"storageClassName":"bloodk8s-local","accessModes":["ReadWriteOnce"],"resources":{"requests":{"storage":"1Mi"}}}}]}}
JSON
# API must refuse Delete policy and a forged reserved claim annotation.
reject(){ if "$@" >"$state/sts-claim-denied" 2>&1; then cat "$state/sts-claim-denied"; return 1; fi; }
python3 - "$state/sts-claim.json" <<'PY' | reject kc create --validate=false -n "$ns" -f -
import json,sys
d=json.load(open(sys.argv[1]));d["spec"]["persistentVolumeClaimRetentionPolicy"]["whenScaled"]="Delete";print(json.dumps(d))
PY
reject kc create --validate=false -n "$ns" -f - <<'JSON'
{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"forged","annotations":{"bloodk8s.io/statefulset-uid":"fake","bloodk8s.io/statefulset-claim-slot":"disk/0"}},"spec":{"storageClassName":"bloodk8s-local","accessModes":["ReadWriteOnce"],"resources":{"requests":{"storage":"1Mi"}}}}
JSON
# An occupied claim name may not be adopted by the controller.
kc create -n "$ns" -f - <<'JSON'
{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"disk-set-1"},"spec":{"storageClassName":"bloodk8s-local","accessModes":["ReadWriteOnce"],"resources":{"requests":{"storage":"1Mi"}}}}
JSON
collision_uid="$(kc get pvc disk-set-1 -n "$ns" -o jsonpath='{.metadata.uid}')"
kc create -n "$ns" -f "$state/sts-claim.json"
wait_count pods 1
wait_count pvc 2
[[ "$(kc get pvc disk-set-1 -n "$ns" -o jsonpath='{.metadata.uid}')" == "$collision_uid" ]]
for _ in $(seq 1 30); do
 if [[ "$(kc get sts set -n "$ns" -o jsonpath='{.status.conditions[0].reason}')" == PVCNameCollision ]]; then break;fi
 sleep .25
done
[[ "$(kc get sts set -n "$ns" -o jsonpath='{.status.conditions[0].reason}')" == PVCNameCollision ]]
# Resolve the explicit fixture conflict, controller now allocates its own UID.
kc delete pvc disk-set-1 -n "$ns" --wait=false
wait_count pods 2
wait_count pvc 2
[[ "$(kc get pvc disk-set-1 -n "$ns" -o jsonpath='{.metadata.uid}')" != "$collision_uid" ]]
kc get pvc disk-set-1 -n "$ns" -o jsonpath='{.metadata.uid}' >"$state/sts-claim-before"
for i in 0 1; do
  [[ "$(kc get pvc "disk-set-$i" -n "$ns" -o jsonpath='{.status.phase}')" == Pending ]]
  [[ "$(kc get pod "set-$i" -n "$ns" -o jsonpath='{.spec.volumes[0].persistentVolumeClaim.claimName}')" == "disk-set-$i" ]]
  [[ "$(kc get pvc "disk-set-$i" -n "$ns" -o jsonpath='{.metadata.annotations.bloodk8s\.io/statefulset-uid}')" == "$(kc get sts set -n "$ns" -o jsonpath='{.metadata.uid}')" ]]
done
reject kc patch pvc disk-set-1 -n "$ns" --type=merge -p '{"metadata":{"annotations":{"bloodk8s.io/statefulset-uid":"forged"}}}'
# Grant only explicit PVC reads/watch in this namespace. No cluster PV or
# StorageClass details and no mutation rights should leak through the grant.
bash "$root/scripts/auth-readers.sh" add-rbac pvc-reader
bash "$root/scripts/kubeconfig.sh" pvc-reader >"$state/pvc-reader-kubeconfig"
reader(){ "$k" --kubeconfig "$state/pvc-reader-kubeconfig" --request-timeout=10s --cache-dir="$state/pvc-reader-cache" "$@"; }
denied(){ if reader "$@" >"$state/pvc-reader-denied" 2>&1; then return 1; fi; grep -qi forbidden "$state/pvc-reader-denied"; }
denied get pvc disk-set-0 -n "$ns"
kc create role pvc-view -n "$ns" --verb=get,list,watch --resource=persistentvolumeclaims
kc create rolebinding pvc-view -n "$ns" --role=pvc-view --user=pvc-reader
reader get pvc disk-set-0 -n "$ns" -o name | grep -Fx persistentvolumeclaim/disk-set-0
reader get --raw "/api/v1/namespaces/$ns/persistentvolumeclaims?watch=true&timeoutSeconds=1" | python3 -c 'import json,sys; events=[json.loads(x) for x in sys.stdin if x.strip()]; assert len(events)>=2 and all(x["object"]["metadata"]["namespace"]=="stateful-claims-api" for x in events)'
denied get pvc -n default
denied get pv
denied get sc
denied patch pvc disk-set-0 -n "$ns" --type=merge -p '{"metadata":{"labels":{"forbidden":"true"}}}'
kc delete rolebinding pvc-view -n "$ns"
kc delete role pvc-view -n "$ns"
bash "$root/scripts/auth-readers.sh" remove pvc-reader

reject kc patch sts set -n "$ns" --type=merge -p '{"spec":{"volumeClaimTemplates":[]}}'
kc scale sts set -n "$ns" --replicas=1
wait_count pods 1
wait_count pvc 2
kc scale sts set -n "$ns" --replicas=2
wait_count pods 2
[[ "$(kc get pvc disk-set-1 -n "$ns" -o jsonpath='{.metadata.uid}')" == "$(cat "$state/sts-claim-before")" ]]
echo 'PASS: actual StatefulSet ordinal claim creation, no adoption, protected identity, Retain scaling; no fake bound data'
