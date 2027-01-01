#!/usr/bin/env bash
stateful_claims_e2e(){
  check 'StatefulSet per-ordinal local persistent filesystem data'
  kubec create -f - <<'JSON'
{"apiVersion":"v1","kind":"Service","metadata":{"name":"claim-peers"},"spec":{"clusterIP":"None","selector":{"app":"claim-sts-live"}}}
JSON
  kubec create -f - <<'JSON'
{"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"claim-sts-live"},"spec":{"serviceName":"claim-peers","replicas":2,"selector":{"matchLabels":{"app":"claim-sts-live"}},"template":{"metadata":{"labels":{"app":"claim-sts-live"}},"spec":{"containers":[{"name":"disk","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","exec sleep 3600"],"volumeMounts":[{"name":"disk","mountPath":"/data"}]}]}},"volumeClaimTemplates":[{"metadata":{"name":"disk"},"spec":{"storageClassName":"bloodk8s-local","accessModes":["ReadWriteOnce"],"resources":{"requests":{"storage":"1Mi"}}}}]}}
JSON
  stateful_disk_id(){
    kubec get pod "claim-sts-live-$1" -o json | jq -er '[.status.containerStatuses[]?|select(.name=="disk")|.containerID|select(startswith("containerd://"))|ltrimstr("containerd://")|select(test("^[0-9a-f]{64}$"))] | if length==1 then .[0] else error("missing exact container ID") end'
  }
  stateful_claims_ready(){
    local want="$1" number id
    kubec get sts claim-sts-live -o json | jq -e --argjson replicas "$want" '.status.readyReplicas==$replicas and .status.replicas==$replicas' || return 1
    for ((number=0;number<want;number++)); do
      id="$(stateful_disk_id "$number")" || return 1
      runtime_running "$id" || return 1
      kubec get pvc "disk-claim-sts-live-$number" -o json | jq -e '.status.phase=="Bound" and (.spec.volumeName|length>0)' || return 1
    done
  }
  wait_for 240 'two actual Running Pod volumes individually bound' stateful_claims_ready 2
  local p0 p1 uid0 uid1 cid0 cid1 marker0 marker1
  p0="$(kubec get pvc disk-claim-sts-live-0 -o jsonpath='{.spec.volumeName}')"
  p1="$(kubec get pvc disk-claim-sts-live-1 -o jsonpath='{.spec.volumeName}')"
  uid0="$(kubec get pvc disk-claim-sts-live-0 -o jsonpath='{.metadata.uid}')"
  uid1="$(kubec get pvc disk-claim-sts-live-1 -o jsonpath='{.metadata.uid}')"
  [[ "$p0" != "$p1" && "$uid0" != "$uid1" ]]
  marker0="$(kubec get pv "$p0" -o jsonpath='{.spec.local.path}')/marker"
  marker1="$(kubec get pv "$p1" -o jsonpath='{.spec.local.path}')/marker"
  cid0="$(stateful_disk_id 0)"; cid1="$(stateful_disk_id 1)"
  cri exec --sync "$cid0" sh -c 'echo zero >/data/marker'
  cri exec --sync "$cid1" sh -c 'echo one >/data/marker'
  grep -Fx zero "$marker0"; grep -Fx one "$marker1"
  kubec scale sts claim-sts-live --replicas=1
  ordinal_retired(){
    stateful_claims_ready 1 &&
      cri ps -a -o json | jq -e --arg previous "$cid1" '[.containers[]?|select(.id==$previous)]|length==0' &&
      cri pods -o json | jq -e '[.items[]?|select(.metadata.name=="claim-sts-live-1")]|length==0'
  }
  wait_for 90 'highest ordinal and its actual CRI runtime retired while lower remains Ready' ordinal_retired
  [[ "$(kubec get pvc disk-claim-sts-live-1 -o jsonpath='{.metadata.uid}')" == "$uid1" ]]
  grep -Fx one "$marker1"
  kubec scale sts claim-sts-live --replicas=2
  wait_for 180 'restored ordinal picks up same retained disk' stateful_claims_ready 2
  [[ "$(stateful_disk_id 1)" != "$cid1" ]]
  [[ "$(kubec get pvc disk-claim-sts-live-1 -o jsonpath='{.metadata.uid}')" == "$uid1" ]]
  cri exec --sync "$(stateful_disk_id 1)" cat /data/marker | grep -Fx one
  cri exec --sync "$(stateful_disk_id 0)" cat /data/marker | grep -Fx zero
  kubec delete sts claim-sts-live --wait=false
  kubec delete svc claim-peers
  claims_runtime_gone(){
    kubec get pods -l app=claim-sts-live -o json | jq -e '.items|length==0' &&
      cri pods -o json | jq -e '[.items[]?|select(.metadata.name|startswith("claim-sts-live-"))]|length==0' &&
      cri ps -a -o json | jq -e '[.containers[]?|select((.labels["io.kubernetes.pod.name"] // "")|startswith("claim-sts-live-"))]|length==0'
  }
  wait_for 90 'StatefulSet deletion removes actual runtime but retains claims' claims_runtime_gone
  [[ "$(kubec get pvc disk-claim-sts-live-0 -o jsonpath='{.metadata.uid}')" == "$uid0" ]]
  [[ "$(kubec get pvc disk-claim-sts-live-1 -o jsonpath='{.metadata.uid}')" == "$uid1" ]]
  grep -Fx zero "$marker0"; grep -Fx one "$marker1"
  kubec delete pvc disk-claim-sts-live-0 disk-claim-sts-live-1 --wait=false
  released_claims(){
    for pv in "$p0" "$p1"; do
      [[ "$(kubec get pv "$pv" -o jsonpath='{.status.phase}')" == Released ]] || return 1
    done
  }
  wait_for 60 'claim deletion releases both PVs without deleting retained bytes' released_claims
  grep -Fx zero "$marker0"; grep -Fx one "$marker1"
}
