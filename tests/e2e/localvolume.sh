#!/usr/bin/env bash
localvolume_e2e(){
  check 'Real retained local volume, CRI bind mount and Pod replacement'
  kubec create -f - <<'JSON'
{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"volume-live"},"spec":{"accessModes":["ReadWriteOnce"],"storageClassName":"bloodk8s-local","resources":{"requests":{"storage":"1Mi"}}}}
JSON
  local claim_uid pv path
  claim_uid="$(kubec get pvc volume-live -o jsonpath='{.metadata.uid}')"
  wait_for 60 'claim actually provisioned and bound' sh -c 'kubectl --request-timeout=10s get pvc volume-live -o json | jq -e ".status.phase==\"Bound\" and (.spec.volumeName|length>0)"'
  pv="$(kubec get pvc volume-live -o jsonpath='{.spec.volumeName}')"
  path="$(kubec get pv "$pv" -o jsonpath='{.spec.local.path}')"
  [[ "$path" == "$BLOODK8S_LOCAL_VOLUME_ROOT/"*/data && -d "$path" && ! -L "$path" ]]
  kubec get pv "$pv" -o json | jq -e --arg uid "$claim_uid" '.status.phase=="Bound" and .spec.claimRef.uid==$uid and .spec.claimRef.namespace=="default" and .spec.persistentVolumeReclaimPolicy=="Retain"'
  pod_with_volume(){
    local readonly="$1"
    cat <<JSON | kubec create -f -
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"volume-pod-live"},"spec":{"volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"volume-live","readOnly":$readonly}}],"containers":[{"name":"volume","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","exec sleep 3600"],"volumeMounts":[{"name":"data","mountPath":"/mnt/data"}]}]}}
JSON
  }
  local_volume_id(){
    kubec get pod volume-pod-live -o json | jq -er '[.status.containerStatuses[]|select(.name=="volume")|.containerID|select(startswith("containerd://"))|ltrimstr("containerd://")|select(test("^[0-9a-f]{64}$"))] | if length==1 then .[0] else error("missing exact CRI id") end'
  }
  volume_running(){
    local id
    id="$(local_volume_id)" || return 1
    runtime_running "$id" && kubec get pod volume-pod-live -o json | jq -e '.status.phase=="Running" and .status.containerStatuses[0].ready==true'
  }
  volume_removed(){
    cri pods -o json | jq -e '[.items[]?|select(.metadata.name=="volume-pod-live")]|length==0' &&
      cri ps -a -o json | jq -e '[.containers[]?|select(.labels["io.kubernetes.pod.name"]=="volume-pod-live")]|length==0'
  }
  pod_with_volume false
  wait_for 180 'real writable volume attached to Running container' volume_running
  local firstid firstuid secondid
  firstid="$(local_volume_id)"
  firstuid="$(kubec get pod volume-pod-live -o jsonpath='{.metadata.uid}')"
  cri exec --sync "$firstid" sh -c 'echo preserved-by-volume >/mnt/data/marker'
  grep -Fx preserved-by-volume "$path/marker"
  if kubec delete pvc volume-live --wait=false; then die 'PVC deletion while in use unexpectedly allowed'; fi
  kubec delete pod volume-pod-live --wait=false
  wait_for 90 'old Pod and mount removed by actual containerd' volume_removed
  pod_with_volume true
  wait_for 180 'replacement Pod mounts same retained data read-only' volume_running
  secondid="$(local_volume_id)"
  [[ "$firstid" != "$secondid" && "$firstuid" != "$(kubec get pod volume-pod-live -o jsonpath='{.metadata.uid}')" ]]
  cri exec --sync "$secondid" cat /mnt/data/marker | grep -Fx preserved-by-volume
  cri exec --sync "$secondid" sh -c 'if echo forbidden >/mnt/data/marker 2>/dev/null; then exit 1; fi; cat /mnt/data/marker' | grep -Fx preserved-by-volume
  kubec delete pod volume-pod-live --wait=false
  wait_for 90 'replacement mount reclaimed' volume_removed
  kubec delete pvc volume-live --wait=false
  volume_released(){ kubec get pv "$pv" -o json | jq -e '.status.phase=="Released"'; }
  wait_for 60 'Retain metadata becomes Released after claim removal' volume_released
  grep -Fx preserved-by-volume "$path/marker"
}
