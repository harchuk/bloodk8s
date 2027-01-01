#!/usr/bin/env bash
statefulsets_e2e() {
  check 'StatefulSet actual stable ordinal Pod identity, DNS, scale and rollout'
  kubec create -f - <<'JSON'
{"apiVersion":"v1","kind":"Service","metadata":{"name":"sts-peers"},"spec":{"clusterIP":"None","selector":{"app":"sts-live"},"ports":[{"name":"http","port":80,"targetPort":8080}]}}
JSON
  kubec create -f - <<'JSON'
{"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"sts-live"},"spec":{"serviceName":"sts-peers","replicas":2,"selector":{"matchLabels":{"app":"sts-live"}},"template":{"metadata":{"labels":{"app":"sts-live"}},"spec":{"containers":[{"name":"probe","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","mkdir -p /tmp/www; hostname >/tmp/www/index.html; exec httpd -f -p 8080 -h /tmp/www"],"ports":[{"name":"http","containerPort":8080}]}]}}}}
JSON
  stateful_ready() {
    local count="$1" p cid
    kubec get sts sts-live -o json | jq -e --argjson count "$count" '.status.replicas==$count and .status.readyReplicas==$count and .status.updatedReplicas==$count and .status.currentRevision==.status.updateRevision' || return 1
    p="$(kubec get pods -l app=sts-live -o json)" || return 1
    jq -e --argjson count "$count" '.items|length==$count and all(.[];.status.phase=="Running" and .spec.hostname==.metadata.name and .spec.subdomain=="sts-peers" and .status.containerStatuses[0].ready==true)' <<<"$p" || return 1
    for i in $(seq 0 $((count-1))); do
      cid="$(exact_container_id "sts-live-$i" probe)" || return 1
      cri inspect "$cid" | jq -e '.status.state=="CONTAINER_RUNNING"' || return 1
      cri exec --sync "$cid" hostname | grep -Fx "sts-live-$i" || return 1
    done
  }
  wait_for 240 'ordered StatefulSet starts two genuinely Ready ordinal containers' stateful_ready 2
  stateful_dns() {
    local id ip0 ip1 out
    id="$(exact_container_id sts-live-0 probe)" || return 1
    ip0="$(kubec get pod sts-live-0 -o jsonpath='{.status.podIP}')" || return 1
    ip1="$(kubec get pod sts-live-1 -o jsonpath='{.status.podIP}')" || return 1
    out="$(cri exec --sync "$id" nslookup -type=A sts-live-0.sts-peers.default.svc.cluster.local. 10.244.0.1 2>&1)" || return 1
    grep -Fq "$ip0" <<<"$out" || return 1
    out="$(cri exec --sync "$id" nslookup -type=A sts-live-1.sts-peers.default.svc.cluster.local. 10.244.0.1 2>&1)" || return 1
    grep -Fq "$ip1" <<<"$out" &&
      cri exec --sync "$id" wget -qO- http://sts-live-1.sts-peers.default.svc.cluster.local:8080/ 2>/dev/null | grep -Fx sts-live-1
  }
  wait_for 60 'stable ordinal FQDN reaches actual peer container' stateful_dns
  local old0 old1 oldcid
  old0="$(kubec get pod sts-live-0 -o jsonpath='{.metadata.uid}')"
  old1="$(kubec get pod sts-live-1 -o jsonpath='{.metadata.uid}')"
  oldcid="$(exact_container_id sts-live-1 probe)"
  kubec delete pod sts-live-1 --wait=false
  same_ordinal() {
    stateful_ready 2 &&
      [[ "$(kubec get pod sts-live-0 -o jsonpath='{.metadata.uid}')" == "$old0" ]] &&
      [[ "$(kubec get pod sts-live-1 -o jsonpath='{.metadata.uid}')" != "$old1" ]] &&
      cri ps -a -o json | jq -e --arg id "$oldcid" '[.containers[]?|select(.id==$id)]|length==0' &&
      stateful_dns
  }
  wait_for 180 'same ordinal name and DNS now refer to genuine new Pod UID, old CRI removed' same_ordinal
  old1="$(kubec get pod sts-live-1 -o jsonpath='{.metadata.uid}')"
  oldcid="$(exact_container_id sts-live-1 probe)"
  kubec scale sts sts-live --replicas=1
  scaled_down() {
    stateful_ready 1 && [[ "$(kubec get pod sts-live-0 -o jsonpath='{.metadata.uid}')" == "$old0" ]] &&
      cri ps -a -o json | jq -e --arg id "$oldcid" '[.containers[]?|select(.id==$id)]|length==0'
  }
  wait_for 90 'scale-down retires highest ordinal, preserves lower UID and reclaims CRI' scaled_down
  kubec scale sts sts-live --replicas=2
  wait_for 180 'scale-up restores second stable ordinal and DNS' same_ordinal
  old0="$(kubec get pod sts-live-0 -o jsonpath='{.metadata.uid}')"
  old1="$(kubec get pod sts-live-1 -o jsonpath='{.metadata.uid}')"
  kubec patch sts sts-live --type=strategic -p '{"spec":{"template":{"spec":{"containers":[{"name":"probe","command":["sh","-c","mkdir -p /tmp/www; hostname >/tmp/www/index.html; echo revision-two >>/tmp/www/index.html; exec httpd -f -p 8080 -h /tmp/www"]}]}}}}'
  stateful_updated() {
    stateful_ready 2 &&
      [[ "$(kubec get pod sts-live-0 -o jsonpath='{.metadata.uid}')" != "$old0" ]] &&
      [[ "$(kubec get pod sts-live-1 -o jsonpath='{.metadata.uid}')" != "$old1" ]] &&
      cri exec --sync "$(exact_container_id sts-live-0 probe)" wget -qO- http://sts-live-1.sts-peers.default.svc.cluster.local:8080/ 2>/dev/null | grep -Fx revision-two
  }
  wait_for 240 'ordered rolling replacement uses new UIDs but stable names and real updated traffic' stateful_updated
  kubec delete sts sts-live --wait=false
  kubec delete svc sts-peers
  stateful_clean() {
    kubec get pods -l app=sts-live -o json | jq -e '.items|length==0' &&
      cri pods -o json | jq -e '[.items[]?|select(.metadata.name|startswith("sts-live-"))]|length==0' &&
      cri ps -a -o json | jq -e '[.containers[]?|select((.labels["io.kubernetes.pod.name"] // "")|startswith("sts-live-"))]|length==0'
  }
  wait_for 90 'StatefulSet cascade releases actual runtime resources' stateful_clean
}
