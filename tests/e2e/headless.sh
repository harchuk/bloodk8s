#!/usr/bin/env bash
exact_container_id() {
  local pod="$1" name="$2"
  kubec get pod "$pod" -n default -o json | jq -er --arg name "$name" '
    [.status.containerStatuses[] | select(.name==$name) |
    .containerID | select(type=="string" and startswith("containerd://")) | ltrimstr("containerd://") | select(test("^[0-9a-f]{64}$"))] |
    if length==1 then .[0] else error("Expected one exact CRI container ID") end'
}
headless_e2e() {
  check 'Headless Service real Pod A/SRV, sandbox hostname, traffic and deletion'
  kubec create -f - <<'JSON'
{"apiVersion":"v1","kind":"Service","metadata":{"name":"peers-live"},"spec":{"clusterIP":"None","selector":{"app":"peers-live"},"ports":[{"name":"http","port":80,"targetPort":8080}]}}
JSON
  headless_peer() {
    local name="$1" marker="$2"
    # These fixed test identifiers are safe JSON literals.
    cat <<JSON | kubec create -f -
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"$name","labels":{"app":"peers-live"}},"spec":{"hostname":"$name","subdomain":"peers-live","containers":[{"name":"web","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","mkdir -p /tmp/www; echo $marker >/tmp/www/index.html; exec httpd -f -p 8080 -h /tmp/www"],"ports":[{"name":"web","containerPort":8080}]}]}}
JSON
  }
  headless_peer peer-live-0 peer0-live
  headless_peer peer-live-1 peer1-live
  headless_ready() {
    kubec get pods -l app=peers-live -o json | jq -e '.items|length==2 and all(.[];.status.phase=="Running" and .status.containerStatuses[0].ready==true and .status.podIP!="")' &&
      kubec get endpoints peers-live -o json | jq -e '[.subsets[]?.addresses[]?|.hostname]|sort==["peer-live-0","peer-live-1"]'
  }
  wait_for 180 'real Pods and headless endpoints Ready with distinct explicit hostnames' headless_ready
  local id ip0 ip1
  id="$(exact_container_id peer-live-0 web)"
  ip0="$(kubec get pod peer-live-0 -o jsonpath='{.status.podIP}')"
  ip1="$(kubec get pod peer-live-1 -o jsonpath='{.status.podIP}')"
  [[ "$ip0" != "$ip1" && "$(kubec get service peers-live -o jsonpath='{.spec.clusterIP}')" == None ]]
  cri exec --sync "$id" hostname | grep -Fx peer-live-0
  cri exec --sync "$(exact_container_id peer-live-1 web)" hostname | grep -Fx peer-live-1
  dns_query() { cri exec --sync "$id" nslookup "-type=$1" "$2" 10.244.0.1 2>&1; }
  # crictl suppresses ExecSync stdout when the command exits nonzero.
  # Preserve the actual resolver output for intentional NXDOMAIN checks;
  # a successful transport alone is never accepted as a negative DNS result.
  dns_negative() {
    cri exec --sync "$id" sh -c 'nslookup -type=A "$1" 10.244.0.1 2>&1; exit 0' _ "$1"
  }
  headless_dns() {
    local a one two srv
    a="$(dns_query A peers-live.default.svc.cluster.local.)" || return 1
    one="$(dns_query A peer-live-0.peers-live.default.svc.cluster.local.)" || return 1
    two="$(dns_query A peer-live-1.peers-live.default.svc.cluster.local.)" || return 1
    srv="$(dns_query SRV _http._tcp.peers-live.default.svc.cluster.local.)" || return 1
    grep -Fq "$ip0" <<<"$a" && grep -Fq "$ip1" <<<"$a" &&
      grep -Fq "$ip0" <<<"$one" && grep -Fq "$ip1" <<<"$two" &&
      grep -Fq 'peer-live-0.peers-live.default.svc.cluster.local' <<<"$srv" &&
      grep -Fq 'peer-live-1.peers-live.default.svc.cluster.local' <<<"$srv" && grep -Fq '8080' <<<"$srv"
  }
  wait_for 60 'managed CoreDNS resolves real Pod IPs and named-port SRV targets' headless_dns
  peer_http() { cri exec --sync "$id" wget -qO- http://peer-live-1.peers-live.default.svc.cluster.local:8080/ 2>/dev/null | grep -Fx peer1-live; }
  wait_for 30 'direct traffic to stable peer FQDN reaches actual container' peer_http
  kubec get endpointslices -l kubernetes.io/service-name=peers-live -o json | jq -e --arg ip0 "$ip0" --arg ip1 "$ip1" '[.items[].endpoints[]|{"host":.hostname,"ip":.addresses[0]}]|sort_by(.host)==[{"host":"peer-live-0","ip":$ip0},{"host":"peer-live-1","ip":$ip1}]'
  kubec delete pod peer-live-1 --wait=false
  removed_peer() {
    local gone live
    gone="$(dns_negative peer-live-1.peers-live.default.svc.cluster.local.)" || return 1
    live="$(dns_query A peer-live-0.peers-live.default.svc.cluster.local.)" || return 1
    grep -Fqi NXDOMAIN <<<"$gone" && grep -Fq "$ip0" <<<"$live"
  }
  wait_for 60 'departed peer hostname removed while remaining peer still resolves' removed_peer
  kubec delete service peers-live
  removed_service() {
    local gone
    gone="$(dns_negative peers-live.default.svc.cluster.local.)" || return 1
    grep -Fqi NXDOMAIN <<<"$gone"
  }
  wait_for 60 'headless Service deletion removes DNS without VIP allocation' removed_service
  kubec delete pod peer-live-0 --wait=false
  headless_clean() {
    cri pods -o json | jq -e '[.items[]?|select(.metadata.name|startswith("peer-live-"))]|length==0' &&
      cri ps -a -o json | jq -e '[.containers[]?|select((.labels["io.kubernetes.pod.name"] // "")|startswith("peer-live-"))]|length==0'
  }
  wait_for 60 'headless fixture actual runtime fully removed' headless_clean
}
