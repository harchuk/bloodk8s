#!/usr/bin/env bash
# Actual native TLS guarded resource codec, invoked only by disposable cluster
# acceptance scripts. No captured response bodies or synthetic secret values
# are printed. The fixture policy selects only a deliberately nonexistent label.
set -euo pipefail
umask 077
[[ "${BLOODK8S_PROTOBUF_DISPOSABLE:-}" == 1 ]] || { echo "Refusing non-disposable codec test" >&2; exit 1; }
root="$(cd "$(dirname "$0")/.." && pwd)"
state="${1:?private disposable state directory required}"
mode="${2:?secret-plain|secret-encrypted|network-plain|network-guarded|network-egress-plain|network-egress-guarded|daemonset|statefulset}"
ns="${3:-default}"
[[ "$BLOODK8S_STATE_DIR" == "$state" && -d "$state" && -f "$state/api.crt" && -n "${KUBECONFIG:-}" ]]
case "$mode" in
  secret-plain|secret-encrypted) kind=secret; route="/api/v1/namespaces/$ns/secrets";;
  network-plain|network-guarded|network-egress-plain|network-egress-guarded) kind=networkpolicy; route="/apis/networking.k8s.io/v1/namespaces/$ns/networkpolicies";;
  daemonset) kind=daemonset; route="/apis/apps/v1/namespaces/$ns/daemonsets";;
  statefulset) kind=statefulset; route="/apis/apps/v1/namespaces/$ns/statefulsets";;
  *) exit 2;;
esac
wire_kind="$kind"
if [[ "$mode" == network-egress-* ]]; then wire_kind=networkpolicy-egress;fi
k="${KUBECTL:-kubectl}"
kc(){ "$k" --request-timeout=10s "$@"; }
base="$(kc config view -o jsonpath='{.clusters[0].cluster.server}')"
[[ "$base" =~ ^https://127\.0\.0\.1:[0-9]+$ ]] || { echo 'Refusing nonlocal codec test' >&2;exit 1; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
printf 'Authorization: Bearer %s\n' "$(bash "$root/scripts/auth-token.sh" read)" >"$work/auth-header"
name=codec-wire-probe
bad=codec-wire-unknown
python3 "$root/tests/protobuf-fixture.py" "$wire_kind" --name "$name" --namespace "$ns" >"$work/request"
python3 "$root/tests/protobuf-fixture.py" "$wire_kind" --name "$bad" --namespace "$ns" --unknown-field >"$work/unknown"
code(){
  curl --cacert "$state/api.crt" --header "@$work/auth-header" --max-time 5 -sS -o /dev/null -w '%{http_code}' "$@"
}
post(){
  code -X POST -H 'Content-Type: application/vnd.kubernetes.protobuf' --data-binary "@$1" "$base$route"
}
if [[ "$mode" == *-plain ]]; then
  [[ "$(post "$work/request")" == 404 ]]
  [[ "$(code "$base$route/$name")" == 404 ]]
  echo "PASS: $kind valid protobuf cannot bypass disabled native gate"
  exit
fi
# Use unique synthetic fixtures only; never delete an existing user's resource.
[[ "$(code "$base$route/$name")" == 404 ]]
[[ "$(code "$base$route/$bad")" == 404 ]]
[[ "$(post "$work/unknown")" == 400 ]]
[[ "$(code "$base$route/$bad")" == 404 ]]
if [[ "$kind" == statefulset ]]; then
  [[ "$(code "$base/api/v1/namespaces/$ns/services/codec-peers")" == 404 ]]
  printf '{"apiVersion":"v1","kind":"Service","metadata":{"name":"codec-peers"},"spec":{"clusterIP":"None","selector":{"app":"protobuf-fixture-no-pods"}}}' | kc create -n "$ns" -f - >/dev/null
fi
if [[ "$kind" == daemonset || "$kind" == statefulset ]]; then
  # The native API must reject actual client-owned nonzero status and even
  # a known extra zero pointer. Only exact mandatory generated zero fields
  # are accepted on create, without treating them as observed runtime state.
  for mode_status in nonzero extra; do
    python3 "$root/tests/protobuf-fixture.py" "$wire_kind" --name "$bad" --namespace "$ns" --status "$mode_status" > "$work/forged-status"
    [[ "$(post "$work/forged-status")" == 422 ]]
    [[ "$(code "$base$route/$bad")" == 404 ]]
  done
fi
[[ "$(post "$work/request")" == 201 ]]
if [[ "$kind" == secret ]]; then
  kc get secret "$name" -n "$ns" -o json | python3 -c 'import json,base64,sys;s=json.load(sys.stdin);assert s["type"]=="Opaque" and s["immutable"] is True and s["data"]["binary"]=="AP8=" and s["data"]["empty"]=="" and base64.b64decode(s["data"]["key"])==b"synthetic-wire-proof" and "stringData" not in s'
  # A maintained stock kubectl client sends the typed protobuf create request.
  [[ "$(code "$base$route/codec-cli-probe")" == 404 ]]
  kc create secret generic codec-cli-probe -n "$ns" --from-literal=key=synthetic-cli-proof >/dev/null
  kc get secret codec-cli-probe -n "$ns" -o json | python3 -c 'import json,base64,sys;assert base64.b64decode(json.load(sys.stdin)["data"]["key"])==b"synthetic-cli-proof"'
  kc delete secret codec-cli-probe -n "$ns" --wait=false >/dev/null
elif [[ "$kind" == networkpolicy ]]; then
    if [[ "$wire_kind" == networkpolicy-egress ]];then
    kc get networkpolicy "$name" -n "$ns" -o json | python3 -c 'import json,sys;s=json.load(sys.stdin)["spec"];assert s["podSelector"]["matchLabels"]=={"app":"protobuf-fixture-no-pods"} and s["policyTypes"]==["Egress"] and s["egress"]==[{"ports":[{"protocol":"TCP","port":443}],"to":[{"podSelector":{"matchLabels":{"app":"protobuf-fixture-destination-no-pods"}}}]}]'
  else
    kc get networkpolicy "$name" -n "$ns" -o json | python3 -c 'import json,sys;s=json.load(sys.stdin)["spec"];assert s["podSelector"]["matchLabels"]=={"app":"protobuf-fixture-no-pods"} and s["policyTypes"]==["Ingress"] and not s.get("ingress",[])'
  fi
else
  kc get "$kind" "$name" -n "$ns" -o json | python3 -c 'import json,sys;s=json.load(sys.stdin)["spec"];assert s["selector"]["matchLabels"]=={"app":"protobuf-fixture-no-pods"} and s["template"]["spec"]["nodeSelector"]=={"bloodk8s.io/protobuf-fixture":"never"}'
fi
kc delete "$kind" "$name" -n "$ns" --wait=false >/dev/null
[[ "$(code "$base$route/$name")" == 404 ]]
if [[ "$kind" == statefulset ]]; then kc delete service codec-peers -n "$ns" --wait=false >/dev/null; fi
echo "PASS: guarded $kind actual protobuf create/get/delete, no unknown-field mutation"
