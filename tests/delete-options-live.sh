#!/usr/bin/env bash
# Real TLS and native store: stale preconditions must not delete current state.
set -euo pipefail
work="${1:?state dir}"
k="${KUBECTL:-kubectl}"
kc(){ "$k" --request-timeout=15s "$@"; }
base="https://127.0.0.1:6443/api/v1/namespaces/delete-check"
send_delete(){
  curl --cacert "$work/api.crt" --header "@$work/auth-header" --max-time 5 -sS -X DELETE -H 'Content-Type: application/json' -o "$work/delete-result.json" -w '%{http_code}' --data-binary "$1" "$base${2:-}"
}
expect(){
  local wanted="$1" body="$2" suffix="${3:-}" code
  code="$(send_delete "$body" "$suffix")"
  if [[ "$code" != "$wanted" ]]; then echo "Expected HTTP $wanted, got $code"; cat "$work/delete-result.json"; exit 1; fi
}
kc create namespace delete-check
uid="$(kc get namespace delete-check -o jsonpath='{.metadata.uid}')"
rv="$(kc get namespace delete-check -o jsonpath='{.metadata.resourceVersion}')"
kc label namespace delete-check change=one
newrv="$(kc get namespace delete-check -o jsonpath='{.metadata.resourceVersion}')"
[[ "$rv" != "$newrv" ]]
expect 409 "{\"preconditions\":{\"uid\":\"$uid\",\"resourceVersion\":\"$rv\"}}"
[[ "$(kc get namespace delete-check -o jsonpath='{.metadata.resourceVersion}')" == "$newrv" ]]
expect 200 "{\"apiVersion\":\"v1\",\"kind\":\"DeleteOptions\",\"propagationPolicy\":\"Background\",\"gracePeriodSeconds\":0,\"preconditions\":{\"uid\":\"$uid\",\"resourceVersion\":\"$newrv\"}}"
if kc get namespace delete-check >/dev/null 2>&1; then echo "Matching preconditions failed to delete"; exit 1; fi
kc create namespace delete-check
newuid="$(kc get namespace delete-check -o jsonpath='{.metadata.uid}')"
newrv="$(kc get namespace delete-check -o jsonpath='{.metadata.resourceVersion}')"
[[ "$newuid" != "$uid" ]]
for duplicate in "{\"preconditions\":{\"uid\":\"stale\",\"uid\":\"$newuid\"}}" "{\"preconditions\":{\"uid\":\"stale\"},\"preconditions\":{\"uid\":\"$newuid\"}}"; do
  code="$(send_delete "$duplicate")"
  [[ "$code" == 400 || "$code" == 422 ]] || { echo "Duplicate constraint got HTTP $code"; exit 1; }
done

expect 409 "{\"preconditions\":{\"uid\":\"$uid\"}}"
for opts in '[]' 'null' '{"kind":"Pod"}' '{"apiVersion":"batch/v1"}' '{"preconditions":{"uid":42}}' '{"preconditions":{"uid":null}}' '{"preconditions":{"resourceVersion":""}}' '{"preconditions":{"resourceVersion":42}}' '{"preconditions":{"name":"invalid"}}' '{"propagationPolicy":"Foreground"}' '{"propagationPolicy":"Orphan"}' '{"propagationPolicy":"Wrong"}' '{"gracePeriodSeconds":5}' '{"gracePeriodSeconds":-1}' '{"orphanDependents":true}' '{"propagationPolicy":"Background","orphanDependents":false}' '{"dryRun":["All"]}' '{"ignoreStoreReadErrorWithClusterBreakingPotential":true}'; do
  expect 422 "$opts"
done
for suffix in '?gracePeriodSeconds=2' '?orphanDependents=true' '?propagationPolicy=Orphan' '?dryRun=All' '?gracePeriodSeconds=0&gracePeriodSeconds=0' '?uid=wrong' '?ignoreStoreReadErrorWithClusterBreakingPotential=true'; do
  expect 422 '{}' "$suffix"
done
expect 422 '{"propagationPolicy":"Background"}' '?propagationPolicy=Background'
# Both stale but otherwise valid, and malformed constraints leave exact
# object identity and revision unchanged.
[[ "$(kc get namespace delete-check -o jsonpath='{.metadata.uid}')" == "$newuid" ]]
[[ "$(kc get namespace delete-check -o jsonpath='{.metadata.resourceVersion}')" == "$newrv" ]]
# Standard clients and safe supported query options continue to work.
expect 200 "{\"preconditions\":{\"uid\":\"$newuid\",\"resourceVersion\":\"$newrv\"}}" '?gracePeriodSeconds=0&propagationPolicy=Background'
kc create namespace delete-check
kc -n delete-check create -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-delete-check"},"spec":{"restartPolicy":"Never","containers":[{"name":"main","image":"busybox:1.36"}]}}
JSON
kc -n delete-check delete pod pod-delete-check --grace-period=0 --force --wait=false
if kc -n delete-check get pod pod-delete-check >/dev/null 2>&1; then echo "Immediate kubectl deletion failed"; exit 1; fi
kc delete namespace delete-check --wait=false
echo 'PASS: strict DeleteOptions, stale RV/UID 409, no mutation on malformed constraints, valid direct and kubectl deletes'
