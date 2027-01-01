#!/usr/bin/env bash
# Invoked against integration-api.sh's dedicated real TLS/native API.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${1:?integration state required}"
[[ "$BLOODK8S_STATE_DIR" == "$work" && "$KUBECONFIG" == "$work/kubeconfig" ]]
k="${KUBECTL:-kubectl}"
base=https://127.0.0.1:6443
admin() { "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
code() { curl --cacert "$work/api.crt" --max-time 5 -sS -o "$work/audit-result" -w '%{http_code}' "$@"; }
# Distinct test-only sentinel strings in request URL, body, label and header.
# Audit must never record them, even on denied/invalid requests.
[[ "$(code "$base/api/v1/namespaces/audit-denied-path-sentinel/pods?private=audit-query-sentinel" -H 'X-Example: audit-header-sentinel')" == 401 ]]
admin create namespace audit-test
cat >"$work/audit-pod.json" <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"audit-pod","labels":{"audit":"audit-label-sentinel"}},"spec":{"containers":[{"name":"nginx","image":"nginx","env":[{"name":"PASSWORD","value":"audit-body-secret-sentinel"}]}]}}
JSON
admin create -n audit-test -f "$work/audit-pod.json"
# Authenticated denial uses verified actor and scope mode, not raw target names.
bash "$root/scripts/auth-readers.sh" add audit-reader default
grant="$(bash "$root/scripts/auth-readers.sh" read audit-reader)"
read -r ns token <<<"$grant"
printf 'Authorization: Bearer %s\n' "$token" >"$work/audit-reader-header"
unset grant token ns
[[ "$(code --header "@$work/audit-reader-header" "$base/api/v1/namespaces/audit-denied-path-sentinel/pods")" == 403 ]]
[[ "$(code --header "@$work/audit-reader-header" -X POST -H 'Content-Type: application/json' --data-binary "@$work/audit-pod.json" "$base/api/v1/namespaces/default/pods")" == 403 ]]
# An admitted request may fail validation; response audit records actual status.
[[ "$(code --header "@$work/auth-header" -X POST -H 'Content-Type: application/json' -d '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"invalid"},"spec":{"containers":[]}}' "$base/api/v1/namespaces/audit-test/pods")" == 422 ]]
# Reject unsafe audit files before mutation, but preserve denial responses and
# allow legitimate diagnostic reads while audit is unavailable.
chmod 644 "$work/audit.jsonl"
[[ "$(code --header "@$work/auth-header" -X POST -H 'Content-Type: application/json' -d '{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"audit-should-not-exist"}}' "$base/api/v1/namespaces")" == 503 ]]
[[ "$(code --header "@$work/auth-header" "$base/api/v1/namespaces/audit-should-not-exist")" == 404 ]]
[[ "$(code "$base/api")" == 401 ]]
[[ "$(code --header "@$work/audit-reader-header" "$base/api/v1/nodes")" == 403 ]]
chmod 600 "$work/audit.jsonl"
# Symlink at journal path cannot redirect audit writes.
mv -- "$work/audit.jsonl" "$work/audit-saved"
printf 'untouched\n' >"$work/audit-sentinel-file"
ln -s "$work/audit-sentinel-file" "$work/audit.jsonl"
[[ "$(code --header "@$work/auth-header" -X DELETE "$base/api/v1/namespaces/audit-test")" == 503 ]]
[[ "$(cat "$work/audit-sentinel-file")" == untouched ]]
rm -- "$work/audit.jsonl"
mv -- "$work/audit-saved" "$work/audit.jsonl"
admin delete pod audit-pod -n audit-test
admin delete namespace audit-test
[[ "$(stat -c '%a' "$work/audit.jsonl")" == 600 ]]
python3 - "$work" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
raw=(p/"audit.jsonl").read_text()
for secret in ("audit-denied-path-sentinel","audit-query-sentinel","audit-header-sentinel",
               "audit-label-sentinel","audit-body-secret-sentinel",
               (p/"auth.token").read_text().strip(),
               (p/"audit-reader-header").read_text().split()[-1]):
    assert secret not in raw, "Audit exposed sensitive request material"
rows=[json.loads(line) for line in raw.splitlines()]
assert any(r["stage"]=="denied" and r["status"]==401 and r["actor"]=="anonymous" for r in rows)
assert any(r["stage"]=="denied" and r["status"]==403 and r["actor"]=="audit-reader" for r in rows)
assert all("namespace" not in r and "name" not in r for r in rows if r["stage"]=="denied")
req=[r for r in rows if r["stage"]=="request" and r["resource"]=="pods" and r.get("namespace")=="audit-test" and r["method"]=="POST"]
assert req and all(r["actor"]=="local" and r["identityMode"]=="admin" for r in req)
for expected in (201,422):
    assert any(r["stage"]=="response" and r["resource"]=="pods" and r.get("namespace")=="audit-test" and r.get("status")==expected for r in rows)
d=next(r for r in rows if r["stage"]=="response" and r["method"]=="DELETE" and r.get("name")=="audit-pod")
assert d["status"]==200
assert any(r["stage"]=="request" and r["requestId"]==d["requestId"] for r in rows)
# Fill only in test state to exercise the actual live rotation boundary.
data=raw.encode()
filler=b'{"fixture":true}\n'
with (p/"audit.jsonl").open("ab") as out:
    out.write(filler*((262144-len(data))//len(filler)))
(p/"audit-expected-previous").write_bytes((p/"audit.jsonl").read_bytes())
PY
[[ "$(code "$base/api")" == 401 ]]
cmp -s "$work/audit-expected-previous" "$work/audit.previous.jsonl"
[[ "$(stat -c '%a' "$work/audit.previous.jsonl")" == 600 ]]
python3 - "$work" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
for name in ("audit.jsonl","audit.previous.jsonl"):
    assert (p/name).stat().st_size<=262144
rows=[json.loads(x) for x in (p/"audit.jsonl").read_text().splitlines()]
assert rows[-1]["stage"]=="denied" and rows[-1]["status"]==401
PY
bash "$root/scripts/auth-readers.sh" remove audit-reader
echo "PASS: native structured audit real 401/403, mutation attempt/result, body redaction, private mode, fail-closed mutation and bounded rotation"
