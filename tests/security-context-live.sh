#!/usr/bin/env bash
# Invoked against actual native TLS API by integration-api.sh (no runtime).
set -euo pipefail
umask 077
work="${1:?integration state required}"
[[ "$BLOODK8S_STATE_DIR" == "$work" && "$KUBECONFIG" == "$work/kubeconfig" ]]
k="${KUBECTL:-kubectl}"
kc() { "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
base=https://127.0.0.1:6443
status_code() { curl --cacert "$work/api.crt" --header "@$work/auth-header" --max-time 5 -sS -o "$work/security-result" -w '%{http_code}' "$@"; }

kc explain pod.spec.securityContext --output=plaintext-openapiv2 | grep -F 'Restrictive numeric UID/GID'
kc explain pod.spec.containers.securityContext --output=plaintext-openapiv2 | grep -F 'Restrictive subset'
cat >"$work/security-valid.json" <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"security-check"},"spec":{"securityContext":{"runAsUser":10001,"runAsGroup":10002,"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"secure","image":"busybox","securityContext":{"runAsUser":20001,"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"privileged":false,"capabilities":{"drop":["ALL"]}}}]}}
JSON
kc create -f "$work/security-valid.json"
kc get pod security-check -o json | python3 -c 'import json,sys; s=json.load(sys.stdin)["spec"]; assert s["securityContext"]["runAsUser"]==10001 and s["securityContext"]["seccompProfile"]["type"]=="RuntimeDefault"; c=s["containers"][0]["securityContext"]; assert c["runAsUser"]==20001 and c["allowPrivilegeEscalation"] is False and c["capabilities"]=={"drop":["ALL"]}'
kc delete pod security-check
python3 - "$work" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
bad_contexts=[
 {"privileged":True},{"allowPrivilegeEscalation":True},{"runAsUser":0},{"runAsUser":-1},
 {"runAsUser":"10001"},{"runAsNonRoot":True},{"runAsNonRoot":False},{"runAsGroup":10002},
 {"runAsUser":10001,"runAsGroup":0},{"readOnlyRootFilesystem":False},
 {"capabilities":{"add":["SYS_ADMIN"]}},{"capabilities":{"drop":["ALL"],"add":["NET_ADMIN"]}},
 {"seccompProfile":{"type":"Unconfined"}},{"seccompProfile":{"type":"Localhost","localhostProfile":"custom"}},
 {"procMount":"Unmasked"},{"seLinuxOptions":{"type":"unconfined_t"}}
]
for i,c in enumerate(bad_contexts):
 v={"apiVersion":"v1","kind":"Pod","metadata":{"name":f"bad-security-{i}"},
    "spec":{"containers":[{"name":"bad","image":"busybox","securityContext":c}]}}
 (p/f"bad-security-{i}.json").write_text(json.dumps(v))
for flag in ("hostNetwork","hostPID","hostIPC"):
 v={"apiVersion":"v1","kind":"Pod","metadata":{"name":f"bad-host-{flag.lower()}"},
    "spec":{flag:True,"containers":[{"name":"bad","image":"busybox"}]}}
 (p/f"bad-host-{flag}.json").write_text(json.dumps(v))
PY
for file in "$work"/bad-security-*.json "$work"/bad-host-*.json; do
    [[ "$(status_code -X POST -H 'Content-Type: application/json' --data-binary "@$file" "$base/api/v1/namespaces/default/pods")" == 422 ]]
    grep -q '"reason":"Invalid"' "$work/security-result"
done
# Bypass client schema validation: real kubectl still receives server denial.
if kc create --validate=false -f "$work/bad-security-0.json" >"$work/security-error" 2>&1; then
    echo "Privileged Pod unexpectedly admitted" >&2; exit 1
fi
grep -Ei 'invalid|unsupported' "$work/security-error"
cat >"$work/security-deploy.json" <<'JSON'
{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"security-deploy"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"security-deploy"}},"template":{"metadata":{"labels":{"app":"security-deploy"}},"spec":{"securityContext":{"runAsUser":11001,"runAsGroup":11002,"runAsNonRoot":true},"containers":[{"name":"secure","image":"busybox","securityContext":{"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}}}]}}}}
JSON
kc create -f "$work/security-deploy.json"
for _ in $(seq 1 30); do
    if kc get pods -l app=security-deploy -o json | python3 -c 'import json,sys; rows=json.load(sys.stdin)["items"]; assert len(rows)==1 and rows[0]["spec"]["securityContext"]["runAsUser"]==11001 and rows[0]["spec"]["containers"][0]["securityContext"]["seccompProfile"]["type"]=="RuntimeDefault"'; then break; fi
    sleep 1
done
kc get pods -l app=security-deploy -o json | python3 -c 'import json,sys; rows=json.load(sys.stdin)["items"]; assert len(rows)==1 and rows[0]["spec"]["securityContext"]["runAsUser"]==11001'
# A patch cannot weaken the template's privilege boundary.
[[ "$(status_code -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{"spec":{"template":{"spec":{"containers":[{"name":"secure","image":"busybox","securityContext":{"privileged":true}}]}}}}' "$base/apis/apps/v1/namespaces/default/deployments/security-deploy")" == 422 ]]
kc get deployment security-deploy -o json | python3 -c 'import json,sys; c=json.load(sys.stdin)["spec"]["template"]["spec"]["containers"][0]["securityContext"]; assert c["allowPrivilegeEscalation"] is False'
kc delete deployment security-deploy
for _ in $(seq 1 30); do
    if kc get pods -l app=security-deploy -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]'; then break; fi
    sleep 1
done
kc get pods -l app=security-deploy -o json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["items"]'
echo "PASS: restrictive securityContext native admission and schema, privileged/host/capability/seccomp rejection, controller inheritance and patch denial"
