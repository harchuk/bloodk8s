#!/usr/bin/env bash
set -euo pipefail
work="${1:?state dir}"
k="${KUBECTL:-kubectl}"
kc(){ "$k" --request-timeout=15s "$@"; }
kc create namespace probe-check
cat > "$work/probe-api-pod.json" <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"probe-api","namespace":"probe-check"},"spec":{"containers":[{"name":"main","image":"busybox:1.36","readinessProbe":{"exec":{"command":["sh","-c","test -f /tmp/ready"]},"initialDelaySeconds":1,"periodSeconds":2,"timeoutSeconds":1,"successThreshold":2,"failureThreshold":2},"livenessProbe":{"exec":{"command":["true"]},"failureThreshold":3}}]}}
JSON
kc create -f "$work/probe-api-pod.json"
kc -n probe-check get pod probe-api -o json | python3 -c 'import json,sys; d=json.load(sys.stdin); c=d["spec"]["containers"][0]; assert c["readinessProbe"]["successThreshold"]==2 and c["livenessProbe"]["exec"]["command"]==["true"]; assert d["status"]["phase"]=="Pending" and not any(x.get("type")=="Ready" and x.get("status")=="True" for x in d["status"].get("conditions",[])),d'
python3 - "$work/probe-api-pod.json" "$work/probe-invalid" <<'PY'
import json,pathlib,sys
base=json.load(open(sys.argv[1]))
root=pathlib.Path(sys.argv[2]);root.mkdir()
invalid=[
 {"readinessProbe":{"httpGet":{"path":"/","port":80}}},
 {"livenessProbe":{"tcpSocket":{"port":80}}},
 {"readinessProbe":{"grpc":{"port":9090}}},
 {"startupProbe":{"exec":{"command":["true"]}}},
 {"readinessProbe":{"exec":{"command":[]}}},
 {"livenessProbe":{"exec":{"command":[""]}}},
 {"readinessProbe":{"exec":{"command":["true"]},"timeoutSeconds":4}},
 {"livenessProbe":{"exec":{"command":["true"]},"successThreshold":2}},
 {"readinessProbe":{"exec":{"command":["true"]},"failureThreshold":0}},
 {"readinessProbe":{"exec":{"command":["true"]},"periodSeconds":0}},
 {"livenessProbe":{"exec":{"command":["true"]},"terminationGracePeriodSeconds":1}},
]
for i,fields in enumerate(invalid):
    v=json.loads(json.dumps(base));v["metadata"]["name"]=f"invalid-probe-{i}"
    v["spec"]["containers"][0].update(fields)
    (root/f"{i}.json").write_text(json.dumps(v))
PY
for input in "$work"/probe-invalid/*.json; do
  code="$(curl --cacert "$work/api.crt" --header "@$work/auth-header" --max-time 5 -sS -H 'Content-Type: application/json' -o "$work/probe-invalid-result.json" -w '%{http_code}' --data-binary "@$input" https://127.0.0.1:6443/api/v1/namespaces/probe-check/pods)"
  [[ "$code" == 422 ]] || { echo "Invalid probe admitted: $input HTTP $code"; cat "$work/probe-invalid-result.json"; exit 1; }
done
kc -n probe-check get pods -o json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert [p["metadata"]["name"] for p in d["items"]]==["probe-api"],d'
kc explain pod.spec.containers.readinessProbe.exec.command >/dev/null
kc -n probe-check delete pod probe-api --wait=false
kc delete namespace probe-check --wait=false
echo 'PASS: native exec-only probe admission/strict refusal, real kubectl OpenAPI create/explain, no runtime readiness asserted'
