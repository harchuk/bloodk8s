#!/usr/bin/env bash
# Genuine TLS/kubectl admission + controlled controller propagation (no CRI).
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
k="${KUBECTL:-kubectl}";server="$(realpath "${BLOODK8S_BIN:-$root/bin/bloodk8s}")";tls="$(realpath "$root/bin/blood-tls")";cri="$(realpath "${BLOOD_CRI_BIN:-$root/bin/blood-cri}")"
[[ -x "$server" && -x "$tls" && -x "$cri" ]]
[[ ! -e /run/bloodk8s/containerd.sock && ! -L /run/bloodk8s/containerd.sock ]]
python3 - <<'PY'
import socket
for port in (8080,6443):
    with socket.socket() as s:
        s.settimeout(.2);assert s.connect_ex(('127.0.0.1',port))!=0
PY
work="$(mktemp -d)";state="$work/state";pid=""
mkdir -m700 "$state" "$work/bin"
cleanup(){ [[ -z "$pid" ]] || { kill "$pid" 2>/dev/null || true;wait "$pid" 2>/dev/null || true; };rm -rf "$work"; }
trap cleanup EXIT
export BLOODK8S_STATE_DIR="$state" KUBECONFIG="$work/admin-kubeconfig" PATH="$work/bin:$PATH"
unset BLOODK8S_NETWORK_SYNC BLOODK8S_CRI_ENDPOINT
export BLOODK8S_TEST_CRI_BIN="$cri" BLOODK8S_TEST_CRI_SOCKET="unix://$work/missing.sock"
cat >"$work/bin/blood-cri" <<'EOF'
#!/usr/bin/env bash
exec "$BLOODK8S_TEST_CRI_BIN" --endpoint "$BLOODK8S_TEST_CRI_SOCKET" "$@"
EOF
chmod +x "$work/bin/blood-cri"
bash "$root/scripts/kubeconfig.sh" >"$KUBECONFIG"
kc(){ "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
client(){ local n="$1";shift; "$k" --kubeconfig "$work/$n-kubeconfig" --request-timeout=10s --cache-dir="$work/$n-cache" "$@"; }
policy(){ bash "$root/scripts/auth-readers.sh" "$@"; }
start(){
    (cd "$state";exec flock -n -F "$state/cluster.lock" bash "$root/scripts/serve-api.sh" "$server" "$tls") >>"$work/server.log" 2>&1 & pid=$!
    for _ in $(seq 1 100);do
        kill -0 "$pid" 2>/dev/null || { echo 'Secret env API server exited' >&2;return 1; }
        if curl --cacert "$state/api.crt" -fsS --max-time 1 https://127.0.0.1:6443/healthz >/dev/null 2>&1;then return 0;fi
        sleep .1
    done;return 1
}
stop(){ kill "$pid";wait "$pid" 2>/dev/null || true;pid=""; }
reject(){ if "$@" >"$work/rejected.log" 2>&1; then echo 'Unauthorized Secret consumer accepted' >&2;exit 1;fi; }
cat >"$work/pod.yaml" <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: consumer-probe
spec:
  containers:
  - name: test
    image: busybox
    env:
    - name: PROBE
      valueFrom:
        secretKeyRef:
          name: reference-probe
          key: value
EOF
cat >"$work/deployment.yaml" <<'EOF'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: consumer-deployment
spec:
  replicas: 1
  selector:
    matchLabels:
      app: consumer-deployment
  template:
    metadata:
      labels:
        app: consumer-deployment
    spec:
      containers:
      - name: test
        image: busybox
        env:
        - name: PROBE
          valueFrom:
            secretKeyRef:
              name: reference-probe
              key: value
EOF
start
# Field is schema-described but unavailable in plaintext mode.
reject kc create -f "$work/pod.yaml"
reject kc create -f "$work/deployment.yaml"
stop
python3 "$root/scripts/storage-keys.py" --state-dir "$state" --binary "$server" activate-local
start
kc create secret generic reference-probe --from-literal=value=synthetic-env-private
kc create namespace consumer-other
kc create secret generic reference-probe -n consumer-other --from-literal=value=synthetic-other-private
policy add-rbac writer-no-get
policy add-rbac writer-granted
bash "$root/scripts/kubeconfig.sh" writer-no-get >"$work/writer-no-get-kubeconfig"
bash "$root/scripts/kubeconfig.sh" writer-granted >"$work/writer-granted-kubeconfig"
# Distinct explicit rules: workload write is not Secret get.
for ns in default consumer-other; do
    cat <<EOF | kc -n "$ns" create -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: workload-writer
rules:
- apiGroups: [""]
  resources: [pods]
  verbs: [get,list,watch,create,patch,update,delete]
- apiGroups: [apps]
  resources: [deployments,replicasets]
  verbs: [get,list,watch,create,patch,update,delete]
EOF
    kc -n "$ns" create rolebinding workload-no-get --role=workload-writer --user=writer-no-get
    kc -n "$ns" create rolebinding workload-granted --role=workload-writer --user=writer-granted
done
kc create role secret-get --verb=get --resource=secrets
kc create rolebinding secret-granted --role=secret-get --user=writer-granted
reject client writer-no-get create -f "$work/pod.yaml"
reject client writer-no-get create -f "$work/deployment.yaml"
reject client writer-granted -n consumer-other create -f "$work/pod.yaml"
# The same Secret authorization must apply to a dry-run Deployment. Preview
# never persists provenance or ciphertext, creates Pods, or returns Secret
# bytes. A granted writer receives the same stamped candidate as real create.
cp "$state/cluster.json" "$work/dry-before"
reject client writer-no-get create -f "$work/deployment.yaml" --dry-run=server
client writer-granted create -f "$work/deployment.yaml" --dry-run=server -o json >"$work/dry-consumer.json"
python3 - "$work/dry-consumer.json" <<'PY_DRY_SECRET'
import json,sys
value=json.load(open(sys.argv[1]))
assert value["spec"]["template"]["metadata"]["annotations"]["bloodk8s.io/secret-consumer"]=="v1:default:rbac:writer-granted"
assert "synthetic-env-private" not in json.dumps(value) and "synthetic-other-private" not in json.dumps(value)
PY_DRY_SECRET
cmp "$work/dry-before" "$state/cluster.json"
reject kc get deployment consumer-deployment
# Reserved marker cannot be supplied even by a writer already granted get.
python3 - "$work/forged.json" <<'PY'
import json,sys
p={'apiVersion':'v1','kind':'Pod','metadata':{'name':'forged','annotations':{'bloodk8s.io/secret-consumer':'v1:default:admin:local'}},'spec':{'containers':[{'name':'test','image':'busybox','env':[{'name':'X','valueFrom':{'secretKeyRef':{'name':'reference-probe','key':'value'}}}]}]}}
open(sys.argv[1],'w').write(json.dumps(p))
PY
reject client writer-no-get create -f "$work/forged.json"
reject client writer-granted create -f "$work/forged.json"
cat <<'EOF' >"$work/unsupported-volume.yaml"
apiVersion: v1
kind: Pod
metadata:
  name: unsupported-secret-volume
spec:
  volumes:
  - name: secret-volume
    secret:
      secretName: reference-probe
  containers:
  - name: test
    image: busybox
    volumeMounts:
    - name: secret-volume
      mountPath: /secrets
EOF
reject kc create -f "$work/unsupported-volume.yaml"

# Actual direct and controller consumers become stamped, never data-bearing.
client writer-granted create -f "$work/pod.yaml"
client writer-granted create -f "$work/deployment.yaml"
for _ in $(seq 1 30);do
    if kc get pods -l app=consumer-deployment -o json | python3 -c 'import json,sys;p=json.load(sys.stdin)["items"];sys.exit(not (len(p)==1 and p[0]["metadata"]["annotations"].get("bloodk8s.io/secret-consumer")=="v1:default:rbac:writer-granted"))';then break;fi
    sleep .3
done
kc get pod consumer-probe -o json >"$work/direct.json"
kc get pods -l app=consumer-deployment -o json >"$work/children.json"
kc get rs -l app=consumer-deployment -o json >"$work/rs.json"
python3 - "$work" <<'PY'
import json,sys
from pathlib import Path
w=Path(sys.argv[1]);d=json.loads((w/'direct.json').read_text());p=json.loads((w/'children.json').read_text())['items'];rs=json.loads((w/'rs.json').read_text())['items']
assert len(p)==len(rs)==1
for x in (d,p[0],rs[0]['spec']['template']):
    assert x['metadata']['annotations']['bloodk8s.io/secret-consumer']=='v1:default:rbac:writer-granted'
    env=x['spec']['containers'][0]['env'][0];assert env['valueFrom']['secretKeyRef']=={'name':'reference-probe','key':'value'}
    assert 'synthetic-env-private' not in json.dumps(x) and 'synthetic-other-private' not in json.dumps(x)
PY
# A writer cannot change malicious command while retaining reference nor remove
# old references to modify previously authorized workload.
reject client writer-no-get patch deployment consumer-deployment --type strategic -p '{"spec":{"template":{"spec":{"containers":[{"name":"test","image":"busybox:latest"}]}}}}'
reject client writer-no-get patch deployment consumer-deployment --type merge -p '{"spec":{"template":{"spec":{"containers":[{"name":"test","image":"busybox"}]}}}}'
reject client writer-no-get label pod consumer-probe disallowed=true
# Authorized metadata-only operation retains original actor, not a new marker.
kc label deployment consumer-deployment allowed=true
[[ "$(kc get deployment consumer-deployment -o jsonpath='{.spec.template.metadata.annotations.bloodk8s\.io/secret-consumer}')" == v1:default:rbac:writer-granted ]]
# A changed template explicitly adopts the authorized actor; child template
# propagation remains server-controlled.
kc patch deployment consumer-deployment --type strategic -p '{"spec":{"template":{"spec":{"containers":[{"name":"test","image":"busybox:latest"}]}}}}'
[[ "$(kc get deployment consumer-deployment -o jsonpath='{.spec.template.metadata.annotations.bloodk8s\.io/secret-consumer}')" == v1:default:admin:local ]]
# After revocation the same creator can no longer edit existing direct Pod
# metadata or create/patch any Secret-containing workload.
kc delete rolebinding secret-granted
reject client writer-granted label pod consumer-probe revoked=true
reject client writer-granted patch deployment consumer-deployment --type strategic -p '{"spec":{"template":{"spec":{"containers":[{"name":"test","image":"busybox"}]}}}}'
# Native startup and status transport used stdin, never durable request file.
[[ ! -e "$state/cri-request.json" ]]
stop
[[ ! -e "$state/cri-request.json" ]]
python3 - "$state" <<'PY'
import base64,json,sys
from pathlib import Path
s=Path(sys.argv[1]);raw=(s/'cluster.json').read_bytes();assert json.loads(raw)['format']=='bloodk8s-aead-v1'
for value in (b'synthetic-env-private',b'synthetic-other-private'):
    assert value not in raw and base64.b64encode(value) not in raw
    for audit in s.glob('audit*jsonl'):
        assert value not in audit.read_bytes() and base64.b64encode(value) not in audit.read_bytes()
    assert value not in (s.parent/'server.log').read_bytes()
PY
printf 'PASS: required Secret env gate, explicit Secret get authorization, old/new workload checks, cross-namespace denial, immutable provenance and controller propagation, revoked actor refusal, no durable CRI request\n'
