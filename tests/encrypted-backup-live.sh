#!/usr/bin/env bash
# Actual native encrypted local state -> authenticated CMS -> restored TLS API.
# Test-generated keys and synthetic ConfigMap/history only; absent CRI runtime.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
k="${KUBECTL:-kubectl}"
server="$(realpath "${BLOODK8S_BIN:-$root/bin/bloodk8s}")"
tls="$(realpath "$root/bin/blood-tls")"
cri="$(realpath "${BLOOD_CRI_BIN:-$root/bin/blood-cri}")"
[[ -x "$server" && -x "$tls" && -x "$cri" ]]
[[ ! -e /run/bloodk8s/containerd.sock && ! -L /run/bloodk8s/containerd.sock ]]
python3 - <<'PY'
import socket
for p in (8080,6443):
    with socket.socket() as s:
        s.settimeout(.2);assert s.connect_ex(('127.0.0.1',p))!=0,'Refusing occupied test port'
PY
work="$(mktemp -d)"; state="$work/original"; pid=""
mkdir -m700 "$state" "$work/bin"
cleanup() { if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$work"; }
trap cleanup EXIT
export BLOODK8S_STATE_DIR="$state" KUBECONFIG="$work/kubeconfig" PATH="$work/bin:$PATH"
unset BLOODK8S_NETWORK_SYNC BLOODK8S_CRI_ENDPOINT
export BLOODK8S_TEST_CRI_BIN="$cri" BLOODK8S_TEST_CRI_SOCKET="unix://$work/missing.sock"
cat >"$work/bin/blood-cri" <<'EOF'
#!/usr/bin/env bash
exec "$BLOODK8S_TEST_CRI_BIN" --endpoint "$BLOODK8S_TEST_CRI_SOCKET" "$@"
EOF
chmod +x "$work/bin/blood-cri"
bash "$root/scripts/kubeconfig.sh" >"$KUBECONFIG"
bash "$root/scripts/auth-readers.sh" add restore-reader default
keys() { python3 "$root/scripts/storage-keys.py" --state-dir "$state" --binary "$server" "$@"; }
backup() { python3 "$root/scripts/state-backup.py" --state-dir "$state" --binary "$server" "$@"; }
recover() { local target="$1";shift; python3 "$root/scripts/state-backup.py" --state-dir "$target" --binary "$server" "$@"; }
kc() { "$k" --request-timeout=10s --cache-dir="$work/cache" "$@"; }
start() {
    export BLOODK8S_STATE_DIR="$state"
    (cd "$state"; exec flock -n -F "$state/cluster.lock" bash "$root/scripts/serve-api.sh" "$server" "$tls") >>"$work/api.log" 2>&1 & pid=$!
    for _ in $(seq 1 120); do
        kill -0 "$pid" 2>/dev/null || { echo 'Native restored API exited' >&2;return 1; }
        if curl --cacert "$state/api.crt" -fsS --max-time 1 https://127.0.0.1:6443/healthz >/dev/null 2>&1; then return 0; fi
        sleep .1
    done
    echo 'API startup timeout' >&2; return 1
}
stop() { kill "$pid"; wait "$pid" 2>/dev/null || true; pid=""; }
reject() { if "$@" >"$work/rejected.log" 2>&1; then echo 'Unsafe backup/restore accepted' >&2;exit 1;fi; }
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=synthetic-backup-recipient \
    -keyout "$work/recipient.key" -out "$work/recipient.crt" >/dev/null 2>&1
chmod 600 "$work/recipient.key"
keys activate-local
start
kc create configmap encrypted-recovery --from-literal=probe=synthetic-before
rv="$(kc get configmap encrypted-recovery -o jsonpath='{.metadata.resourceVersion}')"
kc patch configmap encrypted-recovery --type merge -p '{"data":{"probe":"synthetic-checkpoint"}}'
kc get configmap encrypted-recovery -o json >"$work/expected-object"
reject backup backup --output "$work/live.cms" --encrypt-to "$work/recipient.crt"
stop
reject backup backup --output "$work/plaintext.json"
cp "$state/api.crt" "$work/api-copy.crt"
cp "$state/api.key" "$work/api-copy.key"
reject backup backup --output "$work/api-recipient.cms" --encrypt-to "$work/api-copy.crt"
backup backup --output "$work/checkpoint.cms" --encrypt-to "$work/recipient.crt"
[[ "$(stat -c %a "$work/checkpoint.cms")" == 600 ]]
# Independently inspect authenticated CMS and manufacture test-only corrupted
# but rewrapped payloads in memory. No decrypted bundle is written to disk.
python3 - "$work" "$root/scripts/state-backup.py" <<'PY'
import base64,hashlib,importlib.util,json,os,subprocess,sys
from pathlib import Path
w=Path(sys.argv[1]); path=w/'checkpoint.cms'; data=path.read_bytes()
assert b'cluster.json' not in data and b'storage.keys' not in data and b'synthetic-checkpoint' not in data
spec=importlib.util.spec_from_file_location('backup_fixture',sys.argv[2]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
assert m.authenticated_cms(data)
rec=w/'recipient.crt';key=w/'recipient.key'
plain=m.decrypt_bundle(data,rec,key,None)
try: m.unpack(plain,protected=False)
except m.BackupError: pass
else: raise AssertionError('Unwrapped encrypted local bundle accepted')
obj=json.loads(plain);assert obj['format']==m.ENCRYPTED_FORMAT
files=m.unpack(plain,protected=True)
assert files['cluster.initialized']==m.MARKER_V3
for name in m.ENCRYPTION_FILES+('cluster.json','auth.readers','auth.token','api.crt','api.key'):
    assert files[name]==(w/'original'/name).read_bytes()

def rewrap(name, rawfiles):
    (w/name).write_bytes(m.encrypt_bundle(m.package(rawfiles),rec))
    (w/name).chmod(0o600)
wrong=files.copy();rows=wrong[m.KEYRING].splitlines();active=rows[0].split()[1]
for n,row in enumerate(rows[1:],1):
    ident,keydata=row.split();b=bytearray(base64.b64decode(keydata));b[0]^=1
    if ident==active: rows[n]=ident+b' '+base64.b64encode(b)
wrong[m.KEYRING]=b'\n'.join(rows)+b'\n'
rewrap('wrong-inner-key.cms',wrong)
corrupt=files.copy();c=json.loads(corrupt['cluster.json']);raw=bytearray(base64.b64decode(c['ciphertext']));raw[-1]^=1
c['ciphertext']=base64.b64encode(raw).decode();corrupt['cluster.json']=json.dumps(c,separators=(',',':')).encode()
rewrap('wrong-inner-tag.cms',corrupt)
partial=files.copy();partial.pop(m.KEYRING);rewrap('missing-inner-keyring.cms',partial)
outer=bytearray(data);outer[-1]^=1;(w/'wrong-outer-tag.cms').write_bytes(outer)
PY
for variant in wrong-inner-key wrong-inner-tag missing-inner-keyring wrong-outer-tag; do
    reject recover "$work/refused-$variant" restore --input "$work/$variant.cms" --recipient-cert "$work/recipient.crt" --decrypt-with "$work/recipient.key"
    [[ ! -e "$work/refused-$variant" ]]
done
reject recover "$work/wrong-recipient" restore --input "$work/checkpoint.cms" --recipient-cert "$work/api-copy.crt" --decrypt-with "$work/api-copy.key"
[[ ! -e "$work/wrong-recipient" ]]
[[ -z "$(find "$work" -maxdepth 1 -type d -name '.restore-*' -print -quit)" ]]
# New-state publication keeps exact ciphertext, keyring and security identity.
recover "$work/recovered" restore --input "$work/checkpoint.cms" --recipient-cert "$work/recipient.crt" --decrypt-with "$work/recipient.key"
for name in cluster.json cluster.initialized cluster.encryption storage.keys auth.token auth.readers api.crt api.key; do
    cmp -s "$state/$name" "$work/recovered/$name"
    [[ "$(stat -c %a "$work/recovered/$name")" == 600 ]]
done
# In-place replacement with identical identity succeeds, but rotated keyring
# identity cannot be overwritten by an older bundle.
start
kc patch configmap encrypted-recovery --type merge -p '{"data":{"probe":"synthetic-later"}}'
stop
recover "$state" restore --input "$work/checkpoint.cms" --recipient-cert "$work/recipient.crt" --decrypt-with "$work/recipient.key" --replace
cmp -s "$state/cluster.json" "$work/recovered/cluster.json"
keys rotate
cp "$state/storage.keys" "$work/rotated-keys"
reject recover "$state" restore --input "$work/checkpoint.cms" --recipient-cert "$work/recipient.crt" --decrypt-with "$work/recipient.key" --replace
cmp -s "$state/storage.keys" "$work/rotated-keys"
# Use recovered isolated state; same kubeconfig remains valid. Verify genuine
# API current object and its durable watch replay, then write new encrypted state.
state="$work/recovered"
start
kc get configmap encrypted-recovery -o json >"$work/recovered-object"
python3 - "$work/expected-object" "$work/recovered-object" <<'PY'
import json,sys
assert json.load(open(sys.argv[1]))==json.load(open(sys.argv[2]))
PY
kc get --raw "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=$rv&timeoutSeconds=1" >"$work/recovered-watch"
python3 - "$work/recovered-watch" <<'PY'
import json,sys
assert any(e['type']=='MODIFIED' and e['object']['metadata']['name']=='encrypted-recovery' and e['object']['data']['probe']=='synthetic-checkpoint' for e in map(json.loads,open(sys.argv[1])))
PY
kc patch configmap encrypted-recovery --type merge -p '{"data":{"probe":"synthetic-restored-mutation"}}'
stop
if grep -q 'synthetic-' "$state/cluster.json"; then echo 'Plaintext in recovered encrypted snapshot' >&2;exit 1;fi
backup backup --output "$work/recovered.cms" --encrypt-to "$work/recipient.crt"
# Authenticated export also refuses corrupt source ciphertext.
cp "$state/cluster.json" "$work/valid-state-ciphertext"
python3 - "$state/cluster.json" <<'PY'
import base64,json,sys
from pathlib import Path
p=Path(sys.argv[1]);d=json.loads(p.read_text());b=bytearray(base64.b64decode(d['ciphertext']));b[-1]^=1;d['ciphertext']=base64.b64encode(b).decode();p.write_text(json.dumps(d,separators=(',',':')))
PY
reject backup backup --output "$work/corrupt-source.cms" --encrypt-to "$work/recipient.crt"
[[ ! -e "$work/corrupt-source.cms" ]]
cp "$work/valid-state-ciphertext" "$state/cluster.json"
# Actual enrolled mTLS worker history remains exportable, but both a new
# restore and rewinding an existing worker-bearing destination must refuse.
# This fixture deliberately has no CRI runtime and reports false readiness.
python3 - "$work" "$state" "$root" <<'PYWORKER'
import os,runpy,sys
from pathlib import Path
work,state,root=map(Path,sys.argv[1:])
h=runpy.run_path(str(root/"tests/node-identity-live.py"))
ca=work/"restore-worker-ca";h["make_ca"](ca)
h["cert"](ca,work,"restore-worker","worker-restore")
h["run"]("python3",root/"scripts/node-transport.py","--state-dir",state,"--ca",ca.with_suffix(".crt"),env=os.environ)
PYWORKER
start
python3 - "$work" "$state" <<'PYWORKER'
import hashlib,http.client,json,secrets,ssl,subprocess,sys
from pathlib import Path
work,state=map(Path,sys.argv[1:]);cert=work/"restore-worker.crt";key=work/"restore-worker.key"
fingerprint=hashlib.sha256(subprocess.check_output(["openssl","x509","-in",str(cert),"-outform","DER"])).hexdigest()
admin=(state/"auth.token").read_text().strip()
ctx=ssl.create_default_context(cafile=str(state/"api.crt"))
node=ssl.create_default_context(cafile=str(state/"api.crt"));node.load_cert_chain(str(cert),str(key))
def request(method,path,obj=None,identity=False):
    conn=http.client.HTTPSConnection("127.0.0.1",6443,context=node if identity else ctx,timeout=10)
    try:
        headers={"Content-Type":"application/json"} if obj is not None else {}
        if not identity:headers["Authorization"]="Bearer "+admin
        conn.request(method,path,json.dumps(obj) if obj is not None else None,headers)
        r=conn.getresponse();return r.status,json.loads(r.read())
    finally:conn.close()
code,e=request("POST","/internal/v1/node-enrollments/worker-restore",{"fingerprint":fingerprint})
assert code==201
path="/internal/v1/nodes/worker-restore"
code,s=request("POST",path+"/register",{"previousEpoch":"","nonce":secrets.token_hex(32),"enrollmentGeneration":e["spec"]["generation"]},True)
assert code==200 and s["enrollmentUid"]==e["metadata"]["uid"]
code,h=request("POST",path+"/heartbeat",{"epoch":s["epoch"],"sequence":1,
   "observed":{"runtimeReady":False,"networkReady":False,"cpuMilli":0,"memoryBytes":0,"pods":0}},True)
assert code==200 and h["sequence"]==1
code,nodes=request("GET","/api/v1/nodes");assert code==200 and all(n["metadata"]["name"]!="worker-restore" for n in nodes["items"])
PYWORKER
stop
backup backup --output "$work/worker-history.cms" --encrypt-to "$work/recipient.crt"
cp "$state/cluster.json" "$work/worker-history-ciphertext"
reject recover "$work/worker-restore-refused" restore --input "$work/worker-history.cms" --recipient-cert "$work/recipient.crt" --decrypt-with "$work/recipient.key"
[[ ! -e "$work/worker-restore-refused" ]]
reject recover "$state" restore --input "$work/checkpoint.cms" --recipient-cert "$work/recipient.crt" --decrypt-with "$work/recipient.key" --replace
cmp -s "$state/cluster.json" "$work/worker-history-ciphertext"
[[ -z "$(find "$work" -maxdepth 1 -type d -name '.restore-*' -print -quit)" ]]
printf 'PASS: encrypted local CMS backup/recovery, independent recipient, native validation, exact identity/RV/UID/watch and post-restore encrypted mutation; wrong/tampered/partial/rotated identity and enrolled worker history restore refusals\n'
