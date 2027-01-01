#!/usr/bin/env bash
# Real native API + TLS boundary. Invoked only in isolated integration state.
set -euo pipefail
umask 077
work="${1:?integration state required}"
[[ "$BLOODK8S_STATE_DIR" == "$work" && "$KUBECONFIG" == "$work/kubeconfig" ]]
base=https://127.0.0.1:6443
code() { curl --cacert "$work/api.crt" --header "@$work/auth-header" --max-time 10 -sS -o "$work/transport-result" -w '%{http_code}' "$@"; }
python3 - "$work" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1])
(p/"oversize-body").write_bytes(b"x"*((1<<20)+1))
(p/"oversize-header").write_text("X-Large: " + "x"*6500 + "\n")
PY
[[ "$(code -X POST -H 'Content-Type: application/json' --data-binary "@$work/oversize-body" "$base/api/v1/namespaces")" == 413 ]]
[[ "$(code -X POST -H 'Content-Type: application/json' -H 'Transfer-Encoding: chunked' --data-binary "@$work/oversize-body" "$base/api/v1/namespaces")" == 413 ]]
[[ "$(code --header "@$work/oversize-header" "$base/api")" == 431 ]]
long_target="$(python3 -c 'print("x"*4200)')"
[[ "$(code "$base/api/$long_target")" == 414 ]]
[[ "$(code -X POST -H 'Content-Type: application/json' -H 'Content-Encoding: gzip' -d '{}' "$base/api/v1/namespaces")" == 415 ]]
[[ "$(code -X POST -H 'Content-Type: application/json' --data-binary "@$work/oversize-body" http://127.0.0.1:8080/api/v1/namespaces)" == 413 ]]
# Actual watch limit preserves ordinary API access even with all watch slots
# occupied, and releases slots promptly when the clients disconnect.
python3 - "$work" <<'PY'
import http.client,json,pathlib,ssl,sys,time
p=pathlib.Path(sys.argv[1])
context=ssl.create_default_context(cafile=str(p/"api.crt"))
header={"Authorization":"Bearer "+(p/"auth.token").read_text().strip()}
def request(path):
    connection=http.client.HTTPSConnection("127.0.0.1",6443,context=context,timeout=10)
    # The integration source uses the supported endpoint. Alternate-port test
    # copies substitute only this numeric port, not the behavior.
    try:
        connection.request("GET",path,headers=header)
        return connection,connection.getresponse()
    except BaseException:
        connection.close()
        raise
held=[]
try:
    for _ in range(24):
        connection,response=request("/api/v1/namespaces/default/pods?watch=true&timeoutSeconds=60")
        held.append((connection,response))
        assert response.status==200, "watch admitted below capacity"
        assert json.loads(response.readline())["type"]=="ADDED"
    connection,response=request("/api/v1/namespaces/default/pods?watch=true&timeoutSeconds=1")
    try:
        assert response.status==429 and response.getheader("Retry-After")=="1", "watch cap not enforced"
    finally:
        response.close(); connection.close()
    connection,response=request("/api")
    try:
        assert response.status==200 and json.loads(response.read())["kind"]=="APIVersions"
    finally:
        response.close(); connection.close()
finally:
    for connection,response in held:
        response.close(); connection.close()
deadline=time.monotonic()+5
while True:
    connection,response=request("/api/v1/namespaces/default/pods?watch=true&timeoutSeconds=1")
    try:
        if response.status==200:
            assert json.loads(response.readline())["type"]=="ADDED"
            break
        assert response.status==429 and time.monotonic()<deadline, "watch slot did not recover"
    finally:
        response.close(); connection.close()
    time.sleep(0.05)
PY
echo "PASS: actual TLS body/header/target limits, native body cap, 24-watch cap, reserved ordinary capacity and disconnect recovery"
