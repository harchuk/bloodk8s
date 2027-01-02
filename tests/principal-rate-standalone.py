#!/usr/bin/env python3
"""Actual disposable native/TLS profile tests; invoked by principal-rate-live.sh."""
import http.client
import json
import math
import os
from pathlib import Path
import runpy
import ssl
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
S=runpy.run_path(str(ROOT/"tests/principal-rate-scenario.py"))
request,limited,flood=S["request"],S["limiter_response"],S["flood_shared"]
WATCH=S["WATCH_MESSAGE"]
state=Path(sys.argv[1]).resolve()
assert os.environ["BLOODK8S_STATE_DIR"]==str(state)
assert os.environ["BLOODK8S_PRINCIPAL_RATE_LIMIT"]=="1"
context=ssl.create_default_context(cafile=str(state/"api.crt"))
context.minimum_version=ssl.TLSVersion.TLSv1_3

def grant(*args):
    return subprocess.check_output(["bash",str(ROOT/"scripts/auth-readers.sh"),*args],
                                   stderr=subprocess.DEVNULL,timeout=10).decode().strip()
admin=subprocess.check_output(["bash",str(ROOT/"scripts/auth-token.sh"),"read"],stderr=subprocess.DEVNULL,timeout=10).decode().strip()
a,b=(grant("read",name).split()[1] for name in ("rate-a","rate-b"))
metrics=grant("metrics-token","rate-metrics")
metrics_peer=grant("metrics-token","rate-metrics-peer")
probe=grant("leader-token","rate-probe")
def tls(path,token=None,**kw):return request(6443,path,token,context=context,**kw)
def native(path,token=None,**kw):return request(8080,path,token,**kw)
def must(result,code):
    assert result[0]==code,("unexpected HTTP status",result[0],code)
    return result
def write(path,obj):return must(tls(path,admin,method="POST",obj=obj),201)
rp="/apis/rbac.authorization.k8s.io/v1/namespaces/default"
write(rp+"/roles",{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"rate-role"},
                   "rules":[{"apiGroups":[""],"resources":["configmaps"],"verbs":["get","list","watch","create"]},
                            {"apiGroups":[""],"resources":["pods/log"],"verbs":["get"]}]})
for name in ("rate-a","rate-b"):
    write(rp+"/rolebindings",{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":name},
                             "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"rate-role"},
                             "subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":name}]})
write("/api/v1/namespaces/default/configmaps",{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"rate-watch"},"data":{"test":"synthetic"}})
must(tls("/version","invalid"),401)
must(tls("/api/v1/nodes",a),403)
must(tls("/version",a),200)
watch_path="/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=0&timeoutSeconds=30"
log_path="/api/v1/namespaces/default/pods/not-found/log"
must(tls(log_path,a),404)
def open_watch(token):
    conn=http.client.HTTPSConnection("127.0.0.1",6443,context=context,timeout=5)
    conn.request("GET",watch_path,headers={"Authorization":"Bearer "+token})
    res=conn.getresponse()
    if res.status!=200:
        raw=res.read();headers=dict(res.getheaders());res.close();conn.close()
        return (res.status,raw,headers),None
    assert json.loads(res.readline())["type"]=="ADDED"
    return None,(conn,res)
def close_watch(pair):
    pair[1].close();pair[0].close()
held=[]
try:
    for _ in range(4):
        denial,pair=open_watch(a);assert denial is None;held.append(pair)
    result,pair=open_watch(a);assert pair is None and limited(result,WATCH)
    denial,pair=open_watch(b);assert denial is None;close_watch(pair)
    close_watch(held.pop())
    until=time.monotonic()+5
    while True:
        result,pair=open_watch(a)
        if pair is not None:held.append(pair);break
        assert limited(result,WATCH) and time.monotonic()<until,"watch slot did not recover"
        time.sleep(.1)
finally:
    for pair in held:close_watch(pair)
def safety():
    must(tls("/version",b),200)
    must(tls("/healthz"),200)
    must(tls("/livez"),200)
    must(tls("/metrics/ha",metrics),200)
    # Actual missing-runtime readiness and no-leader result preserved.
    must(tls("/readyz",admin),503)
    must(tls("/leaderz",probe),503)
ops={
"tls":(lambda i:tls("/version",a,forwarded=f"198.51.100.{i%254+1}"),{200}),
"native":(lambda i:native("/version",a,forwarded=f"203.0.113.{i%254+1}"),{200}),
"deferred-log":(lambda i:tls(log_path,a),{404}),
}
flood(ops,safety)
# Rate-denied mutations must never reach native storage/audit admission.
# Separate from the deferred log flood so concurrent audit writes cannot
# obscure exact throttling evidence. Every fixture name is unique.
accepted_names=set();limited_names=set()
def mutation(i):
    name=f"rate-limited-{i}"
    r=native("/api/v1/namespaces/default/configmaps",a,method="POST",
             obj={"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":name,"labels":{"rate-probe":"true"}},"data":{"value":"synthetic"}})
    if r[0]==201:accepted_names.add(name)
    elif limited(r):limited_names.add(name)
    return r
time.sleep(.25)
flood({"read":(lambda i:tls("/version",a),{200}),"mutation":(mutation,{201})},safety)
r=must(tls("/api/v1/namespaces/default/configmaps?labelSelector=rate-probe%3Dtrue",admin),200)
persisted={v["metadata"]["name"] for v in json.loads(r[1])["items"]}
assert accepted_names and limited_names and persisted==accepted_names and not (persisted & limited_names)
for name in accepted_names:
    must(tls("/api/v1/namespaces/default/configmaps/"+name,admin,method="DELETE"),200)
print(json.dumps({"phase":"native-rate-denied-mutations","accepted":len(accepted_names),"notPersisted":len(limited_names)},sort_keys=True),flush=True)
# Explicit real role revocation returns forbidden, not a generic budget denial.
must(tls(rp+"/rolebindings/rate-a",admin,method="DELETE"),200)
must(tls(log_path,a),403)
# Deplete discovery credit, rotate the same authenticated actor via the actual
# operator script. The measured upper bound includes all wall time spent
# rotating, and is conservative by one token.
until=time.monotonic()+6
while True:
    before=time.monotonic()
    r=native("/version",a)
    if limited(r):break
    must(r,200)
    assert time.monotonic()<until,"pre-rotation token bucket not depleted"
grant("rotate","rate-a")
new=grant("read","rate-a").split()[1]
assert new!=a
must(tls("/version",a),401)
accepted=0
while True:
    r=native("/version",new)
    if limited(r):break
    must(r,200);accepted+=1
    assert accepted<64,"credential rotation incorrectly replenished full principal burst"
    assert time.monotonic()<until+5
elapsed=time.monotonic()-before
assert accepted<=1+math.ceil(20*elapsed),"credential rotation reset existing actor credit"
print(json.dumps({"phase":"real-token-rotation-credit","accepted":accepted,"elapsedSeconds":round(elapsed,3),"refillBound":1+math.ceil(20*elapsed)}),flush=True)
must(tls("/version",b),200)
must(tls("/healthz"),200)
# Full metrics has its own per-verified-identity budget; ordinary scrape
# succeeds, saturation cannot debit an unrelated named user or cheap HA probe.
must(tls("/metrics",metrics),200)
must(tls("/metrics",metrics_peer),200)
must(tls("/version",metrics),403)
before=must(tls("/api/v1/namespaces/default/configmaps/rate-watch",admin),200)
def metrics_safety():
    safety()
    must(tls("/metrics",metrics_peer),200)
flood({"metrics-tls":(lambda i:tls("/metrics",metrics),{200}),
       "metrics-native":(lambda i:native("/metrics",metrics),{200})},
      metrics_safety,max_seconds=8,rate=2,burst=8)
must(tls("/metrics/ha",metrics),200)
must(tls("/version",b),200)
after=must(tls("/api/v1/namespaces/default/configmaps/rate-watch",admin),200)
assert json.loads(before[1])==json.loads(after[1]),"metrics saturation altered resource"
print("PASS: independent expensive metric scrape budgets and cheap probe availability",flush=True)
