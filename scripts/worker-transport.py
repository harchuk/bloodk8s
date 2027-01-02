#!/usr/bin/env python3
"""Narrow mTLS HTTP transport for the native Blood worker session protocol."""
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
from urllib.parse import urlsplit

MAX_CONFIG = 16384
MAX_BODY = 4096
MAX_REPLY = 131072
NODE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
OPERATIONS = {"session": "GET", "register": "POST", "heartbeat": "POST", "workloads": "GET", "workload": "GET", "runtime-spec": "GET", "mesh-plan":"GET", "mesh-ack":"POST", "service-plan":"GET", "capability-get":"GET", "capability-report":"POST", "runtime-status":"POST", "waiting-status":"POST","cleanup-ack":"POST","retention-ack":"POST","log-requests":"GET","log-result":"POST"}
EPOCH = re.compile(r"[0-9a-f]{64}")
SUBDOMAIN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")
UID = re.compile(r"bloodk8s-[1-9][0-9]{0,19}")
RV = re.compile(r"[1-9][0-9]{0,19}")

def input_limit(op):
    return 98304 if op=="log-result" else (17408 if op in ("runtime-status","cleanup-ack") else MAX_BODY)

def path_for(name,op,body):
    base=f"/internal/v1/nodes/{name}"
    if op in ("session","register","heartbeat"):
        return f"{base}/{op}"
    require(isinstance(body,dict) and isinstance(body.get("epoch"),str) and EPOCH.fullmatch(body["epoch"]))
    if op in ("capability-get","capability-report"):
        require(set(body)=={"epoch"} if op=="capability-get" else set(body)=={"epoch","report"})
        if op=="capability-report":require(isinstance(body["report"],dict))
        return f"{base}/session/{body['epoch']}/execution-capability"
    if op in ("log-requests","log-result"):
        suffix=f"{base}/session/{body['epoch']}/log-requests"
        if op=="log-requests":
            require(set(body)=={"epoch"})
            return suffix
        require(set(body)=={"epoch","requestId","response"} and isinstance(body["requestId"],str) and EPOCH.fullmatch(body["requestId"]) and isinstance(body["response"],dict))
        return suffix+"/"+body["requestId"]
    if op=="service-plan":
        require(set(body)=={"epoch"})
        return f"{base}/session/{body['epoch']}/service-plan"
    if op in ("mesh-plan","mesh-ack"):
        require(set(body)=={"epoch"} if op=="mesh-plan" else set(body)=={"epoch","nodeUID","enrollmentUid","enrollmentGeneration","clusterID","meshGeneration","receiptDigest","sequence","applied"})
        return f"{base}/session/{body['epoch']}/mesh-plan"+("/ack" if op=="mesh-ack" else "")
    suffix=f"/session/{body['epoch']}/workloads"
    if op in ("runtime-status","waiting-status","cleanup-ack","retention-ack"):
        require(set(body)=={"epoch","namespace","pod","report"} and isinstance(body["report"],dict))
        ns,pod=body["namespace"],body["pod"]
        require(isinstance(ns,str) and isinstance(pod,str) and NODE.fullmatch(ns) and len(pod)<=253 and SUBDOMAIN.fullmatch(pod))
        return f"{base}{suffix}/{ns}/{pod}/"+("runtime-status" if op=="runtime-status" else (op if op in ("cleanup-ack","retention-ack") else "status"))
    if op=="workloads":
        require(set(body)=={"epoch"})
        return base+suffix
    if op=="workload":
        require(set(body)=={"epoch","namespace","pod"})
        ns,pod=body["namespace"],body["pod"]
        require(isinstance(ns,str) and isinstance(pod,str) and NODE.fullmatch(ns) and len(pod)<=253 and SUBDOMAIN.fullmatch(pod))
        return f"{base}{suffix}/{ns}/{pod}"
    require(op=="runtime-spec" and set(body)=={"epoch","namespace","pod","uid","rv"})
    ns,pod,uid,rv=[body[k] for k in ("namespace","pod","uid","rv")]
    require(all(isinstance(v,str) for v in (ns,pod,uid,rv)) and NODE.fullmatch(ns) and len(pod)<=253 and SUBDOMAIN.fullmatch(pod) and UID.fullmatch(uid) and RV.fullmatch(rv))
    return f"{base}{suffix}/{ns}/{pod}/runtime-spec/{uid}/{rv}"

def require(value):
    if not value:
        raise ValueError("invalid worker transport configuration")

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result

def owned_file(raw, private):
    require(isinstance(raw, str) and raw.startswith("/") and os.path.normpath(raw) == raw)
    f = Path(raw)
    for parent in f.parents:
        mode = parent.lstat()
        require(stat.S_ISDIR(mode.st_mode) and mode.st_uid in (0, os.geteuid()))
        require(not mode.st_mode & 0o022 or (mode.st_uid == 0 and mode.st_mode & stat.S_ISVTX))
    mode=f.lstat()
    require(stat.S_ISREG(mode.st_mode) and mode.st_nlink==1)
    if private:
        require(mode.st_uid==os.geteuid() and stat.S_IMODE(mode.st_mode)==0o600)
    else:
        require(mode.st_uid in (0,os.geteuid()) and not mode.st_mode & 0o022)
    return f

def load_config(raw):
    path=owned_file(raw,True)
    require(path.stat().st_size<=MAX_CONFIG)
    cfg=json.loads(path.read_bytes(),object_pairs_hook=unique)
    require(isinstance(cfg,dict) and set(cfg)=={"endpoint","nodeName","caFile","certFile","keyFile","maxPods"})
    name=cfg["nodeName"]
    require(isinstance(name,str) and NODE.fullmatch(name) and name!="bloodk8s")
    require(type(cfg["maxPods"]) is int and 1<=cfg["maxPods"]<=250)
    endpoint=cfg["endpoint"]
    require(isinstance(endpoint,str) and len(endpoint)<=512 and not any(ch.isspace() for ch in endpoint))
    url=urlsplit(endpoint)
    require(url.scheme=="https" and url.hostname and url.username is None and url.password is None and url.path in ("","/") and not url.query and not url.fragment)
    require("%" not in url.netloc and "\\" not in url.netloc)
    port=443 if url.port is None else url.port
    require(0<port<=65535)
    ca=owned_file(cfg["caFile"],False)
    cert=owned_file(cfg["certFile"],False)
    key=owned_file(cfg["keyFile"],True)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=str(ca))
    ctx.load_cert_chain(str(cert),str(key))
    return cfg,url,port,ctx

def request(config,op,raw):
    require(op in OPERATIONS)
    cfg,url,port,ctx=load_config(config)
    method=OPERATIONS[op]
    if method=="GET":
        if op=="session":
            require(raw==b"")
            params={}
        else:
            require(0<len(raw)<=MAX_BODY)
            params=json.loads(raw,object_pairs_hook=unique)
        body=None
        headers={}
    else:
        require(0<len(raw)<=input_limit(op))
        parsed=json.loads(raw,object_pairs_hook=unique)
        require(isinstance(parsed,dict))
        params=parsed if op in ("mesh-ack","runtime-status","waiting-status","capability-report","cleanup-ack","retention-ack","log-result") else {}
        if op=="log-result":
            require(isinstance(parsed.get("response"),dict))
            body=json.dumps(parsed["response"],separators=(",",":")).encode()
            require(len(body)<=98304)
        elif op in ("runtime-status","waiting-status","capability-report","cleanup-ack","retention-ack"):
            require(isinstance(parsed.get("report"),dict))
            body=json.dumps(parsed["report"],separators=(",",":")).encode()
            require(len(body)<=(16384 if op in ("runtime-status","cleanup-ack") else MAX_BODY))
        else:
            body=raw
        headers={"Content-Type":"application/json"}
    path=path_for(cfg["nodeName"],op,params)
    # Direct pinned TLS. http.client neither reads proxy env nor follows redirects.
    conn=http.client.HTTPSConnection(url.hostname,port,timeout=5,context=ctx)
    try:
        conn.request(method,path,body=body,headers=headers)
        reply=conn.getresponse()
        limit=262144 if op in ("mesh-plan","service-plan") else (MAX_REPLY if op=="workloads" else (65536 if op=="runtime-spec" else (16384 if op in ("workload","runtime-status","waiting-status","cleanup-ack","retention-ack","log-requests") else 4096)))
        data=reply.read(limit+1)
        require(len(data)<=limit)
        # Raw error bodies/credentials never cross into worker logs/state.
        result=json.loads(data,object_pairs_hook=unique) if reply.status==200 else None
        require(result is None or isinstance(result,dict))
        return {"status":reply.status,"body":result}
    finally:
        conn.close()

if __name__=="__main__":
    try:
        require(len(sys.argv)==3)
        body=sys.stdin.buffer.read(input_limit(sys.argv[2])+1)
        envelope=json.dumps(request(sys.argv[1],sys.argv[2],body),separators=(",",":"),ensure_ascii=False)
        require(len(envelope.encode("utf-8"))<=270336)
        print(envelope)
    except (OSError,ssl.SSLError,http.client.HTTPException,ValueError,TypeError,RecursionError,OverflowError):
        print('{"status":0,"body":null}')
