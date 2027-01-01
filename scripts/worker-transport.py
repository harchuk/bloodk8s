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
MAX_REPLY = 65536
NODE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
OPERATIONS = {"session": "GET", "register": "POST", "heartbeat": "POST"}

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
        require(raw==b"")
        body=None
        headers={}
    else:
        require(0<len(raw)<=MAX_BODY)
        require(isinstance(json.loads(raw,object_pairs_hook=unique),dict))
        body=raw
        headers={"Content-Type":"application/json"}
    # Direct pinned TLS. http.client neither reads proxy env nor follows redirects.
    conn=http.client.HTTPSConnection(url.hostname,port,timeout=5,context=ctx)
    try:
        conn.request(method,f"/internal/v1/nodes/{cfg['nodeName']}/{op}",body=body,headers=headers)
        reply=conn.getresponse()
        data=reply.read(MAX_REPLY+1)
        require(len(data)<=MAX_REPLY)
        # Raw error bodies/credentials never cross into worker logs/state.
        result=json.loads(data,object_pairs_hook=unique) if reply.status==200 else None
        require(result is None or isinstance(result,dict))
        return {"status":reply.status,"body":result}
    finally:
        conn.close()

if __name__=="__main__":
    try:
        require(len(sys.argv)==3)
        body=sys.stdin.buffer.read(MAX_BODY+1)
        print(json.dumps(request(sys.argv[1],sys.argv[2],body),separators=(",",":")))
    except (OSError,ssl.SSLError,http.client.HTTPException,ValueError,TypeError,RecursionError,OverflowError):
        print('{"status":0,"body":null}')
