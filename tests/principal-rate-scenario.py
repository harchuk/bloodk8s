#!/usr/bin/env python3
"""Real loopback HTTP/TLS principal profile oracle; no secret or body logging."""
import concurrent.futures as futures
import http.client
import json
import math
import socket
import threading
import time

RATE_MESSAGE = "Authenticated principal request rate exceeded"
WATCH_MESSAGE = "Authenticated principal watch capacity exceeded"


def request(port, path, token=None, *, context=None, servername=None, method="GET",
            obj=None, timeout=8, forwarded=None):
    assert isinstance(port, int) and 1024 <= port <= 65535
    headers={"Accept":"application/json"}
    if token is not None:
        headers["Authorization"]="Bearer "+token
    if forwarded:
        headers["X-Forwarded-For"]=forwarded
    data=None
    if obj is not None:
        headers["Content-Type"]="application/json"
        data=json.dumps(obj,separators=(",",":")).encode()
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=timeout)
    try:
        if context is not None:
            sock=socket.create_connection(("127.0.0.1",port),timeout=timeout)
            try:conn.sock=context.wrap_socket(sock,server_hostname=servername or "127.0.0.1")
            except BaseException:sock.close();raise
        conn.request(method,path,data,headers)
        response=conn.getresponse()
        raw=response.read(1024*1024+1)
        assert len(raw)<=1024*1024,"bounded fixture response"
        return response.status,raw,dict(response.getheaders())
    finally:conn.close()


def limiter_response(result, message=RATE_MESSAGE):
    code,raw,headers=result
    if code!=429:return False
    v=json.loads(raw)
    if v.get("message")!=message:return False
    h={k.lower():value for k,value in headers.items()}
    assert v["kind"]=="Status" and v["apiVersion"]=="v1" and v["status"]=="Failure"
    assert v["reason"]=="TooManyRequests" and v["code"]==429
    retry=int(h["retry-after"])
    assert 1<=retry<=120 and v["details"]["retryAfterSeconds"]==retry
    assert "no-store" in h["cache-control"]
    return True


def flood_shared(operations, independent, *, max_seconds=8, rate=20, burst=64):
    """Every channel sees native limiter 429, aggregate actual admissions <=
    one bucket's credit over measured monotonic window, not independent
    buckets. No synthetic clock or response, no raw payload in diagnostics."""
    start=time.monotonic()
    deadline=start+max_seconds
    lock=threading.Lock();done=threading.Event()
    admitted={name:0 for name in operations};limited={name:0 for name in operations}
    def drive(name,operation,allowed):
        for i in range(256):
            if done.is_set() or time.monotonic()>=deadline:return
            r=operation(i)
            with lock:
                if limiter_response(r):limited[name]+=1
                else:
                    assert r[0] in allowed,("unexpected status",name,r[0])
                    admitted[name]+=1
                if all(limited.values()) and all(admitted.values()):done.set()
    def safety():
        # Check real independent actor/control probe while parallel flood is active.
        checks=0
        for _ in range(3):
            independent()
            checks+=1
            if done.is_set():break
        return checks
    with futures.ThreadPoolExecutor(max_workers=len(operations)+1) as pool:
        tasks=[pool.submit(drive,name,operation,allowed) for name,(operation,allowed) in operations.items()]
        separate=pool.submit(safety)
        for task in tasks:task.result()
        checks=separate.result()
    elapsed=time.monotonic()-start
    bound=burst+math.ceil(rate*elapsed)
    print(json.dumps({"phase":"authenticated-principal-shared-bucket","admitted":admitted,"rateLimited":limited,
                      "elapsedSeconds":round(elapsed,3),"oneBucketBound":bound,"independentChecks":checks},sort_keys=True),flush=True)
    assert all(limited.values()) and all(admitted.values()),"native rate limit not qualified on every channel"
    assert sum(admitted.values())<=bound,"shared principal bucket aggregate credit exceeded"
    assert checks>=1
