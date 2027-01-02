#!/usr/bin/env python3
"""Actual disposable loopback sockets for fixture-only guarded Pull publication.

The synthetic fixture owner/credential generations are NOT actual etcd,
Kubernetes auth, or a runtime/production authority claim. Consume is a pre-send linearization
point, not a guarantee against revocation after consume/kernel publication.
"""
import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
LIMIT=8192
WAIT=3.0
REQUEST=b"GET /fixture/guard HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"


def require(condition,message):
    if not condition:
        raise AssertionError(message)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]


def read_wire(sock):
    wire=b""
    while len(wire)<LIMIT:
        try:data=sock.recv(min(4096,LIMIT-len(wire)))
        except ConnectionResetError:break
        if not data:break
        wire+=data
    require(len(wire)<LIMIT,"fixture response exceeded cap")
    return wire


def parse_response(wire):
    head,separator,body=wire.partition(b"\r\n\r\n")
    require(separator==b"\r\n\r\n","actual socket did not receive a response head")
    status=int(head.split(b" ",2)[1])
    if b"transfer-encoding: chunked" not in head.lower():
        lengths=[int(line.split(b":",1)[1].strip()) for line in head.lower().split(b"\r\n")
                 if line.startswith(b"content-length:")]
        complete=len(lengths)==1 and lengths[0]==len(body)
        return status,head,body,complete,wire
    content=b""
    rest=body
    complete=False
    while rest:
        n,sep,tail=rest.partition(b"\r\n")
        if not sep:break
        size=int(n,16)
        if size==0:
            complete=(tail==b"\r\n")
            break
        if len(tail)<size+2:break
        require(tail[size:size+2]==b"\r\n","malformed actual chunk framing")
        content+=tail[:size]
        rest=tail[size+2:]
    return status,head,content,complete,wire


def raw_response(sock):
    return parse_response(read_wire(sock))


def protected(t):
    return ("fixture-data-%d-%d"%(t["id"],t["gen"])).encode()


def assert_owned_loopback(pid,port):
    # Linux CI: check the actual owned listening socket, not only successful
    # loopback connect (which would also work on an ANY_ADDR listener).
    owned=set()
    for fd in (Path("/proc")/str(pid)/"fd").iterdir():
        try:target=os.readlink(fd)
        except FileNotFoundError:continue
        if target.startswith("socket:[") and target.endswith("]"):
            owned.add(target[8:-1])
    matches=[]
    for family in ("tcp","tcp6"):
        table=Path("/proc")/str(pid)/"net"/family
        for line in table.read_text().splitlines()[1:]:
            cols=line.split()
            addr,number=cols[1].split(":")
            if int(number,16)==port and cols[3]=="0A" and cols[9] in owned:
                matches.append((family,addr))
    require(matches==[("tcp","0100007F")],"fixture listener not exact owned IPv4 loopback")


class Fixture:
    def __init__(self,binary,connections,log):
        self.port=free_port()
        self.log=log
        self.proc=subprocess.Popen([str(binary),str(self.port),str(connections)],
                                   stdin=subprocess.DEVNULL,stdout=log,stderr=log)
        self.control=http.client.HTTPConnection("127.0.0.1",self.port,timeout=WAIT)
        deadline=time.monotonic()+WAIT
        try:
            while True:
                try:
                    self.status()
                    assert_owned_loopback(self.proc.pid,self.port)
                    break
                except (OSError,http.client.HTTPException):
                    self.control.close()
                    require(self.proc.poll() is None,"fixture process exited")
                    require(time.monotonic()<deadline,"fixture bind unavailable")
                    time.sleep(.05)
        except BaseException:
            self.stop()
            raise

    def request(self,method,path):
        self.control.request(method,path)
        r=self.control.getresponse();raw=r.read(LIMIT+1)
        require(len(raw)<=LIMIT and r.status==200,"fixture control request failed")
        return raw

    def status(self):
        return json.loads(self.request("GET","/fixture/status"))

    def action(self,action):
        self.request("POST","/fixture/"+action)

    def wait(self,predicate):
        deadline=time.monotonic()+WAIT
        while True:
            require(self.proc.poll() is None,"fixture process exited")
            state=self.status()
            result=predicate(state)
            if result:return result
            require(time.monotonic()<deadline,"fixture predicate not reached")
            time.sleep(.025)

    def request_guard(self):
        s=socket.create_connection(("127.0.0.1",self.port),timeout=WAIT)
        s.settimeout(WAIT)
        s.sendall(REQUEST)
        return s

    def ready(self):
        return self.wait(lambda state:next((t for t in state["tickets"] if t["ready"]),None))

    def stop(self):
        self.control.close()
        if self.proc.poll() is None:
            self.proc.terminate()
            try:self.proc.wait(timeout=WAIT)
            except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=WAIT)


def expect_success(sock,t,exclude=None):
    code,_,body,complete,wire=raw_response(sock)
    require(code==200 and complete,"valid ticket failed actual complete response")
    require(json.loads(body)=={"protected":protected(t).decode()},"wrong exact ticket payload")
    require(wire.count(protected(t))==1,"duplicate payload emission")
    if exclude is not None:
        require(protected(exclude) not in wire,"late stale connection payload disclosed")


def expect_denial(sock,t):
    code,_,body,complete,wire=raw_response(sock)
    require(code==503 and complete,"guard failure did not return complete 503")
    require(protected(t) not in wire and b"fixture-data-" not in wire,"denied payload disclosed")
    require(json.loads(body)["code"]==503,"missing fixed safe error body")


def first_cases(binary,log):
    f=Fixture(binary,4,log)
    try:
        # Actual ordinary success while the reactor is responsive during a
        # parked worker. Only the eventual Pull may carry the protected bytes.
        with f.request_guard() as s:
            t=f.ready()
            require(f.request("GET","/fixture/fast")==b"fast-fixture","reactor blocked with parked worker")
            f.action("release");expect_success(s,t)
        f.wait(lambda x:not x["tickets"])
        # Authority generation changes after actual worker preparation.
        with f.request_guard() as s:
            t=f.ready();f.action("fence");f.action("release");expect_denial(s,t)
        f.action("restore")
        # A false -> true visible owner ABA must not authorize old ticket.
        with f.request_guard() as s:
            t=f.ready();f.action("fence");f.action("restore");f.action("release");expect_denial(s,t)
        # Independent credential generation revocation.
        with f.request_guard() as s:
            t=f.ready();f.action("revoke");f.action("release");expect_denial(s,t)
        f.action("restore")
        # Before publishing body even after a valid 200 head, an unexpected
        # invalidation must abort; no complete false success or stale bytes.
        with f.request_guard() as s:
            t=f.ready();f.action("fence-after-head");f.action("release")
            wire=read_wire(s)
            # The reactor can abort before a queued head flushes at all, or
            # after the 200 head but before the terminal chunk. Neither is
            # a complete HTTP success, and no protected body is permitted.
            if b"\r\n\r\n" in wire:
                code,_,_,complete,_=parse_response(wire)
                require(code==200 and not complete,"invalidated post-head stream returned complete success")
            else:require(not wire or wire.startswith(b"HTTP/1.1 200"),"unexpected partial aborted head")
            require(protected(t) not in wire and b"fixture-data-" not in wire,"post-head body leaked")
        f.action("restore")
        # One active, one queued and bounded immediate refusal, while
        # ordinary reactor control remains responsive.
        with f.request_guard() as first:
            t1=f.ready()
            with f.request_guard() as second:
                rows=f.wait(lambda x:x["tickets"] if len(x["tickets"])==2 else None)
                t2=next(t for t in rows if t["id"]!=t1["id"])
                require(not t2["ready"],"second worker bypassed one-worker bound")
                with f.request_guard() as shed:
                    code,_,_,complete,wire=raw_response(shed)
                    require(code==503 and complete and b"fixture-data-" not in wire,"saturation leaked or did not fail closed")
                require(f.request("GET","/fixture/fast")==b"fast-fixture","saturated lane blocked reactor")
                f.action("release");expect_success(first,t1);expect_success(second,t2)
        state=f.wait(lambda x:x if not x["tickets"] else None)
        require(state["emitted"]==3 and state["denied"]==3 and state["aborted"]>=1 and state["rejected"]>=1,
                "incorrect fixture publication/rejection accounting")
        return {"actualSocketSuccess":True,"actualFencedDenial":True,"actualOwnerGenerationABA":True,
                "actualCredentialGenerationRevoked":True,"actualPostHeadAbortNoPayload":True,
                "actualOneActiveOneQueuedSaturation":True,"reactorFastWhileParked":True,"firstCaseCounts":state}
    finally:f.stop()


def reuse_case(binary,log):
    # The persistent control connection occupies one of just two slots:
    # the next guarded connection must use the disconnected worker's slot
    # with a new generation while its old offload completion is still parked.
    f=Fixture(binary,2,log)
    try:
        old=f.request_guard()
        try:t_old=f.ready()
        finally:
            old.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack("ii",1,0))
            old.close()
        f.wait(lambda x:not x["tickets"] and x["canceled"]>=1)
        with f.request_guard() as replacement:
            row=f.wait(lambda x:x["tickets"][0] if len(x["tickets"])==1 else None)
            require(row["slot"]==t_old["slot"] and row["gen"]!=t_old["gen"] and
                    row["conn"]!=t_old["conn"] and row["id"]!=t_old["id"],"actual generational slot reuse not observed")
            require(not row["ready"],"old blocked worker unexpectedly completed")
            f.action("release")
            expect_success(replacement,row,exclude=t_old)
        state=f.wait(lambda x:x if not x["tickets"] else None)
        require(state["prepared"]==2 and state["emitted"]==1 and state["canceled"]>=1,
                "late canceled outcome survived or duplicate emitted")
        return {"actualDisconnectBeforeCompletion":True,"actualSameSlotNewGeneration":True,
                "lateOldCompletionNoBytesToReplacement":True,"reuseCaseCounts":state}
    finally:f.stop()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary",type=Path,required=True)
    a=p.parse_args()
    require(os.environ.get("BLOODK8S_TRANSPORT_FIXTURE_DISPOSABLE")=="1","explicit disposable fixture guard required")
    binary=a.binary.resolve()
    require(binary.name=="bloodk8s-guarded-pull-fixture" and binary.is_file() and os.access(binary,os.X_OK),
            "fixture executable must be exact isolated fixture binary")
    os.umask(0o077)
    no_guard=dict(os.environ);no_guard.pop("BLOODK8S_TRANSPORT_FIXTURE_DISPOSABLE",None)
    refused=subprocess.run([str(binary),str(free_port()),"2"],env=no_guard,timeout=WAIT,
                           stdin=subprocess.DEVNULL,capture_output=True)
    require(refused.returncode!=0,"native fixture accepted missing disposable guard")
    with tempfile.TemporaryDirectory(prefix="blood-guarded-pull-") as d:
        with (Path(d)/"fixture.log").open("wb") as log:
            result=first_cases(binary,log)
            result.update(reuse_case(binary,log))
    print(json.dumps({"status":"passed","scope":"actual loopback socket transport; synthetic fixture authority only",
                      "productionAuthorityVerified":False, "runtimeHAVerified":False,
                      "nativeDisposableGuardVerified":True,"ownedLoopbackListenerVerified":True, **result},sort_keys=True),flush=True)


if __name__=="__main__":
    main()
