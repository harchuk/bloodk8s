#!/usr/bin/env python3
"""Real CoreDNS DNS wire smoke on loopback, no privileged network needed."""
import importlib.util
import ipaddress
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

spec = importlib.util.spec_from_file_location("sync", Path(__file__).with_name("service-sync.py"))
sync = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sync)


def decode_name(data, start):
    labels = []
    offset, end = start, None
    visited = set()
    while True:
        if offset in visited or offset >= len(data):
            raise ValueError("invalid DNS compressed name")
        visited.add(offset)
        n = data[offset]
        if n == 0:
            return ".".join(labels) + ".", end if end is not None else offset + 1
        if n & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated DNS pointer")
            if end is None:
                end = offset + 2
            offset = ((n & 0x3F) << 8) | data[offset + 1]
            continue
        if n > 63 or offset + 1 + n > len(data):
            raise ValueError("invalid DNS label")
        labels.append(data[offset+1:offset+1+n].decode("ascii").lower())
        offset += n + 1


def query(port, name, qtype):
    encoded = b"".join(bytes([len(label)])+label.encode("ascii") for label in name.rstrip(".").split(".")) + b"\x00"
    raw = struct.pack("!6H", 0x4321, 0x0100, 1, 0, 0, 0) + encoded + struct.pack("!2H", qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.5)
        sock.sendto(raw, ("127.0.0.1", port))
        data = sock.recv(4096)
    ident, flags, qd, an, _, _ = struct.unpack_from("!6H", data)
    assert ident == 0x4321 and flags & 0x8000 and qd == 1 and not flags & 0x0200
    _, pos = decode_name(data, 12)
    pos += 4
    answers = set()
    for _ in range(an):
        owner, pos = decode_name(data, pos)
        kind, klass, ttl, length = struct.unpack_from("!HHIH", data, pos)
        pos += 10
        if klass == 1 and owner == name.lower():
            if kind == qtype == 1 and length == 4:
                answers.add(str(ipaddress.IPv4Address(data[pos:pos+4])))
            if kind == qtype == 33:
                priority, weight, target_port = struct.unpack_from("!3H", data, pos)
                target, _ = decode_name(data, pos+6)
                answers.add((priority, weight, target_port, target))
        pos += length
    return flags & 15, answers


def expect(proc, port, name, qtype, expected, rcode=0):
    deadline = time.monotonic() + 12
    last = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("CoreDNS exited")
        try:
            last = query(port, name, qtype)
            if last == (rcode, expected):
                return
        except (ConnectionError, socket.timeout):
            pass
        time.sleep(0.1)
    raise RuntimeError(f"DNS {name} type {qtype}: expected {(rcode, expected)}, observed {last}")


def records(peers):
    return {
        "services": [{"namespace":"default","name":"vip","clusterIP":"10.96.0.10","ports":[]}],
        "headlessServices": [{
            "namespace":"default", "name":"peers",
            "addresses":[{"ip":ip,"hostname":host} for host,ip,port in peers],
            "srv":[{"ip":ip,"hostname":host,"name":"http","protocol":"TCP","port":port} for host,ip,port in peers]
        }] if peers else []
    }


def write_zone(state, peers):
    data = records(peers)
    normal = sync.validate(data)
    sync.atomic_zone(normal, state, sync.validate_headless(data, normal))


def main():
    binary = sys.argv[1] if len(sys.argv)>1 else "/usr/local/lib/bloodk8s/bin/coredns"
    with tempfile.TemporaryDirectory() as tmp:
        state = Path(tmp)
        write_zone(state, [("peer-0","10.244.0.2",8080),("peer-1","10.244.0.3",9090)])
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        corefile=state/"Corefile"
        corefile.write_text(f"cluster.local:{port} {{\n bind 127.0.0.1\n errors\n file {state}/db.cluster.local cluster.local {{\n reload 1s\n }}\n}}\n")
        with (state/"coredns.log").open("w+") as log:
            proc=subprocess.Popen([binary,"-conf",str(corefile)],stdout=log,stderr=subprocess.STDOUT)
            try:
                domain="peers.default.svc.cluster.local."
                expect(proc,port,"vip.default.svc.cluster.local.",1,{"10.96.0.10"})
                expect(proc,port,domain,1,{"10.244.0.2","10.244.0.3"})
                expect(proc,port,"peer-0."+domain,1,{"10.244.0.2"})
                expect(proc,port,"peer-1."+domain,1,{"10.244.0.3"})
                expect(proc,port,"_http._tcp."+domain,33,{(0,100,8080,"peer-0."+domain),(0,100,9090,"peer-1."+domain)})
                print("Headless A and SRV answers from real CoreDNS match selected endpoint IPs, target ports and hostnames")
                write_zone(state,[("peer-0","10.244.0.4",8082)])
                expect(proc,port,domain,1,{"10.244.0.4"})
                expect(proc,port,"peer-0."+domain,1,{"10.244.0.4"})
                expect(proc,port,"peer-1."+domain,1,set(),rcode=3)
                expect(proc,port,"_http._tcp."+domain,33,{(0,100,8082,"peer-0."+domain)})
                print("Real zone reload changes stable hostname IP and SRV, removes departed peer")
                write_zone(state,[])
                expect(proc,port,domain,1,set(),rcode=3)
                expect(proc,port,"vip.default.svc.cluster.local.",1,{"10.96.0.10"})
                print("Headless removal returns NXDOMAIN and preserves ordinary ClusterIP DNS")
            finally:
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill();proc.wait()
                log.seek(0)
                print(log.read(),end="")


if __name__=="__main__":
    main()
