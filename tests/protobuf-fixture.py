#!/usr/bin/env python3
"""Synthetic Kubernetes protobuf wire fixtures from the pinned official schema."""
import argparse
import re
import sys


def varint(number):
    out = bytearray()
    while number > 127:
        out.append(number & 127 | 128)
        number >>= 7
    out.append(number)
    return bytes(out)


def field(number, value):
    if isinstance(value, str):
        value = value.encode()
    return varint(number * 8 + 2) + varint(len(value)) + value


def scalar(number, value):
    return varint(number * 8) + varint(value)


def entry(key, value):
    return field(1, key) + field(2, value)


p = argparse.ArgumentParser(description=__doc__)
p.add_argument("kind", choices=("secret", "networkpolicy", "networkpolicy-egress", "daemonset", "statefulset"))
p.add_argument("--name", required=True)
p.add_argument("--namespace", default="default")
p.add_argument("--unknown-field", action="store_true")
p.add_argument("--status", choices=("default","nonzero","extra"), default="default")
args = p.parse_args()
for name in (args.name,args.namespace):
    assert len(name) <= 63 and re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?",name)
# Official ObjectMeta: name=1, namespace=3. All fixture data is synthetic.
meta = field(1,args.name) + field(3,args.namespace)
if args.unknown_field:
    meta += scalar(999,1)
if args.kind=="secret":
    version,kind="v1","Secret"
    # Secret: metadata=1, data=2, type=3, stringData=4, immutable=5.
    raw=field(1,meta)+field(2,entry("binary",b"\x00\xff"))+field(2,entry("empty",b""))+field(3,"Opaque")+field(4,entry("key","synthetic-wire-proof"))+scalar(5,1)
elif args.kind in ("networkpolicy","networkpolicy-egress"):
    version,kind="networking.k8s.io/v1","NetworkPolicy"
    # NetworkPolicy: metadata=1, spec=2; spec podSelector=1, policyTypes=4.
    # Only a deliberately nonexistent fixture label is isolated.
    selector=field(1,entry("app","protobuf-fixture-no-pods"))
    if args.kind=="networkpolicy-egress":
        # Official spec.egress=3, egressRule.ports=1/to=2; peer.podSelector=1.
        # NetworkPolicyPort.protocol=1/port=2; IntOrString type=1/intVal=2.
        destination=field(1,entry("app","protobuf-fixture-destination-no-pods"))
        peer=field(1,destination)
        port=field(1,"TCP")+field(2,scalar(1,0)+scalar(2,443))
        spec=field(1,selector)+field(3,field(1,port)+field(2,peer))+field(4,"Egress")
    else:spec=field(1,selector)+field(4,"Ingress")
    raw=field(1,meta)+field(2,spec)
else:
    version="apps/v1"
    # Official generated types: template metadata labels=11, PodSpec
    # containers=2, restartPolicy=3, nodeSelector=7. Nonexistent node
    # selector prevents a fixture DaemonSet from creating live workloads.
    labels=field(11,entry("app","protobuf-fixture-no-pods"))
    selector=field(1,entry("app","protobuf-fixture-no-pods"))
    container=field(1,"probe")+field(2,"busybox:1.36")
    pod=field(2,container)+field(3,"Always")+field(7,entry("bloodk8s.io/protobuf-fixture","never"))
    template=field(1,labels)+field(2,pod)
    if args.kind=="daemonset":
        kind="DaemonSet"
        spec=field(1,selector)+field(2,template)
        status=b"".join(scalar(n,1 if n==1 and args.status=="nonzero" else 0) for n in (1,2,3,4))
    else:
        kind="StatefulSet"
        spec=scalar(1,0)+field(2,selector)+field(3,template)+field(5,"codec-peers")
        status=scalar(2,1 if args.status=="nonzero" else 0)+scalar(11,0)
    if args.status=="extra":
        status+=scalar(9,0)  # optional collisionCount pointer, explicitly present
    raw=field(1,meta)+field(2,spec)+field(3,status)
# Kubernetes runtime.Unknown envelope: TypeMeta=1, Raw=2; APIVersion=1, Kind=2.
sys.stdout.buffer.write(b"k8s\x00"+field(1,field(1,version)+field(2,kind))+field(2,raw))
