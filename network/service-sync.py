#!/usr/bin/env python3
"""Mechanism only: apply a complete desired IPv4 Service/endpoints snapshot.

The Blood control plane allocates addresses and computes endpoint readiness and
selection. This process does not read API state, select Pods, or reconcile.
"""
import argparse
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PODS = ipaddress.IPv4Network("10.244.0.0/24")
SERVICES = ipaddress.IPv4Network("10.96.0.0/24")
BRIDGE = "blood0"
DNS = "10.244.0.1"
STATE = Path("/var/lib/bloodk8s/network")
LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
NAT_CHAINS = ("BLOODK8S-SVC", "BLOODK8S-SNAT")
FILTER_CHAINS = ("BLOODK8S-FORWARD", "BLOODK8S-OUTPUT", "BLOODK8S-INPUT")


def ip_in(value, network, gateway=None):
    ip = ipaddress.IPv4Address(value)
    if ip not in network or ip in (network.network_address, network.broadcast_address, gateway):
        raise ValueError(f"{ip} is not an allocatable address in {network}")
    return str(ip)


def port_no(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError(f"invalid port: {value!r}")
    return value


def validate(data):
    if not isinstance(data, dict) or not isinstance(data.get("services"), list):
        raise ValueError("expected an object with a services array")
    services = []
    seen = set()
    ips = set()
    for svc in data["services"]:
        name, ns = svc["name"], svc["namespace"]
        if not isinstance(name, str) or not isinstance(ns, str) or not LABEL.fullmatch(name) or not LABEL.fullmatch(ns):
            raise ValueError("invalid DNS service or namespace name")
        key = ns, name
        vip = ip_in(svc["clusterIP"], SERVICES)
        if key in seen or vip in ips:
            raise ValueError("duplicate service name or ClusterIP")
        seen.add(key)
        ips.add(vip)
        ports = []
        used = set()
        for p in svc["ports"]:
            proto = p.get("protocol", "TCP").lower()
            if proto not in ("tcp", "udp"):
                raise ValueError("only TCP/UDP supported")
            port = port_no(p["port"])
            if (proto, port) in used:
                raise ValueError(f"duplicate service port {proto}/{port}")
            used.add((proto, port))
            endpoints = set()
            for ep in p["endpoints"]:
                endpoints.add((ip_in(ep["ip"], PODS, ipaddress.IPv4Address(DNS)), port_no(ep["port"])))
            ports.append((proto, port, sorted(endpoints)))
        services.append((ns, name, vip, sorted(ports)))
    return sorted(services)


def render_nat(services):
    lines = ["*nat", *[f":{name} - [0:0]" for name in NAT_CHAINS],
             *[f"-F {name}" for name in NAT_CHAINS]]
    for _, _, vip, ports in services:
        for proto, port, endpoints in ports:
            for i, (ip, target) in enumerate(endpoints):
                remaining = len(endpoints) - i
                random = f" -m statistic --mode random --probability {1/remaining:.11f}" if remaining > 1 else ""
                lines.append(f"-A BLOODK8S-SVC -d {vip}/32 -p {proto} --dport {port}{random} -j DNAT --to-destination {ip}:{target}")
    # A reply from a same-bridge endpoint must return through the NAT host.
    # This also handles a Pod connecting to its own Service (hairpin).
    lines.append(f"-A BLOODK8S-SNAT -s {PODS} -o {BRIDGE} -m conntrack --ctstate DNAT --ctorigdst {SERVICES} --ctdir ORIGINAL -j MASQUERADE")
    return "\n".join(lines + ["COMMIT", ""])


def render_filter():
    lines = ["*filter", *[f":{name} - [0:0]" for name in FILTER_CHAINS],
             *[f"-F {name}" for name in FILTER_CHAINS]]
    # DNAT precedes filter hooks; unresolved VIPs must not leak to uplink.
    lines.extend([
        f"-A BLOODK8S-FORWARD -d {SERVICES} -j REJECT",
        f"-A BLOODK8S-OUTPUT -d {SERVICES} -j REJECT",
        f"-A BLOODK8S-FORWARD -i {BRIDGE} -s {PODS} -j ACCEPT",
        f"-A BLOODK8S-FORWARD -o {BRIDGE} -d {PODS} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        f"-A BLOODK8S-INPUT -i {BRIDGE} -d {DNS}/32 -p udp --dport 53 -j ACCEPT",
        f"-A BLOODK8S-INPUT -i {BRIDGE} -d {DNS}/32 -p tcp --dport 53 -j ACCEPT",
    ])
    return "\n".join(lines + ["COMMIT", ""])


def render_zone(services, serial):
    # Absolute owner names avoid inherited origin subtleties.
    lines = [
        "$ORIGIN cluster.local.", "$TTL 5",
        f"@ IN SOA ns.cluster.local. hostmaster.cluster.local. ({serial} 30 10 300 5)",
        "@ IN NS ns.cluster.local.", f"ns IN A {DNS}",
    ]
    for ns, name, vip, _ in services:
        lines.append(f"{name}.{ns}.svc.cluster.local. IN A {vip}")
    return "\n".join(lines) + "\n"


def run(args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def iptables(table, *args, **kwargs):
    return run(["iptables", "-w", "10", "-t", table, *args], **kwargs)


def ensure_chain(table, name):
    existing = subprocess.run(["iptables", "-w", "10", "-t", table, "-S", name],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if existing.returncode:
        iptables(table, "-N", name)


def ensure_hook(table, parent, match, chain):
    args = [*match, "-j", chain]
    existing = subprocess.run(["iptables", "-w", "10", "-t", table, "-C", parent, *args],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if existing.returncode:
        iptables(table, "-I", parent, "1", *args)


def atomic_zone(services, state):
    zone = state / "db.cluster.local"
    serial = 0
    if zone.exists():
        previous = zone.read_text()
        match = re.search(r"IN SOA [^\n]*\((\d+) ", previous)
        if match:
            serial = int(match.group(1))
        if previous == render_zone(services, serial):
            return
    serial = (serial + 1) % (2 ** 32)
    fd, tmp = tempfile.mkstemp(prefix=".zone-", dir=state)
    try:
        with os.fdopen(fd, "w") as out:
            out.write(render_zone(services, serial))
            out.flush()
            os.fsync(out.fileno())
            os.fchmod(out.fileno(), 0o644)
        os.replace(tmp, zone)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def atomic_snapshot(data, state):
    fd, tmp = tempfile.mkstemp(prefix=".services-", dir=state)
    try:
        with os.fdopen(fd, "w") as out:
            json.dump(data, out, sort_keys=True)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
            os.fchmod(out.fileno(), 0o644)
        os.replace(tmp, state / "services.json")
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def apply(services, state, data):
    state.mkdir(parents=True, exist_ok=True)
    with (state / "service-sync.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for chain in NAT_CHAINS:
            ensure_chain("nat", chain)
        for chain in FILTER_CHAINS:
            ensure_chain("filter", chain)
        run(["iptables-restore", "-w", "10", "--noflush"], input=render_nat(services))
        run(["iptables-restore", "-w", "10", "--noflush"], input=render_filter())
        ensure_hook("nat", "PREROUTING", ["-i", BRIDGE, "-d", str(SERVICES)], NAT_CHAINS[0])
        ensure_hook("nat", "OUTPUT", ["-d", str(SERVICES)], NAT_CHAINS[0])
        ensure_hook("nat", "POSTROUTING", ["-o", BRIDGE], NAT_CHAINS[1])
        ensure_hook("filter", "FORWARD", [], FILTER_CHAINS[0])
        ensure_hook("filter", "OUTPUT", [], FILTER_CHAINS[1])
        ensure_hook("filter", "INPUT", [], FILTER_CHAINS[2])
        atomic_zone(services, state)
        atomic_snapshot(data, state)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", help="JSON file, or - for stdin")
    parser.add_argument("--state-dir", type=Path, default=STATE)
    parser.add_argument("--dry-run", action="store_true", help="print rules and DNS; no changes")
    args = parser.parse_args()
    if args.snapshot == "-":
        import sys
        data = json.load(sys.stdin)
    else:
        with open(args.snapshot) as inp:
            data = json.load(inp)
    services = validate(data)
    if args.dry_run:
        print(render_nat(services), render_filter(), render_zone(services, 1), sep="")
    else:
        if os.geteuid() != 0:
            raise PermissionError("service sync requires root (CAP_NET_ADMIN)")
        apply(services, args.state_dir, data)


if __name__ == "__main__":
    main()
