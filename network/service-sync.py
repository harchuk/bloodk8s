#!/usr/bin/env python3
"""Mechanism only: apply IPv4 Service/endpoints and explicit ingress tuples.

The Blood control plane allocates addresses and computes endpoint readiness and
selection. This process does not read API state, select Pods, or reconcile.
"""
import argparse
import fcntl
import ipaddress
import importlib.util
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
FILTER_CHAINS = ("BLOODK8S-FORWARD", "BLOODK8S-OUTPUT", "BLOODK8S-INPUT", "BLOODK8S-INGRESS", "BLOODK8S-EGRESS", "BLOODK8S-ALLOW",
                 "BLOODK8S-QSRC", "BLOODK8S-QDST")


def ip_in(value, network, gateway=None):
    ip = ipaddress.IPv4Address(value)
    if ip not in network or ip in (network.network_address, network.broadcast_address, gateway):
        raise ValueError(f"{ip} is not an allocatable address in {network}")
    return str(ip)


def port_no(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError(f"invalid port: {value!r}")
    return value


def validate(data, endpoint_ip=None):
    if endpoint_ip is None:endpoint_ip=lambda value:ip_in(value,PODS,ipaddress.IPv4Address(DNS))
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
                endpoints.add((endpoint_ip(ep["ip"]), port_no(ep["port"])))
            ports.append((proto, port, sorted(endpoints)))
        services.append((ns, name, vip, sorted(ports)))
    return sorted(services)


def validate_headless(data, services, endpoint_ip=None):
    """Validate concrete native DNS rows; headless Services never enter NAT."""
    rows = data.get("headlessServices", [])
    if not isinstance(rows, list) or len(rows) > 64:
        raise ValueError("invalid headless service plan")
    seen = {(ns, name) for ns, name, _, _ in services}
    result = []
    total_srv = 0
    if endpoint_ip is None:endpoint_ip=lambda value:ip_in(value,PODS,ipaddress.IPv4Address(DNS))
    for svc in rows:
        if not isinstance(svc, dict) or set(svc) != {"namespace", "name", "addresses", "srv"}:
            raise ValueError("invalid headless service record")
        ns, name = svc["namespace"], svc["name"]
        if not isinstance(ns, str) or not isinstance(name, str) or not LABEL.fullmatch(ns) or not LABEL.fullmatch(name):
            raise ValueError("invalid headless DNS service/namespace")
        if (ns, name) in seen:
            raise ValueError("duplicate DNS service identity")
        seen.add((ns, name))
        addresses, records = svc["addresses"], svc["srv"]
        if not isinstance(addresses, list) or len(addresses) > 253 or not isinstance(records, list):
            raise ValueError("invalid headless DNS rows")
        total_srv += len(records)
        if total_srv > 16384:
            raise ValueError("headless SRV budget exceeded")
        resolved = {}
        for a in addresses:
            if not isinstance(a, dict) or set(a) != {"ip", "hostname"} or not isinstance(a["ip"], str):
                raise ValueError("invalid headless address")
            ip = endpoint_ip(a["ip"])
            host = a["hostname"]
            if not isinstance(host, str) or (host and not LABEL.fullmatch(host)):
                raise ValueError("invalid headless host label")
            if ip in resolved:
                raise ValueError("duplicate headless endpoint IP")
            resolved[ip] = host
        srv = set()
        for record in records:
            if not isinstance(record, dict) or set(record) != {"ip", "hostname", "name", "protocol", "port"}:
                raise ValueError("invalid headless SRV record")
            if not isinstance(record["ip"], str):
                raise ValueError("invalid SRV address")
            ip = endpoint_ip(record["ip"])
            host, portname, proto = record["hostname"], record["name"], record["protocol"]
            if not isinstance(host, str) or resolved.get(ip) != host:
                raise ValueError("SRV target must be a selected headless address")
            if not isinstance(portname, str) or len(portname) > 62 or not LABEL.fullmatch(portname) or proto not in ("TCP", "UDP"):
                raise ValueError("invalid named SRV service port")
            srv.add((portname, proto.lower(), port_no(record["port"]), ip, host))
        result.append((ns, name, sorted(resolved.items()), sorted(srv)))
    return sorted(result)


def validate_direction(data, ingress):
    """Validate concrete Blood planner output, not Kubernetes policies."""
    plan_key = "ingressPolicies" if ingress else "egressPolicies"
    isolated_key = "destinationIP" if ingress else "sourceIP"
    peer_key = "sourceIP" if ingress else "destinationIP"
    policies = data.get(plan_key, [])
    if not isinstance(policies, list) or len(policies) > 253:
        raise ValueError("invalid ingress policy plan")
    result = {}
    count = 0
    gateway = ipaddress.IPv4Address(DNS)
    for entry in policies:
        if not isinstance(entry, dict) or set(entry) != {isolated_key, "allow"}:
            raise ValueError("invalid isolated destination")
        if not isinstance(entry[isolated_key], str):
            raise ValueError("destination must be an IPv4 string")
        destination = ip_in(entry[isolated_key], PODS, gateway)
        rules = entry["allow"]
        if destination in result or not isinstance(rules, list) or len(rules) > 4096:
            raise ValueError("duplicate destination or invalid ingress rules")
        count += len(rules)
        if count > 16384:
            raise ValueError("ingress policy plan exceeds total rule budget")
        tuples = set()
        for rule in rules:
            if not isinstance(rule, dict) or set(rule) != {peer_key, "protocol", "port"}:
                raise ValueError("invalid allowed tuple")
            source, protocol, port = rule[peer_key], rule["protocol"], rule["port"]
            if source is not None:
                if not isinstance(source, str):
                    raise ValueError("source must be an IPv4 string")
                source = ip_in(source, PODS, gateway)
            if protocol is None:
                if port is not None:
                    raise ValueError("port requires protocol")
            elif protocol not in ("TCP", "UDP"):
                raise ValueError("invalid ingress protocol")
            else:
                port = port_no(port)
            tuples.add((source, protocol, port))
        result[destination] = sorted(tuples, key=lambda r: (r[0] or "", r[1] or "", r[2] or 0))
    return sorted(result.items())


def validate_ingress(data):
    return validate_direction(data, True)


def validate_egress(data, ingress):
    result = validate_direction(data, False)
    if sum(len(rules) for _, rules in [*ingress, *result]) > 16384:
        raise ValueError("combined policy rule budget exceeded")
    if result and ("knownPodIPs" not in data or "podBindings" not in data):
        raise ValueError("egress policy requires observed managed identities")
    return result


def validate_known(data, ingress, egress=()):
    """Optional exact managed-IP quarantine plan from observed sandbox state."""
    if "knownPodIPs" not in data:
        return None
    if "ingressPolicies" not in data:
        raise ValueError("quarantine requires an explicit complete ingress plan")
    raw = data["knownPodIPs"]
    if not isinstance(raw, list) or len(raw) > 253:
        raise ValueError("invalid managed IP plan")
    known = set()
    gateway = ipaddress.IPv4Address(DNS)
    for value in raw:
        if not isinstance(value, str):
            raise ValueError("managed IP must be an IPv4 string")
        ip = ip_in(value, PODS, gateway)
        if ip in known:
            raise ValueError("duplicate managed IP")
        known.add(ip)
    for destination, rules in [*ingress, *egress]:
        if destination not in known:
            raise ValueError("isolated destination is not an observed managed IP")
        for source, _, _ in rules:
            if source is not None and source not in known:
                raise ValueError("allowed peer is not an observed managed IP")
    return sorted(known)


IDENTITY = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
CT_FIELDS = ("--orig-src", "--orig-dst", "--reply-src", "--reply-dst")


def validate_bindings(data, known):
    """Exact Pod UID/sandbox ID/IP identity, independent of policy decisions."""
    if "podBindings" not in data:
        return None
    raw = data["podBindings"]
    if known is None or not isinstance(raw, list) or len(raw) > 253:
        raise ValueError("bindings require an exact managed IP quarantine plan")
    result, uids, sandboxes = {}, set(), set()
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"uid", "sandboxID", "ip"}:
            raise ValueError("invalid observed sandbox binding")
        uid, sandbox, ip = item["uid"], item["sandboxID"], item["ip"]
        if (not isinstance(uid, str) or not IDENTITY.fullmatch(uid) or
            not isinstance(sandbox, str) or not IDENTITY.fullmatch(sandbox) or
            not isinstance(ip, str) or ip not in known or ip in result or uid in uids or sandbox in sandboxes):
            raise ValueError("duplicate, invalid or unobserved sandbox binding")
        result[ip] = (uid, sandbox)
        uids.add(uid)
        sandboxes.add(sandbox)
    if set(result) != set(known):
        raise ValueError("managed IPs and observed bindings differ")
    return result


def binding_transition(old, new):
    """Quarantine every IP whose concrete identity changed, not merely its IP."""
    old = old or {}
    retained = sorted(ip for ip, identity in new.items() if old.get(ip) == identity)
    changed = sorted((set(old) | set(new)) - set(retained))
    return retained, changed


def purge_conntrack(ip, validate_address=None):
    # DNAT often appears only in reply-src/reply-dst, not original dst.
    # A no-match deletion may return 1; prove complete absence with a real
    # successful follow-up query. Any remaining tuple aborts the publication.
    if validate_address is None:ip_in(ip, PODS, ipaddress.IPv4Address(DNS))
    else:validate_address(ip)
    for field in CT_FIELDS:
        result = subprocess.run(["conntrack","-D","-f","ipv4",field,ip],
                                text=True,capture_output=True,timeout=10)
        if result.returncode not in (0, 1):
            raise RuntimeError("conntrack deletion failed")
    for field in CT_FIELDS:
        result = subprocess.run(["conntrack","-L","-f","ipv4",field,ip],
                                text=True,capture_output=True,timeout=10,check=True)
        if result.stdout.strip():
            raise RuntimeError("old Pod IP still has conntrack entries")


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


# Dedicated owned conntrack bit. Set only after both directional policy
# decisions pass; preserve every other mark bit on the host. Never accept an
# unmarked reverse flow merely because conntrack observed a denied SYN.
POLICY_MARK = "0x20000000/0x20000000"


def render_filter(ingress=(), known=None, egress=()):
    lines = ["*filter", *[f":{name} - [0:0]" for name in FILTER_CHAINS],
             *[f"-F {name}" for name in FILTER_CHAINS]]
    # DNAT precedes filter hooks; unresolved VIPs must not leak to uplink.
    lines.extend([
        f"-A BLOODK8S-FORWARD -d {SERVICES} -j REJECT",
        f"-A BLOODK8S-OUTPUT -d {SERVICES} -j REJECT",
    ])
    if known is not None:
        # Quarantine unknown addresses, including old conntrack sessions,
        # before any broad ACCEPT. Separate source/destination chains match
        # packets after Service DNAT but before hairpin SNAT.
        lines.extend([
            f"-A BLOODK8S-FORWARD -i {BRIDGE} -j BLOODK8S-QSRC",
            f"-A BLOODK8S-FORWARD -o {BRIDGE} -d {PODS} -j BLOODK8S-QDST",
            f"-A BLOODK8S-INPUT -i {BRIDGE} -j BLOODK8S-QSRC",
            f"-A BLOODK8S-OUTPUT -o {BRIDGE} -d {PODS} -j BLOODK8S-QDST",
        ])
        for ip in known:
            lines.append(f"-A BLOODK8S-QSRC -s {ip}/32 -j RETURN")
            lines.append(f"-A BLOODK8S-QDST -d {ip}/32 -j RETURN")
        lines.extend(["-A BLOODK8S-QSRC -j DROP", "-A BLOODK8S-QDST -j DROP"])
    lines.extend([
        # Identity quarantine precedes this. Only flows actually admitted
        # after both policy decisions may retain same-identity established state.
        f"-A BLOODK8S-FORWARD -i {BRIDGE} -s {PODS} -m conntrack --ctstate ESTABLISHED -m connmark --mark {POLICY_MARK} -j ACCEPT",
        f"-A BLOODK8S-FORWARD -o {BRIDGE} -d {PODS} -m conntrack --ctstate ESTABLISHED -m connmark --mark {POLICY_MARK} -j ACCEPT",
        # Conntrack creates entries even for packets later dropped by filter;
        # a forged/cooperating response must not turn that entry into approval.
        f"-A BLOODK8S-FORWARD -i {BRIDGE} -s {PODS} -m conntrack --ctdir REPLY --ctstate ESTABLISHED -j DROP",
        f"-A BLOODK8S-FORWARD -o {BRIDGE} -d {PODS} -m conntrack --ctdir REPLY --ctstate ESTABLISHED -j DROP",
        f"-A BLOODK8S-FORWARD -i {BRIDGE} -s {PODS} -j BLOODK8S-EGRESS",
        f"-A BLOODK8S-FORWARD -o {BRIDGE} -d {PODS} -j BLOODK8S-INGRESS",
        # Explicit isolated destinations previously accepted within INGRESS;
        # defer final ACCEPT until both independent decision chains return.
        *[f"-A BLOODK8S-FORWARD -o {BRIDGE} -d {destination}/32 -j BLOODK8S-ALLOW" for destination, _ in ingress],
        f"-A BLOODK8S-FORWARD -i {BRIDGE} -s {PODS} -j BLOODK8S-ALLOW",
        f"-A BLOODK8S-ALLOW -m conntrack --ctdir ORIGINAL --ctstate NEW,ESTABLISHED -j CONNMARK --set-xmark {POLICY_MARK}",
        "-A BLOODK8S-ALLOW -j ACCEPT",
        f"-A BLOODK8S-INPUT -i {BRIDGE} -d {DNS}/32 -p udp --dport 53 -j ACCEPT",
        f"-A BLOODK8S-INPUT -i {BRIDGE} -d {DNS}/32 -p tcp --dport 53 -j ACCEPT",
    ])
    for destination, rules in ingress:
        for source, protocol, port in rules:
            src = f" -i {BRIDGE} -s {source}/32" if source else ""
            transport = f" -p {protocol.lower()} --dport {port}" if protocol else ""
            lines.append(f"-A BLOODK8S-INGRESS -d {destination}/32{src}{transport} -j RETURN")
        lines.append(f"-A BLOODK8S-INGRESS -d {destination}/32 -j DROP")
    for source, rules in egress:
        for destination, protocol, port in rules:
            dst = f" -o {BRIDGE} -d {destination}/32" if destination else ""
            transport = f" -p {protocol.lower()} --dport {port}" if protocol else ""
            lines.append(f"-A BLOODK8S-EGRESS -s {source}/32{dst}{transport} -j RETURN")
        lines.append(f"-A BLOODK8S-EGRESS -s {source}/32 -j DROP")
    return "\n".join(lines + ["COMMIT", ""])


def render_zone(services, serial, headless=(), dns=DNS):
    # Absolute owner names avoid inherited origin subtleties.
    lines = [
        "$ORIGIN cluster.local.", "$TTL 5",
        f"@ IN SOA ns.cluster.local. hostmaster.cluster.local. ({serial} 30 10 300 5)",
        "@ IN NS ns.cluster.local.", f"ns IN A {dns}",
    ]
    for ns, name, vip, _ in services:
        lines.append(f"{name}.{ns}.svc.cluster.local. IN A {vip}")
    for ns, name, addresses, records in headless:
        zone = f"{name}.{ns}.svc.cluster.local."
        # The IP-derived alias is not a stable Pod identity; it only
        # provides conventional DNS targets for unnamed endpoints.
        for ip, hostname in addresses:
            host = hostname or ip.replace(".", "-")
            lines.append(f"{zone} IN A {ip}")
            lines.append(f"{host}.{zone} IN A {ip}")
        for portname, proto, port, ip, hostname in records:
            host = hostname or ip.replace(".", "-")
            lines.append(f"_{portname}._{proto}.{zone} IN SRV 0 100 {port} {host}.{zone}")
    return "\n".join(dict.fromkeys(lines)) + "\n"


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


def atomic_zone(services, state, headless=()):
    zone = state / "db.cluster.local"
    serial = 0
    if zone.exists():
        previous = zone.read_text()
        match = re.search(r"IN SOA [^\n]*\((\d+) ", previous)
        if match:
            serial = int(match.group(1))
        if previous == render_zone(services, serial, headless):
            return
    serial = (serial + 1) % (2 ** 32)
    fd, tmp = tempfile.mkstemp(prefix=".zone-", dir=state)
    try:
        with os.fdopen(fd, "w") as out:
            out.write(render_zone(services, serial, headless))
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


def require_bridge_filter():
    # Per-bridge configuration rather than changing global bridge defaults.
    if Path(f"/sys/class/net/{BRIDGE}/bridge/nf_call_iptables").read_text().strip() != "1":
        raise RuntimeError("blood0 bridge IPv4 netfilter hooks are disabled")


CLOSED_FIELDS = {"services", "headlessServices", "knownPodIPs", "ingressPolicies", "egressPolicies", "podBindings"}


def unique_closure_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate guarded closure JSON member")
        result[key] = value
    return result


def exact_guarded_close(data):
    return (isinstance(data, dict) and set(data) == CLOSED_FIELDS
            and all(type(value) is list and not value for value in data.values()))


def verify_guarded_close_owner():
    # The adapter independently verifies inherited kernel lock ownership;
    # do not trust a caller argument or its earlier native owner check.
    path = Path(__file__).resolve().parents[1] / "scripts/runtime-guard.py"
    spec = importlib.util.spec_from_file_location("bloodk8s_runtime_close_guard", path)
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    guard.verify_closure_owner(guard.RUNTIME, 0)


def apply(services, state, data, ingress=(), known=None, bindings=None, egress=(), *, guarded_close=False):
    if guarded_close:
        if not exact_guarded_close(data) or state != STATE or state.resolve(strict=True) != STATE:
            raise ValueError("guarded closure requires exact empty plan and dedicated state directory")
        verify_guarded_close_owner()
        # Derive the adapter inputs from the exact verified snapshot, never
        # accept an independent caller's precomputed positive rules.
        services = validate(data)
        ingress = validate_ingress(data)
        egress = validate_egress(data, ingress)
        known = validate_known(data, ingress, egress)
        bindings = validate_bindings(data, known)
    headless = validate_headless(data, services)
    require_bridge_filter()
    state.mkdir(parents=True, exist_ok=True)
    with (state / "service-sync.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if guarded_close:
            # Recheck after acquiring the adapter serialization lock,
            # before changing owned chains/conntrack/DNS. The inherited
            # runtime lock stays open until process exit even if its
            # supervisor dies, so a new owner cannot race these changes.
            verify_guarded_close_owner()
        # A legacy snapshot without the new member must never erase a policy
        # already installed by a policy-aware reconciler. Explicit [] is the
        # intentional policy removal representation.
        previous = state / "services.json"
        old = {}
        if previous.exists():
            old = json.loads(previous.read_text())
            if "ingressPolicies" not in data and validate_ingress(old):
                raise ValueError("legacy snapshot cannot remove active ingress policy")
            if "egressPolicies" not in data and validate_egress(old, validate_ingress(old)):
                raise ValueError("legacy snapshot cannot remove active egress policy")
            if "knownPodIPs" not in data and "knownPodIPs" in old:
                raise ValueError("legacy snapshot cannot disable managed IP quarantine")
            if "podBindings" not in data and "podBindings" in old:
                raise ValueError("legacy snapshot cannot disable sandbox identity fencing")
            if "headlessServices" not in data and old.get("headlessServices"):
                raise ValueError("legacy snapshot cannot remove active headless DNS")
        for chain in NAT_CHAINS:
            ensure_chain("nat", chain)
        for chain in FILTER_CHAINS:
            ensure_chain("filter", chain)
        if bindings is not None:
            old_bindings = validate_bindings(old, validate_known(old, validate_ingress(old), validate_egress(old, validate_ingress(old))))
            retained, changed = binding_transition(old_bindings, bindings)
            # Upgrading from a legacy address-only snapshot is conservative:
            # there was no authenticated identity to retain, so purge even
            # addresses present only in that old snapshot.
            old_known = validate_known(old, validate_ingress(old), validate_egress(old, validate_ingress(old)))
            if old_bindings is None and old_known is not None:
                changed = sorted(set(changed) | set(old_known))
            if changed:
                # Stage quarantine before flushing tuples. Only same-identity
                # peers remain reachable, including on established flows.
                run(["iptables-restore","-w","10","--noflush"], input=render_filter(ingress, retained, egress))
                ensure_hook("filter","FORWARD",[],FILTER_CHAINS[0])
                ensure_hook("filter","OUTPUT",[],FILTER_CHAINS[1])
                ensure_hook("filter","INPUT",[],FILTER_CHAINS[2])
                for ip in changed:
                    purge_conntrack(ip)
        run(["iptables-restore", "-w", "10", "--noflush"], input=render_nat(services))
        run(["iptables-restore", "-w", "10", "--noflush"], input=render_filter(ingress, known, egress))
        ensure_hook("nat", "PREROUTING", ["-i", BRIDGE, "-d", str(SERVICES)], NAT_CHAINS[0])
        ensure_hook("nat", "OUTPUT", ["-d", str(SERVICES)], NAT_CHAINS[0])
        ensure_hook("nat", "POSTROUTING", ["-o", BRIDGE], NAT_CHAINS[1])
        ensure_hook("filter", "FORWARD", [], FILTER_CHAINS[0])
        ensure_hook("filter", "OUTPUT", [], FILTER_CHAINS[1])
        ensure_hook("filter", "INPUT", [], FILTER_CHAINS[2])
        atomic_zone(services, state, headless)
        atomic_snapshot(data, state)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", help="JSON file, or - for stdin")
    parser.add_argument("--state-dir", type=Path, default=STATE)
    parser.add_argument("--dry-run", action="store_true", help="print rules and DNS; no changes")
    parser.add_argument("--guarded-close", action="store_true",
                        help="close exact empty guarded plan under inherited owner lock even with dead CRI")
    args = parser.parse_args()
    parser_options = {"object_pairs_hook": unique_closure_object} if args.guarded_close else {}
    if args.snapshot == "-":
        import sys
        data = json.load(sys.stdin, **parser_options)
    else:
        with open(args.snapshot) as inp:
            data = json.load(inp, **parser_options)
    if args.guarded_close and (args.dry_run or args.state_dir != STATE or not exact_guarded_close(data)):
        raise ValueError("guarded closure must be the exact empty plan for the fixed runtime")
    services = validate(data)
    headless = validate_headless(data, services)
    ingress = validate_ingress(data)
    egress = validate_egress(data, ingress)
    known = validate_known(data, ingress, egress)
    bindings = validate_bindings(data, known)
    if args.dry_run:
        print(render_nat(services), render_filter(ingress, known, egress), render_zone(services, 1, headless), sep="")
    else:
        if os.geteuid() != 0:
            raise PermissionError("service sync requires root (CAP_NET_ADMIN)")
        apply(services, args.state_dir, data, ingress, known, bindings, egress, guarded_close=args.guarded_close)


if __name__ == "__main__":
    main()
