#!/usr/bin/env python3
"""Apply native Blood's explicit WireGuard mesh plan to a dedicated interface.

No Kubernetes object/selector/allocator logic is implemented here. This
mechanism is not called by the existing single-node runtime. It must be used
only by an authenticated, leased worker receiving the current native plan.
"""
import argparse
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import tempfile

POOL = ipaddress.IPv4Network("10.244.0.0/16")
SERVICES = ipaddress.IPv4Network("10.96.0.0/24")
WG = "bloodwg0"
BRIDGE = "blood0"
PROTO = 242          # dedicated protocol for mesh-owned routes
METRIC = 42760       # exact matching owned blackhole/peer routes
FWD = "BLOODK8S-MESH-FWD"
HOST = "BLOODK8S-MESH-HOST"
SERVICE_FENCE = "BLOODK8S-MESH-FENCE"
EPOCH = re.compile(r"[a-f0-9]{64}")
UID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")

def run(*args, data=None):
    # argv only; never include private key in argv/error.
    result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=15)
    if result.returncode:
        raise RuntimeError(f"{args[0]} command failed ({result.returncode})")
    return result.stdout

def load_json(*args):
    return json.loads(run(*args))

def exact_int(value, bottom, top):
    if type(value) is not int or not bottom <= value <= top:
        raise ValueError("invalid integer")
    return value

def key(value):
    if not isinstance(value, str) or len(value) != 44:
        raise ValueError("invalid key")
    data = base64.b64decode(value, validate=True)
    if len(data) != 32 or not any(data) or base64.b64encode(data).decode() != value:
        raise ValueError("invalid key")
    return value

def attachment(value):
    if not isinstance(value, dict) or set(value) != {"nodeName","nodeUID","epoch","podCIDR","transportIPv4","transportPort","publicKey"}:
        raise ValueError("invalid peer")
    if (not isinstance(value["nodeName"], str) or len(value["nodeName"]) > 253 or
        not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in value["nodeName"].split(".")) or
        not isinstance(value["nodeUID"], str) or not UID.fullmatch(value["nodeUID"]) or
        not isinstance(value["epoch"], str) or not EPOCH.fullmatch(value["epoch"])):
        raise ValueError("invalid identity")
    cidr = ipaddress.IPv4Network(value["podCIDR"], strict=True)
    if str(cidr) != value["podCIDR"] or not cidr.subnet_of(POOL) or cidr.prefixlen != 24 or cidr in (
        ipaddress.IPv4Network("10.244.0.0/24"), ipaddress.IPv4Network("10.244.255.0/24")):
        raise ValueError("invalid node CIDR")
    address = ipaddress.IPv4Address(value["transportIPv4"])
    a,b,c,d = address.packed
    if (str(address) != value["transportIPv4"] or address in POOL or address in SERVICES or
            not 0 < a < 224 or a == 127 or (a,b)==(169,254) or d in (0,255)):
        raise ValueError("invalid underlay IP")
    exact_int(value["transportPort"],1,65535)
    key(value["publicKey"])
    return value

def validate(data):
    if not isinstance(data, dict) or set(data) != {"clusterID","generation","local","peers"}:
        raise ValueError("invalid mesh plan")
    if not isinstance(data["clusterID"],str) or not EPOCH.fullmatch(data["clusterID"]):
        raise ValueError("invalid cluster identity")
    exact_int(data["generation"],1,508)
    local = attachment(data["local"])
    peers = data["peers"]
    if not isinstance(peers,list) or len(peers)>253:
        raise ValueError("invalid peer list")
    rows = [local,*map(attachment,peers)]
    for field in ("nodeName","nodeUID","epoch","podCIDR","transportIPv4","publicKey"):
        if len({r[field] for r in rows}) != len(rows):
            raise ValueError(f"duplicate mesh {field}")
    return local, peers

def secure_dir(path):
    path.mkdir(mode=0o700,parents=True,exist_ok=True)
    info=path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode)!=0o700:
        raise ValueError("state directory must be root-owned 0700")
    if path.resolve()!=path.absolute():
        raise ValueError("symlinked state directory")

def secure_file(path):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o600:
        raise ValueError("expected root-only regular file")
    return path.read_text()

def canonical(data):
    return json.dumps(data,sort_keys=True,separators=(",",":"))

def digest(data):
    return hashlib.sha256(canonical(data).encode()).hexdigest()

def check_transition(old,data):
    if old is None:
        return
    if (old.get("clusterID") != data["clusterID"] or old.get("local") != data["local"] or
        type(old.get("generation")) is not int or old["generation"] > data["generation"]):
        raise ValueError("stale or foreign local mesh identity")
    if old["generation"] == data["generation"] and old.get("digest") != digest(data):
        raise ValueError("same generation has conflicting contents")
    # Retirement/replacement cannot reuse any previous node UID, epoch, key,
    # or CIDR even if a malformed plan comes from the authenticated caller.
    prior = old.get("seen",[])
    if not isinstance(prior,list) or len(prior)>254:
        raise ValueError("corrupt anti-rollback state")
    for peer in data["peers"]:
        for row in prior:
            if peer == row:
                continue
            if any(peer[field] == row[field] for field in ("nodeUID","epoch","publicKey","podCIDR")):
                raise ValueError("retired mesh identity reuse")
        # Reject reappearing identical retired row.
        if peer in prior and peer not in old.get("peers",[]):
            raise ValueError("retired peer cannot reappear")

def durable(path,data):
    tmp=None
    try:
        with tempfile.NamedTemporaryFile(mode="w",dir=path.parent,prefix=".mesh-",delete=False) as f:
            tmp=Path(f.name); os.fchmod(f.fileno(),0o600)
            f.write(canonical(data)+"\n"); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path); tmp=None
        fd=os.open(path.parent,os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        if tmp is not None: tmp.unlink(missing_ok=True)

def owned(route):
    if str(route.get("protocol")) != str(PROTO) or route.get("metric")!=METRIC:
        return False
    if route.get("type")=="blackhole" and route.get("dst")==str(POOL):return True
    try: prefix=ipaddress.IPv4Network(route.get("dst",""),strict=True)
    except ValueError:return False
    return (route.get("dev")==WG and route.get("type","unicast")=="unicast" and
            prefix.prefixlen==24 and prefix.subnet_of(POOL))

def inspect_host(local,cluster):
    address_rows=load_json("ip","-j","-4","addr","show")
    matches=[(r["ifname"],a) for r in address_rows for a in r.get("addr_info",[]) if a.get("local")==local["transportIPv4"]]
    if len(matches)!=1 or matches[0][0] in (WG,BRIDGE,"lo"):
        raise ValueError("underlay IP not assigned to an actual local interface")
    bridge=[r for r in address_rows if r["ifname"]==BRIDGE]
    network=ipaddress.IPv4Network(local["podCIDR"])
    if len(bridge)!=1 or not any(a.get("local")==str(network.network_address+1) and a.get("prefixlen")==24 for a in bridge[0].get("addr_info",[])):
        raise ValueError("local bridge CIDR not actually configured")
    links=load_json("ip","-j","-d","link","show")
    iface=[r for r in links if r["ifname"]==WG]
    if iface and (len(iface)!=1 or iface[0].get("ifalias")!="bloodk8s-mesh:"+cluster or iface[0].get("linkinfo",{}).get("info_kind")!="wireguard"):
        raise ValueError("refusing non-owned mesh interface")
    routes=load_json("ip","-j","-4","route","show","table","main")
    for route in routes:
        dst=route.get("dst","default")
        if dst=="default": continue
        network=ipaddress.IPv4Network(dst,strict=False)
        if not network.overlaps(POOL): continue
        if dst==local["podCIDR"] and route.get("dev")==BRIDGE and route.get("protocol")=="kernel": continue
        if iface and owned(route): continue
        raise ValueError(f"overlapping non-owned host route: {dst}")
    return bool(iface), routes

def ensure_chain(chain):
    try:run("iptables","-w","5","-t","filter","-N",chain)
    except RuntimeError:
        # Existing explicit owned chain must actually exist.
        run("iptables","-w","5","-t","filter","-S",chain)

def rule_pairs(words):
    if len(words)%2 or len(set(words[::2]))!=len(words)//2:return None
    if any(not key.startswith("-") for key in words[::2]):return None
    return dict(zip(words[::2],words[1::2]))

def narrow_owned_hook(table,parent,rule):
    """Recognize only exact owned hook shapes; names alone are insufficient."""
    if rule is None:return False
    vip=str(SERVICES)
    if table=="filter":
        if parent=="FORWARD":
            if rule in [{"-i":WG,"-j":FWD},{"-o":WG,"-j":FWD},{"-i":BRIDGE,"-o":BRIDGE,"-j":FWD}]:return True
            if rule=={"-i":BRIDGE,"-d":vip,"-j":"BLOODK8S-MESH-BLOCK"}:return True
            for direction in ("-i","-o"):
                if rule=={direction:BRIDGE,"-m":"conntrack","--ctstate":"DNAT","--ctorigdst":vip,"-j":"BLOODK8S-MESH-FENCE"}:return True
        if parent=="INPUT":
            if rule=={"-i":WG,"-j":HOST} or rule=={"-i":BRIDGE,"-d":vip,"-j":"BLOODK8S-MESH-BLOCK"}:return True
            addr=rule.get("-d","")
            if re.fullmatch(r"10\.244\.[0-9]{1,3}\.1/32",addr):
                slot=int(addr.split(".")[2])
                if 0<slot<255 and addr==f"10.244.{slot}.1/32":
                    for proto in ("udp","tcp"):
                        if rule=={"-d":addr,"-p":proto,"-m":proto,"--dport":"53","-j":"BLOODK8S-MESH-DNS"}:return True
        if parent=="OUTPUT" and rule=={"-o":WG,"-j":HOST}:return True
    if table=="nat":
        if parent=="PREROUTING" and rule=={"-i":BRIDGE,"-d":vip,"-j":"BLOODK8S-MESH-SVC"}:return True
        if parent=="POSTROUTING" and rule=={"-o":BRIDGE,"-j":"BLOODK8S-MESH-SNAT"}:return True
    return False

def hook_rows(table,parent):
    rows=[]
    for line in run("iptables","-w","5","-t",table,"-S",parent).splitlines():
        words=shlex.split(line)
        if words[:2]==["-A",parent]:rows.append(rule_pairs(words[2:]))
    return rows

def leading_hook(table,parent,match,chain,rows=None):
    wanted=rule_pairs([*match,"-j",chain])
    if not narrow_owned_hook(table,parent,wanted):raise ValueError("invalid owned hook shape")
    if rows is None:rows=hook_rows(table,parent)
    for row in rows:
        # Foreign rules form an ordering barrier; a prior ACCEPT/RETURN
        # or jump may bypass the owned fence.
        if not narrow_owned_hook(table,parent,row):return False
        if row==wanted:return True
    return False

def require_hook_prefix(table,parent,match,chain):
    if not leading_hook(table,parent,match,chain):raise ValueError("owned firewall hook is behind foreign rules or missing")

def ensure_hook(table,parent,match,chain):
    rows=hook_rows(table,parent)
    if leading_hook(table,parent,match,chain,rows):return
    # Preserve every unrelated rule and relative ordering. Insert only our
    # exact narrow hook. Refuse unbounded external shadowing/duplicates.
    wanted=rule_pairs([*match,"-j",chain])
    if rows.count(wanted)>=8:raise ValueError("owned hook repeatedly shadowed; operator repair required")
    run("iptables","-w","5","-t",table,"-I",parent,"1",*match,"-j",chain)
    require_hook_prefix(table,parent,match,chain)

def hook(parent,match,chain):
    ensure_hook("filter",parent,match,chain)

def forward_rules(local,peers,active=True):
    if not active:return [["-j","DROP"]]
    scopes=[]
    for p in peers:
        scopes.extend(((WG,BRIDGE,p["podCIDR"],local["podCIDR"]),(BRIDGE,WG,local["podCIDR"],p["podCIDR"])))
    if active:
        # Same worker direct Pod traffic is independently CNI source-bound
        # and requires its own timed kernel bridge gate. Never accept a
        # translated packet via the raw forwarding permission.
        scopes.append((BRIDGE,BRIDGE,local["podCIDR"],local["podCIDR"]))
    rules=[]
    for ingress,egress,src,dst in scopes:
        exact=["-i",ingress,"-o",egress,"-s",src,"-d",dst]
        rules.append([*exact,"-m","conntrack","--ctstate","DNAT","--ctorigdst",str(SERVICES),"-j","RETURN"])
        rules.append([*exact,"-m","conntrack","--ctstate","DNAT","-j","DROP"])
        rules.append([*exact,"-m","conntrack","--ctstate","NEW,ESTABLISHED,RELATED","-j","ACCEPT"])
    return [*rules,["-j","DROP"]]

def firewall(local,peers,active=True):
    lines=["*filter",f":{FWD} - [0:0]",f":{HOST} - [0:0]",f"-F {FWD}",f"-F {HOST}"]
    lines.extend(f"-A {FWD} "+" ".join(args) for args in forward_rules(local,peers,active))
    lines += [f"-A {HOST} -j DROP","COMMIT",""]
    run("iptables-restore","-w","5","--noflush",data="\n".join(lines))

def exact_filter_rows(chain):
    rows=[]
    for line in run("iptables","-w","5","-t","filter","-S",chain).splitlines():
        words=shlex.split(line)
        if words[:2]==["-A",chain]:rows.append(words[2:])
    return rows

def normalized_forward(args):
    result=rule_pairs(args)
    if result is None:raise ValueError("invalid owned filter rule shape")
    # xt_conntrack may canonicalize the order of a state list; it is a set.
    if "--ctstate" in result:result["--ctstate"]=",".join(sorted(result["--ctstate"].split(",")))
    return result

def verify_firewall(local,peers):
    for chain,expected in ((FWD,forward_rules(local,peers)),(HOST,[["-j","DROP"]])):
        if [normalized_forward(row) for row in exact_filter_rows(chain)]!=[normalized_forward(row) for row in expected]:
            raise ValueError("actual peer firewall scope differs")

def verify_service_boundary():
    # Mesh must always have a fail-closed Service DNAT boundary, including
    # before the first authenticated Service lease. Service owner replaces
    # only the contents with its exact leased tuple rules.
    rows=exact_filter_rows(SERVICE_FENCE)
    if not rows or rows[-1]!=["-j","DROP"]:raise ValueError("missing terminal Service DNAT fence")

def ensure_service_boundary():
    ensure_chain(SERVICE_FENCE)
    if not exact_filter_rows(SERVICE_FENCE):
        run("iptables","-w","5","-t","filter","-A",SERVICE_FENCE,"-j","DROP")
    verify_service_boundary()

def mesh_hook_specs():
    return (("FORWARD",["-i",WG],FWD),("FORWARD",["-o",WG],FWD),
            ("FORWARD",["-i",BRIDGE,"-o",BRIDGE],FWD),
            ("INPUT",["-i",WG],HOST),("OUTPUT",["-o",WG],HOST),
            *[("FORWARD",[direction,BRIDGE,"-m","conntrack","--ctstate","DNAT","--ctorigdst",str(SERVICES)],SERVICE_FENCE) for direction in ("-i","-o")])

def install_hooks():
    ensure_service_boundary()
    for parent,match,chain in mesh_hook_specs():hook(parent,match,chain)
    verify_hooks()

def verify_hooks():
    verify_service_boundary()
    for parent,match,chain in mesh_hook_specs():require_hook_prefix("filter",parent,match,chain)

def apply(data,state,keyfile):
    local,peers=validate(data)
    secure_dir(state)
    private=key(secure_file(keyfile).strip())
    if run("wg","pubkey",data=private+"\n").strip()!=local["publicKey"]:
        raise ValueError("worker does not possess expected local private key")
    lockpath=state/"lock"
    fd=os.open(lockpath,os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1:
            raise ValueError("unsafe lock")
        fcntl.flock(fd,fcntl.LOCK_EX)
        receipt=state/"receipt.json"
        old=json.loads(secure_file(receipt)) if receipt.exists() else None
        check_transition(old,data)
        exists,routes=inspect_host(local,data["clusterID"])
        if old is not None and old.get("applied") is True and not exists:
            raise ValueError("mesh interface missing; operator repair required")
        seen=list(old.get("seen",[])) if old else []
        for p in peers:
            if p not in seen:seen.append(p)
        if len(seen)>254:raise ValueError("peer tombstone capacity")
        record={"clusterID":data["clusterID"],"generation":data["generation"],"local":local,
                "peers":peers,"seen":seen,"digest":digest(data),"applied":False}
        # Crash-safe anti-rollback barrier before network changes. A retry of
        # the identical pending generation is allowed; an older plan is not.
        durable(receipt,record)
        # An existing owned interface is taken down before any changes.
        # On failure it remains down; blackhole reserves removed routes.
        if exists:run("ip","link","set",WG,"down")
        else:
            run("ip","link","add",WG,"type","wireguard")
            run("ip","link","set",WG,"alias","bloodk8s-mesh:"+data["clusterID"])
        try:
            ensure_chain(FWD);ensure_chain(HOST)
            firewall(local,[],False);install_hooks()
            if not any(owned(r) and r.get("dst")==str(POOL) for r in routes):
                run("ip","-4","route","add","blackhole",str(POOL),"proto",str(PROTO),"metric",str(METRIC))
            # Remove only stale, exact owned routes. The encompassing blackhole
            # prevents a removed prefix falling through to the host default route.
            wanted={p["podCIDR"] for p in peers}
            # Kernel removes interface routes on link-down. Re-read the
            # real table after quarantine; the earlier pre-down route list
            # may contain a peer route that has already ceased to exist.
            quarantined=load_json("ip","-j","-4","route","show","table","main")
            existing={r["dst"] for r in quarantined if owned(r) and r.get("dev")==WG}
            for dst in sorted(existing-wanted):
                run("ip","-4","route","del",dst,"dev",WG,"proto",str(PROTO),"metric",str(METRIC))
            config=["[Interface]",f"PrivateKey = {private}",f"ListenPort = {local['transportPort']}"]
            for p in peers:
                config += ["[Peer]",f"PublicKey = {p['publicKey']}",f"Endpoint = {p['transportIPv4']}:{p['transportPort']}",
                           f"AllowedIPs = {p['podCIDR']}"]
            run("wg","syncconf",WG,"/dev/stdin",data="\n".join(config)+"\n")
            run("ip","link","set",WG,"mtu","1380","up")
            # A link-down/up may remove routes. Reinspect and add absent
            # exact owned routes; never replace an unrelated route.
            after=load_json("ip","-j","-4","route","show","table","main")
            for dst in sorted(wanted):
                matches=[r for r in after if r.get("dst")==dst]
                if matches:
                    if len(matches)!=1 or not owned(matches[0]) or matches[0].get("dev")!=WG:
                        raise ValueError("remote route ownership differs")
                else:run("ip","-4","route","add",dst,"dev",WG,"proto",str(PROTO),"metric",str(METRIC))
            # Verify actual allowed IPs before opening the interface path.
            actual={}
            for line in run("wg","show",WG,"allowed-ips").splitlines():
                public,prefix=line.split("\t")
                actual[public]=prefix
            if actual!={p["publicKey"]:p["podCIDR"] for p in peers}:
                raise ValueError("actual WireGuard peer identity differs")
            firewall(local,peers)
            verify_firewall(local,peers);verify_hooks()
            record["applied"]=True
            durable(receipt,record)
        except BaseException:
            # Never ACK a partially configured network.
            run("ip","link","set",WG,"down")
            raise
    finally:
        os.close(fd)

def quarantine(state):
    """Worker expiry/fence hook. Keep all durable generations/tombstones."""
    secure_dir(state)
    fd=os.open(state/"lock",os.O_NOFOLLOW|os.O_RDWR)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1:
            raise ValueError("unsafe lock")
        fcntl.flock(fd,fcntl.LOCK_EX)
        receipt=state/"receipt.json"
        old=json.loads(secure_file(receipt))
        cluster=old.get("clusterID")
        if not isinstance(cluster,str) or not EPOCH.fullmatch(cluster):
            raise ValueError("invalid owned interface identity")
        links=load_json("ip","-j","-d","link","show")
        matching=[r for r in links if r["ifname"]==WG]
        if len(matching)!=1 or matching[0].get("ifalias")!="bloodk8s-mesh:"+cluster or matching[0].get("linkinfo",{}).get("info_kind")!="wireguard":
            raise ValueError("refusing to alter non-owned interface")
        run("ip","link","set",WG,"down")
        firewall(old["local"],[],False)
        install_hooks()
        old["applied"]=False
        durable(receipt,old)
    finally:os.close(fd)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("plan",type=Path,nargs="?")
    parser.add_argument("--state-dir",type=Path,required=True)
    parser.add_argument("--private-key",type=Path)
    parser.add_argument("--quarantine",action="store_true")
    args=parser.parse_args()
    if os.geteuid()!=0:raise PermissionError("mesh sync requires root")
    if args.quarantine:
        if args.plan or args.private_key:parser.error("quarantine accepts state-dir only")
        quarantine(args.state_dir)
    else:
        if not args.plan or not args.private_key:parser.error("plan and private-key required")
        apply(json.loads(secure_file(args.plan)),args.state_dir,args.private_key)

if __name__=="__main__":main()
