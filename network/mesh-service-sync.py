#!/usr/bin/env python3
"""Explicit per-worker Service DNAT/DNS mechanism; not an active runtime.
Native mesh planner is the only endpoint decision-maker. An authenticated
worker must apply exact current mesh receipt, fresh lease, and quarantine
this mechanism on expiry. Multi-node NetworkPolicy remains unsupported.
"""
import argparse, datetime, fcntl, importlib.util, ipaddress, json, os, re, shlex, stat, subprocess, time
from pathlib import Path

def module(name,filename):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(filename))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
mesh=module("mesh_sync","mesh-sync.py")
svc=module("service_sync","service-sync.py")
SVC="BLOODK8S-MESH-SVC"
SNAT="BLOODK8S-MESH-SNAT"
BLOCK="BLOODK8S-MESH-BLOCK"
FENCE="BLOODK8S-MESH-FENCE"
VIP=str(mesh.SERVICES)
HEX=re.compile(r"[0-9a-f]{64}")

def validate(data,receipt,now):
    required={"clusterID","meshGeneration","stateRevision","expiresAt","local","meshReceiptDigest","podBindings","services","headlessServices"}
    if not isinstance(data,dict) or set(data)!=required:
        raise ValueError("invalid mesh Service plan (policy unsupported)")
    if receipt.get("applied") is not True or data["clusterID"]!=receipt.get("clusterID") or data["meshGeneration"]!=receipt.get("generation") or data["meshReceiptDigest"]!=receipt.get("digest"):
        raise ValueError("plan does not refer to actual applied mesh receipt")
    mesh.exact_int(data["meshGeneration"],1,508)
    mesh.exact_int(data["stateRevision"],1,2**64-1)
    expires=mesh.exact_int(data["expiresAt"],now+1,now+30)
    local=mesh.attachment(receipt["local"])
    if data["local"]!={k:local[k] for k in ("nodeUID","epoch","podCIDR")}:
        raise ValueError("local mesh Service identity mismatch")
    peers=[mesh.attachment(p) for p in receipt["peers"]]
    owners={r["nodeUID"]:r for r in [local,*peers]}
    bindings=data["podBindings"]
    if not isinstance(bindings,list) or len(bindings)>4096:
        raise ValueError("binding plan over capacity")
    by_ip={};uids=set();sandboxes=set()
    for row in bindings:
        if not isinstance(row,dict) or set(row)!={"nodeUID","epoch","podUID","sandboxID","ip"}:
            raise ValueError("invalid exact binding")
        node=owners.get(row["nodeUID"])
        if not node or node["epoch"]!=row["epoch"] or not isinstance(row["podUID"],str) or not mesh.UID.fullmatch(row["podUID"]) or not isinstance(row["sandboxID"],str) or not HEX.fullmatch(row["sandboxID"]):
            raise ValueError("binding identity is not a current authenticated peer")
        scope=ipaddress.IPv4Network(node["podCIDR"])
        ip=svc.ip_in(row["ip"],scope,scope.network_address+1)
        if ip!=row["ip"] or ip in by_ip or row["podUID"] in uids or (row["nodeUID"],row["sandboxID"]) in sandboxes:
            raise ValueError("ambiguous mesh Pod identity")
        by_ip[ip]=row;uids.add(row["podUID"]);sandboxes.add((row["nodeUID"],row["sandboxID"]))
    def endpoint(value):
        if not isinstance(value,str) or value not in by_ip:raise ValueError("endpoint lacks current verified Pod binding")
        return value
    services=svc.validate(data,endpoint)
    headless=svc.validate_headless(data,services,endpoint)
    if len(services)>254 or sum(len(ep) for _,_,_,ports in services for _,_,ep in ports)>16384:
        raise ValueError("mesh service endpoint capacity")
    return local,services,headless,expires

def nat(local,services):
    lines=["*nat",f":{SVC} - [0:0]",f":{SNAT} - [0:0]",f"-F {SVC}",f"-F {SNAT}"]
    for _,_,vip,ports in services:
        for proto,port,endpoints in ports:
            for i,(ip,target) in enumerate(endpoints):
                remaining=len(endpoints)-i
                random=f" -m statistic --mode random --probability {1/remaining:.11f}" if remaining>1 else ""
                lines.append(f"-A {SVC} -d {vip}/32 -p {proto} --dport {port}{random} -j DNAT --to-destination {ip}:{target}")
    # Only local same-bridge DNAT needs SNAT. Remote replies return through
    # the original worker's conntrack via encrypted mesh; preserve source IP.
    cidr=local["podCIDR"]
    lines.append(f"-A {SNAT} -s {cidr} -d {cidr} -o blood0 -m conntrack --ctstate DNAT --ctorigdst {VIP} --ctdir ORIGINAL -j MASQUERADE")
    return "\n".join(lines+["COMMIT",""])

def hook(table,parent,match,chain):
    mesh.ensure_hook(table,parent,match,chain)

def hook_specs():
    return [("filter","FORWARD",["-i","blood0","-d",VIP],BLOCK),
            ("filter","INPUT",["-i","blood0","-d",VIP],BLOCK),
            *[("filter","FORWARD",[direction,"blood0","-m","conntrack","--ctstate","DNAT","--ctorigdst",VIP],FENCE) for direction in ("-i","-o")],
            ("nat","PREROUTING",["-i","blood0","-d",VIP],SVC),
            ("nat","POSTROUTING",["-o","blood0"],SNAT)]

def verify_hooks():
    for table,parent,match,chain in hook_specs():mesh.require_hook_prefix(table,parent,match,chain)

def ensure(table,chain):
    try:mesh.run("iptables","-w","5","-t",table,"-N",chain)
    except RuntimeError:mesh.run("iptables","-w","5","-t",table,"-S",chain)

def cutoff(expires):
    # Kernel time match is UTC by default, and datestop is inclusive.
    # Never extend the signed/native lease past expiresAt.
    mesh.exact_int(expires,1,2147483647)
    return datetime.datetime.fromtimestamp(expires-1,datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")

def fence_rules(local,services,expires_at=None,closed=False):
    if closed:return [["-j","DROP"]]
    cidr=local["podCIDR"];scope=ipaddress.IPv4Network(cidr,strict=True)
    expiry=["-m","time","--datestop",cutoff(expires_at)]
    rules=[]
    # The dedicated bridge can be attached to a restrictive host FORWARD
    # policy. Accept ONLY explicitly planned local DNAT tuples, in the
    # original and reply directions, after CNI source identity and before
    # the ordinary host policy. No peer, host, foreign interface, direct
    # Pod forwarding or unplanned Service translation gains permission.
    for _,_,vip,ports in services:
        for protocol,port,endpoints in ports:
            for endpoint,target in endpoints:
                if ipaddress.IPv4Address(endpoint) not in scope:continue
                proto=protocol.lower();endpoint32=endpoint+"/32"
                common=["-i","blood0","-o","blood0","-p",proto,"-m","conntrack","--ctstate","DNAT",
                        "--ctproto",proto,"--ctorigsrc",cidr,"--ctorigdst",vip+"/32","--ctorigdstport",str(port)]
                rules.append([*common,"--ctdir","ORIGINAL","-s",cidr,"-d",endpoint32,"--dport",str(target),*expiry,"-j","ACCEPT"])
                rules.append([*common,"--ctdir","REPLY","-s",endpoint32,"-d",cidr,"--sport",str(target),*expiry,"-j","ACCEPT"])
    # An unplanned or expired local translation is never passed to an
    # unrelated permissive host policy. Remote DNAT keeps its existing
    # lease+mesh fence composition; this does not broaden peer forwarding.
    rules.append(["-i","blood0","-o","blood0","-j","DROP"])
    rules.append([*expiry,"-j","RETURN"])
    rules.append(["-j","DROP"])
    return rules

def install(local,services,closed=False,expires_at=None):
    for chain in (SVC,SNAT):ensure("nat",chain)
    for chain in (BLOCK,FENCE):ensure("filter",chain)
    # Close both original/reply DNAT flows while changing identity mappings.
    # Removing NAT rules alone does not invalidate existing conntrack tuples.
    # Even if a worker process is killed, the actual kernel hook denies
    # translated flows at absolute lease expiry. Independent supervisor
    # also uses a monotonic deadline and empties NAT/DNS.
    rules=f"*filter\n:{BLOCK} - [0:0]\n:{FENCE} - [0:0]\n-F {BLOCK}\n-F {FENCE}\n-A {BLOCK} -j REJECT\n"
    for args in fence_rules(local,services,expires_at,closed):
        rules+=f"-A {FENCE} "+" ".join(args)+"\n"
    rules+="COMMIT\n"
    mesh.run("iptables-restore","-w","5","--noflush",data=rules)
    hook("filter","FORWARD",["-i","blood0","-d",VIP],BLOCK)
    hook("filter","INPUT",["-i","blood0","-d",VIP],BLOCK)
    for direction in ("-i","-o"):
        hook("filter","FORWARD",[direction,"blood0","-m","conntrack","--ctstate","DNAT","--ctorigdst",VIP],FENCE)
    mesh.run("iptables-restore","-w","5","--noflush",data=nat(local,services))
    hook("nat","PREROUTING",["-i","blood0","-d",VIP],SVC)
    hook("nat","POSTROUTING",["-o","blood0"],SNAT)
    verify_hooks()

def purge_address(ip):
    # Only exact dynamic Pod allocations or Service VIPs may be purged.
    # Never touch arbitrary host, gateway, or underlay conntrack addresses.
    if not isinstance(ip,str):raise ValueError("invalid purge address")
    address=ipaddress.IPv4Address(ip)
    if str(address)!=ip:raise ValueError("non-canonical purge address")
    if address in mesh.SERVICES:return svc.ip_in(ip,mesh.SERVICES)
    if address in mesh.POOL:
        slot=address.packed[2]
        if 0<slot<255:
            scope=ipaddress.IPv4Network(f"10.244.{slot}.0/24")
            return svc.ip_in(ip,scope,scope.network_address+1)
    raise ValueError("purge outside dynamic mesh or Service scope")

def changed_ips(old,data):
    old_bind={r["ip"]:r for r in old.get("podBindings",[])}
    new_bind={r["ip"]:r for r in data["podBindings"]}
    old_svc={r["clusterIP"]:r for r in old.get("services",[])}
    new_svc={r["clusterIP"]:r for r in data["services"]}
    return sorted({ip for ip in old_bind.keys()|new_bind.keys() if old_bind.get(ip)!=new_bind.get(ip)} |
                  {ip for ip in old_svc.keys()|new_svc.keys() if old_svc.get(ip)!=new_svc.get(ip)})

def zone(state,local,services,headless):
    path=state/"db.cluster.local"
    prior=path.read_text() if path.exists() else ""
    serial_match=re.search(r"IN SOA [^\n]*\((\d+) ",prior)
    serial=int(serial_match.group(1)) if serial_match else 0
    dns=str(ipaddress.IPv4Network(local["podCIDR"]).network_address+1)
    content=svc.render_zone(services,serial,headless,dns)
    if prior==content:return
    content=svc.render_zone(services,(serial+1)%2**32,headless,dns)
    # Root-only state directory; atomic zone file replacement. CoreDNS runs
    # with the dedicated worker root permissions.
    import tempfile
    fd,tmp=tempfile.mkstemp(prefix=".zone-",dir=state)
    try:
        with os.fdopen(fd,"w") as output:output.write(content);output.flush();os.fsync(output.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def real_mesh(receipt):
    # Cross-check actual configured peer AllowedIPs and owned current link.
    local=mesh.attachment(receipt["local"])
    exists,_=mesh.inspect_host(local,receipt["clusterID"])
    if not exists:raise ValueError("actual mesh interface missing")
    row=next(r for r in mesh.load_json("ip","-j","-d","link","show") if r["ifname"]==mesh.WG)
    if "UP" not in row.get("flags",[]) or mesh.run("wg","show",mesh.WG,"public-key").strip()!=local["publicKey"]:
        raise ValueError("actual mesh interface not current")
    peers=dict(line.split("\t") for line in mesh.run("wg","show",mesh.WG,"allowed-ips").splitlines())
    if peers!={p["publicKey"]:p["podCIDR"] for p in receipt["peers"]}:
        raise ValueError("actual encrypted peer scope differs")
    mesh.verify_hooks()

def semantic_digest(data):
    # Only storage revision and absolute bounded lease expiry are volatile.
    # Every binding, endpoint, DNS record, epoch and mesh identity remains
    # part of this exact digest; changed semantics always use full fencing.
    return mesh.digest({k:v for k,v in data.items() if k not in ("stateRevision","expiresAt")})

def exact_chain(table,chain,expected):
    actual=[line for line in mesh.run("iptables","-w","5","-t",table,"-S",chain).splitlines() if line.startswith("-A "+chain+" ")]
    if len(actual)!=len(expected):raise ValueError("owned firewall rule count differs")
    for args,line in zip(expected,actual):
        mesh.run("iptables","-w","5","-t",table,"-C",chain,*args)
        parts=shlex.split(line)
        if parts[parts.index("-j")+1]!=args[args.index("-j")+1]:raise ValueError("owned firewall target order differs")

def current_scope(local,services,old_expiry):
    # No optimization solely from a durable receipt. Require current actual
    # owned NAT/SNAT rows, exact absolute FENCE and the narrow expected hooks.
    if type(old_expiry) is not int or time.time()>=old_expiry:return False
    try:
        exact_chain("filter",BLOCK,[["-j","REJECT"]])
        exact_chain("filter",FENCE,fence_rules(local,services,old_expiry))
        for chain in (SVC,SNAT):
            expected=[]
            for line in nat(local,services).splitlines():
                words=shlex.split(line)
                if words[:2]==["-A",chain]:expected.append(words[2:])
            exact_chain("nat",chain,expected)
        verify_hooks()
        return time.time()<old_expiry
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):return False

def apply(data,mesh_state,state,before_full=None):
    mesh.secure_dir(mesh_state);mesh.secure_dir(state)
    if mesh_state.resolve()==state.resolve():raise ValueError("mesh and Service state must be isolated")
    # Lock mesh plan read while applying Services to avoid an ownership
    # transition between actual peer verification and DNAT publication.
    mfd=os.open(mesh_state/"lock",os.O_NOFOLLOW|os.O_RDWR);fd=os.open(state/"lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        for lock in (mfd,fd):
            info=os.fstat(lock)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1 or stat.S_IMODE(info.st_mode)!=0o600:raise ValueError("invalid lock")
            fcntl.flock(lock,fcntl.LOCK_EX)
        receipt=json.loads(mesh.secure_file(mesh_state/"receipt.json"))
        local,services,headless,expires=validate(data,receipt,int(time.time()))
        real_mesh(receipt)
        destination=state/"receipt.json"
        old=json.loads(mesh.secure_file(destination)) if destination.exists() else None
        digest=mesh.digest(data)
        if old and (old["clusterID"]!=data["clusterID"] or old["local"]!=data["local"] or old["stateRevision"]>data["stateRevision"] or
                (old["stateRevision"]==data["stateRevision"] and old["digest"]!=digest)):
            raise ValueError("stale or conflicting Service plan")
        record={k:data[k] for k in ("clusterID","local","stateRevision","meshGeneration","expiresAt")}
        changes=sorted(set(changed_ips(old or {},data)) | set(old.get("pendingPurge",[]) if old else []))
        semantic=semantic_digest(data)
        renewal=bool(old and old.get("applied") is True and old.get("semanticDigest")==semantic and not changes and current_scope(local,services,old.get("expiresAt")))
        record.update(digest=digest,semanticDigest=semantic,applied=False,podBindings=data["podBindings"],services=data["services"],pendingPurge=changes)
        mesh.durable(destination,record)
        try:
            if not renewal:
                if before_full is not None:before_full()
                install(local,[],closed=True)
                zone(state,local,[],[])
                for ip in changes:svc.purge_conntrack(ip,purge_address)
                if int(time.time())>=expires:raise ValueError("Service lease expired before publication")
                install(local,services,closed=True)
            # On an exact semantic renewal retain the current authoritative
            # records. zone() rewrites only when actual file content differs.
            # Re-apply exact owned NAT and time fences before proof, without
            # deliberately closing unchanged live connections.
            zone(state,local,services,headless)
            if int(time.time())>=expires:raise ValueError("Service lease expired before publication")
            install(local,services,expires_at=expires)
            if int(time.time())>=expires:raise ValueError("Service lease expired during publication")
            record["applied"]=True;record["pendingPurge"]=[]
            mesh.durable(destination,record)
        except BaseException:
            install(local,[],closed=True);zone(state,local,[],[])
            raise
    finally:os.close(fd);os.close(mfd)

def quarantine(state):
    mesh.secure_dir(state)
    fd=os.open(state/"lock",os.O_RDWR|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1 or stat.S_IMODE(info.st_mode)!=0o600:raise ValueError("invalid lock")
        fcntl.flock(fd,fcntl.LOCK_EX)
        receipt=state/"receipt.json"
        old=json.loads(mesh.secure_file(receipt))
        install(old["local"],[],closed=True);zone(state,old["local"],[],[])
        old["applied"]=False;mesh.durable(receipt,old)
    finally:os.close(fd)

def main():
    p=argparse.ArgumentParser();p.add_argument("plan",nargs="?",type=Path);p.add_argument("--mesh-state",type=Path);p.add_argument("--state-dir",required=True,type=Path);p.add_argument("--quarantine",action="store_true");args=p.parse_args()
    if os.geteuid()!=0:raise PermissionError("mesh Service sync requires root")
    if args.quarantine:quarantine(args.state_dir)
    else:
        if not args.plan or not args.mesh_state:p.error("plan and mesh state required")
        apply(json.loads(mesh.secure_file(args.plan)),args.mesh_state,args.state_dir)
if __name__=="__main__":main()
