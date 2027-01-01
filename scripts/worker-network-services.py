#!/usr/bin/env python3
"""Dedicated worker Service/DNS supervisor and independent lease watchdog.

Production CLI uses fixed owned host paths and the real runtime owner guard.
Only the authenticated native worker may publish the root-private spool
file. No public API route or workload start is enabled by this helper.
"""
import ctypes, fcntl, importlib.util, ipaddress, json, os, re, secrets, shlex, shutil, signal, socket, stat, struct, subprocess, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
NETWORK=Path("/var/lib/bloodk8s/network")
MESH=NETWORK/"mesh"
STATE=NETWORK/"mesh-services"
PLAN=Path("/var/lib/bloodk8s/worker/service-plan.json")
BINARY=Path("/usr/local/lib/bloodk8s/bin/coredns")
DNS_CHAIN="BLOODK8S-MESH-DNS"
MAX_PLAN=1048576
STAGES={"startup","spool","validate","dns-close","service-dataplane","dns-process","dns-authority","mesh-recheck","dns-publish","receipt","active","watch"}
spec=importlib.util.spec_from_file_location("mesh_service",ROOT/"network/mesh-service-sync.py")
service=importlib.util.module_from_spec(spec);spec.loader.exec_module(service)
mesh=service.mesh

def module(path):
    spec=importlib.util.spec_from_file_location("worker_network",path)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def require(ok,message):
    if not ok:raise ValueError(message)

def read_json(path,limit=MAX_PLAN):
    # Reject symlink/ownership/size violations at the actual opened inode,
    # not just a path precheck. Root-only parent is checked by caller.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as source:
        st=os.fstat(source.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=limit,"unsafe worker Service JSON")
        raw=source.read(limit+1);require(len(raw)<=limit,"worker plan exceeds bound")
    return parse_json(raw,limit)

def parse_json(raw,limit=MAX_PLAN):
    require(0<len(raw)<=limit,"worker plan size invalid")
    def unique(pairs):
        out={}
        for key,value in pairs:
            require(key not in out,"duplicate plan key");out[key]=value
        return out
    value=json.loads(raw,object_pairs_hook=unique)
    require(isinstance(value,dict),"worker plan must be an object")
    return value

def legacy_conflict():
    # No legacy IP tables chains may coexist with an assigned-node plan.
    for table,names in (("nat",["BLOODK8S-SVC","BLOODK8S-SNAT"]),
                        ("filter",["BLOODK8S-FORWARD","BLOODK8S-INGRESS","BLOODK8S-EGRESS"])):
        output=mesh.run("iptables","-w","5","-t",table,"-S")
        for name in names:
            require(not any(line.startswith("-N "+name) and line.split()==["-N",name] for line in output.splitlines()),"legacy Service/NetworkPolicy dataplane present")

def dns_guard(gateway,cidr,expires=None):
    # Restrict only local bridge gateway DNS; not host DNS/other ports.
    service.ensure("filter",DNS_CHAIN)
    rules=f"*filter\n:{DNS_CHAIN} - [0:0]\n-F {DNS_CHAIN}\n"
    # Node-local readiness probe is trusted; no Pod can use loopback hook.
    rules+=f"-A {DNS_CHAIN} -i lo -s {gateway}/32 -j ACCEPT\n"
    if expires is not None:
        rules+=f"-A {DNS_CHAIN} -i blood0 -s {cidr} -m time --datestop {service.cutoff(expires)} -j ACCEPT\n"
    rules+=f"-A {DNS_CHAIN} -j DROP\nCOMMIT\n"
    mesh.run("iptables-restore","-w","5","--noflush",data=rules)
    for proto in ("udp","tcp"):
        service.hook("filter","INPUT",["-d",gateway+"/32","-p",proto,"-m",proto,"--dport","53"],DNS_CHAIN)

def address(local):
    return str(ipaddress.IPv4Network(local["podCIDR"],strict=True).network_address+1)

def process_start(pid):
    raw=(Path("/proc")/str(pid)/"stat").read_text()
    # comm may contain spaces/parentheses; field 22 follows final ')'.
    return raw[raw.rfind(")")+2:].split()[19]

def process_token(pid,argv):
    return {"pid":pid,"start":process_start(pid),"argv":list(argv)}

def signal_owned(record,expected,sig):
    # Exact argv + real process start time pinned with pidfd; never kill a
    # PID recycled by an unrelated CoreDNS or another service.
    require(isinstance(record,dict) and set(record)=={"pid","start","argv"} and record["argv"]==expected,"invalid process identity")
    pid=mesh.exact_int(record["pid"],2,2**31-1)
    try:fd=os.pidfd_open(pid,0)
    except ProcessLookupError:return False
    try:
        proc=Path("/proc")/str(pid)
        try:
            actual=(proc/"cmdline").read_bytes().rstrip(b"\0").split(b"\0")
            executable=Path(shutil.which(expected[0]) or expected[0]).resolve()
            if (process_start(pid)!=record["start"] or proc.stat().st_uid!=0 or
                actual!=[os.fsencode(v) for v in expected] or (proc/"exe").resolve()!=executable):
                return False
            signal.pidfd_send_signal(fd,sig)
            return True
        except (FileNotFoundError,ProcessLookupError):return False
    finally:os.close(fd)

def pdeath(parent):
    if os.getppid()!=parent:os._exit(126)
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.prctl(1,signal.SIGTERM,0,0,0)!=0:os._exit(126)
    if os.getppid()!=parent:os._exit(126)

def name_at(data,offset):
    end=None;seen=set()
    while True:
        require(offset<len(data) and offset not in seen,"invalid DNS name")
        seen.add(offset);size=data[offset]
        if size==0:return end if end is not None else offset+1
        if size&0xc0==0xc0:
            require(offset+1<len(data),"truncated DNS name pointer")
            if end is None:end=offset+2
            offset=((size&0x3f)<<8)|data[offset+1]
        else:
            require(size<=63 and offset+1+size<=len(data),"invalid DNS label")
            offset+=size+1

def soa(gateway):
    ident=secrets.randbits(16);question=b"\x07cluster\x05local\x00"+struct.pack("!HH",6,1)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(.5);sock.bind((gateway,0));sock.connect((gateway,53))
        sock.send(struct.pack("!6H",ident,0x0100,1,0,0,0)+question);data=sock.recv(4096)
    mid,flags,qd,an,_,_=struct.unpack_from("!6H",data)
    require(mid==ident and flags&0x8000 and flags&0x0400 and not flags&0x0200 and flags&15==0 and qd==1 and an==1,"not an authoritative SOA reply")
    pos=name_at(data,12)+4;pos=name_at(data,pos)
    kind,klass,_,size=struct.unpack_from("!HHIH",data,pos);pos+=10
    require(kind==6 and klass==1 and pos+size<=len(data),"invalid SOA")
    end=pos+size;pos=name_at(data,pos);pos=name_at(data,pos)
    require(pos+20==end,"invalid SOA data")
    return struct.unpack_from("!I",data,pos)[0]

def zone_serial(state):
    raw=(state/"db.cluster.local").read_text()
    m=re.search(r"IN SOA [^\n]*\((\d+) ",raw)
    require(m,"missing rendered zone serial")
    return int(m.group(1))

def corefile(state,gateway):
    # State paths are fixed/canonical in production. Reject configuration
    # injection via arbitrary fixture/path characters too.
    path=state/"db.cluster.local"
    require(re.fullmatch(r"/[A-Za-z0-9_./-]+",str(path)) and path.resolve()==path,"unsafe CoreDNS zone path")
    return f"cluster.local:53 {{\n bind {gateway}\n errors\n file {path} cluster.local {{\n  reload 1s\n }}\n}}\n"

def owned_binary(binary):
    st=binary.lstat()
    require(binary.resolve()==binary and stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_gid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o755,"unsafe CoreDNS executable")

class Supervisor:
    def __init__(self,mesh_state,state,plan,binary,owner_check,argv):
        self.mesh_state=mesh_state;self.state=state;self.plan=plan;self.binary=binary
        self.owner_check=owner_check;self.argv=argv;self.proc=None;self.log=None
        self.last_revision=0;self.current=None;self.deadline=0;self.gateway=None;self.cidr=None;self.stopping=False;self.rejected=None
        self.stage="startup";self.attempt_revision=0
        self.watch_record=state/"watcher.json";self.dns_record=state/"dns-process.json";self.result=state/"worker-services.json";self.failure=state/"worker-services-error.json"
    def dns_argv(self):
        return [str(self.binary),"-conf",str(self.state/"Corefile")]
    def close_dns(self):
        if self.proc is not None:
            if self.proc.poll() is None:self.proc.terminate()
            try:self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait()
            self.proc=None
        if self.dns_record.exists():
            record=read_json(self.dns_record,4096)
            if signal_owned(record,self.dns_argv(),signal.SIGTERM):
                time.sleep(.1);signal_owned(record,self.dns_argv(),signal.SIGKILL)
            self.dns_record.unlink(missing_ok=True)
        if self.log is not None:self.log.close();self.log=None
    def fence(self):
        self.current=None;self.deadline=0
        receipt=self.state/"receipt.json"
        if receipt.exists():
            prior=read_json(receipt)
            self.last_revision=max(self.last_revision,prior["stateRevision"])
            local=prior["local"];gateway=address(local);cidr=local["podCIDR"]
            try:dns_guard(gateway,cidr)
            finally:
                try:service.quarantine(self.state)
                finally:self.close_dns()
        else:
            if self.gateway and self.cidr:dns_guard(self.gateway,self.cidr)
            self.close_dns()
        mesh.durable(self.result,{"applied":False,"dnsReady":False,"stateRevision":self.last_revision})
    def report_failure(self,exc):
        # Only a fixed stage and exception class category, no raw process
        # output, command arguments, plan/credential content or host paths.
        stage=self.stage if self.stage in STAGES else "watch"
        category=type(exc).__name__
        if category not in {"OSError","FileNotFoundError","PermissionError","ValueError","RuntimeError","CalledProcessError","TimeoutExpired","KeyError","TypeError","error"}:category="Other"
        revision=self.attempt_revision if type(self.attempt_revision) is int and self.attempt_revision>=0 else 0
        mesh.durable(self.failure,{"stage":stage,"category":category,"stateRevision":revision,"observedUnixSeconds":int(time.time())})
        print(f"Worker Service publication refused stage={stage} category={category} revision={revision}",file=sys.stderr,flush=True)
    def apply(self,data):
        self.stage="validate";self.attempt_revision=data.get("stateRevision",0)
        # Every plan is from authenticated worker spool. Its digest, exact
        # actual mesh generation and short expiry are revalidated by adapter.
        self.owner_check();legacy_conflict()
        receipt=read_json(self.mesh_state/"receipt.json",262144)
        now=int(time.time());local,services_,headless,expires=service.validate(data,receipt,now)
        require(data["stateRevision"]>self.last_revision,"Service revision not freshly issued")
        self.gateway=address(local);self.cidr=local["podCIDR"]
        # Retain Pod DNS only when this live owned watchdog can prove the
        # exact already-authoritative unchanged zone and existing time fence.
        # Any discrepancy uses the normal closed publication path.
        semantic=service.semantic_digest(data)
        keep_dns=False
        if self.current and self.current.get("semantic")==semantic and self.proc is not None and self.proc.poll() is None and time.monotonic()<self.deadline and time.time()<self.current["expires"]:
            try:
                old=read_json(self.state/"receipt.json")
                serial=zone_serial(self.state)
                require(old.get("applied") is True and old.get("semanticDigest")==semantic and self.current["digest"]==old.get("digest"),"previous semantic receipt differs")
                require(self.dns_record.exists() and signal_owned(read_json(self.dns_record,4096),self.dns_argv(),0),"owned DNS process unavailable")
                require(mesh.secure_file(self.state/"db.cluster.local")==service.svc.render_zone(services_,serial,headless,self.gateway) and soa(self.gateway)==serial,"unchanged authoritative zone unavailable")
                check_rules("filter",DNS_CHAIN,[["-i","lo","-s",self.gateway+"/32","-j","ACCEPT"],["-i","blood0","-s",self.cidr,"-m","time","--datestop",service.cutoff(self.current["expires"]),"-j","ACCEPT"],["-j","DROP"]])
                keep_dns=True
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError,KeyError,TypeError,struct.error):pass
        self.deadline=time.monotonic()+max(0,expires-time.time())
        self.stage="dns-close"
        if not keep_dns:dns_guard(self.gateway,self.cidr)
        self.stage="service-dataplane"
        service.apply(data,self.mesh_state,self.state,(lambda:dns_guard(self.gateway,self.cidr)) if keep_dns else None)
        applied=read_json(self.state/"receipt.json")
        require(applied.get("applied") is True and applied.get("digest")==mesh.digest(data) and applied.get("stateRevision")==data["stateRevision"] and applied.get("meshGeneration")==data["meshGeneration"],"actual Service receipt mismatch")
        # Reuse the actual owned same-gateway DNS process on routine
        # plan updates. Pod DNS remains closed until its authoritative SOA
        # proves the exact newly rendered zone has reloaded.
        self.stage="dns-process"
        owned_binary(self.binary)
        config=self.state/"Corefile"
        wanted=corefile(self.state,self.gateway)
        reusable=(self.proc is not None and self.proc.poll() is None and
                  config.exists() and mesh.secure_file(config)==wanted and
                  self.dns_record.exists() and signal_owned(read_json(self.dns_record,4096),self.dns_argv(),0))
        if not reusable:
            self.close_dns()
            fd=os.open(config,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
            with os.fdopen(fd,"w") as out:out.write(wanted);out.flush();os.fsync(out.fileno())
            fd=os.open(self.state/"coredns.log",os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
            self.log=os.fdopen(fd,"ab")
            parent=os.getpid()
            self.proc=subprocess.Popen(self.dns_argv(),stdout=self.log,stderr=subprocess.STDOUT,preexec_fn=lambda:pdeath(parent))
            mesh.durable(self.dns_record,process_token(self.proc.pid,self.dns_argv()))
        self.stage="dns-authority"
        serial=zone_serial(self.state);stop=min(self.deadline,time.monotonic()+4)
        while time.monotonic()<stop and time.time()<expires:
            require(self.proc.poll() is None,"dedicated CoreDNS exited")
            try:
                if soa(self.gateway)==serial:break
            except (OSError,ValueError,struct.error):pass
            time.sleep(.05)
        else:raise ValueError("actual CoreDNS did not serve current zone before lease")
        require(time.monotonic()<self.deadline and time.time()<expires,"Service lease expired")
        self.owner_check()
        # Mesh may have changed since adapter application. Exact generation
        # and digest still required before opening DNS.
        self.stage="mesh-recheck"
        current=read_json(self.mesh_state/"receipt.json",262144)
        require(current.get("applied") is True and current.get("digest")==data["meshReceiptDigest"] and current.get("generation")==data["meshGeneration"],"mesh receipt changed during DNS provisioning")
        self.stage="dns-publish"
        dns_guard(self.gateway,self.cidr,expires)
        self.stage="receipt"
        self.last_revision=data["stateRevision"];self.current={"digest":mesh.digest(data),"semantic":semantic,"meshDigest":data["meshReceiptDigest"],"generation":data["meshGeneration"],"expires":expires}
        mesh.durable(self.result,{"applied":True,"dnsReady":True,"stateRevision":self.last_revision,"meshGeneration":data["meshGeneration"],"meshReceiptDigest":data["meshReceiptDigest"],"servicePlanDigest":self.current["digest"],"local":data["local"],"clusterID":data["clusterID"],"expiresAt":expires,"dnsGateway":self.gateway,"zoneSerial":serial,"podBindings":data["podBindings"],"bootID":Path("/proc/sys/kernel/random/boot_id").read_text().strip(),"monotonicDeadlineNs":int(self.deadline*1e9)})
        self.failure.unlink(missing_ok=True);self.stage="active"
    def tick(self):
        self.owner_check()
        if self.current:
            receipt=read_json(self.mesh_state/"receipt.json",262144)
            if (time.monotonic()>=self.deadline or time.time()>=self.current["expires"] or
                    receipt.get("applied") is not True or receipt.get("generation")!=self.current["generation"] or receipt.get("digest")!=self.current["meshDigest"] or
                    self.proc is None or self.proc.poll() is not None):self.fence()
        if not self.plan.exists():
            if self.current:self.fence()
            # A root-owned nonce ACK proves this live watcher observed the
            # withdrawal after completing any in-flight application.
            request=self.plan.parent/"withdraw-request.json"
            if request.exists():
                value=read_json(request,4096)
                require(set(value)=={"nonce"} and isinstance(value["nonce"],str) and re.fullmatch(r"[0-9a-f]{64}",value["nonce"]),"invalid withdrawal nonce")
                ack=self.state/"withdraw-ack.json"
                if not ack.exists() or read_json(ack,4096)!=value:
                    self.fence()
                    mesh.durable(ack,value)
            return
        self.stage="spool"
        data=read_json(self.plan);digest=mesh.digest(data)
        if self.rejected==digest:return
        if self.current and digest==self.current["digest"]:return
        if type(data.get("stateRevision")) is int and data["stateRevision"]<=self.last_revision:
            # Never replay an expired file; conflicting live input fails closed.
            if self.current:raise ValueError("conflicting current Service plan")
            return
        try:self.apply(data)
        except BaseException:self.rejected=digest;raise
        else:self.rejected=None
    def watch(self):
        self.owner_check();legacy_conflict();mesh.secure_dir(self.mesh_state);mesh.secure_dir(self.state);mesh.secure_dir(self.plan.parent)
        fd=os.open(self.state/"supervisor.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        info=os.fstat(fd);require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600,"unsafe supervisor lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        try:
            mesh.durable(self.watch_record,process_token(os.getpid(),self.argv))
            self.fence()
            def stop(_sig,_frame):self.stopping=True
            signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
            while not self.stopping:
                # Never alter a newer owner's resources after losing the
                # actual runtime owner lock. Kernel expiry remains.
                try:self.owner_check()
                except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):break
                try:self.tick()
                except (OSError,ValueError,RuntimeError,subprocess.SubprocessError,KeyError,TypeError,struct.error) as exc:
                    try:self.owner_check()
                    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):break
                    try:self.report_failure(exc)
                    finally:self.fence()
                time.sleep(.25)
        finally:
            try:
                try:self.owner_check()
                except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
                    # Stop only our own direct DNS child, not host dataplane.
                    if self.proc is not None:
                        if self.proc.poll() is None:self.proc.terminate()
                        try:self.proc.wait(timeout=2)
                        except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait()
                else:self.fence()
            finally:self.watch_record.unlink(missing_ok=True);os.close(fd)

def quarantine(mesh_state,state,plan,binary,owner_check,argv):
    owner_check()
    if not state.exists():return
    mesh.secure_dir(state)
    init=Supervisor(mesh_state,state,plan,binary,owner_check,argv)
    fd=os.open(state/"supervisor.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        info=os.fstat(fd);require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600,"unsafe supervisor lock")
        end=time.monotonic()+8
        sent=False
        while True:
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);break
            except BlockingIOError:
                if init.watch_record.exists():
                    record=read_json(init.watch_record,4096)
                    if not sent:signal_owned(record,argv,signal.SIGTERM);sent=True
                    elif time.monotonic()>=end:signal_owned(record,argv,signal.SIGKILL)
                if time.monotonic()>=end+2:raise ValueError("owned Service supervisor could not stop")
                time.sleep(.1)
        init.fence();init.watch_record.unlink(missing_ok=True)
    finally:os.close(fd)

def check_rules(table,chain,expected):
    actual=[line for line in mesh.run("iptables","-w","5","-t",table,"-S",chain).splitlines() if line.startswith("-A "+chain+" ")]
    require(len(actual)==len(expected),"unexpected owned firewall rule count")
    for args in expected:
        mesh.run("iptables","-w","5","-t",table,"-C",chain,*args)
    # Exact target sequence, including terminal drop, must agree.
    for line,wanted in zip(actual,expected):
        words=shlex.split(line)
        require(words[words.index("-j")+1]==wanted[wanted.index("-j")+1],"firewall rule order mismatch")

def verify(mesh_state,state,plan,binary,owner_check,argv):
    owner_check();legacy_conflict();mesh.secure_dir(mesh_state);mesh.secure_dir(state);mesh.secure_dir(plan.parent)
    result=read_json(state/"worker-services.json")
    require(result.get("applied") is True and result.get("dnsReady") is True,"Service supervisor has no actual applied proof")
    require(result.get("bootID")==Path("/proc/sys/kernel/random/boot_id").read_text().strip() and type(result.get("monotonicDeadlineNs")) is int and time.monotonic_ns()<result["monotonicDeadlineNs"],"Service monotonic lease expired")
    data=read_json(plan);receipt=read_json(mesh_state/"receipt.json",262144)
    local,services_,headless,expires=service.validate(data,receipt,int(time.time()))
    service.real_mesh(receipt)
    applied=read_json(state/"receipt.json")
    digest=mesh.digest(data)
    require(applied.get("applied") is True and applied.get("digest")==digest and result.get("servicePlanDigest")==digest and
            result.get("stateRevision")==data["stateRevision"] and result.get("meshGeneration")==data["meshGeneration"] and
            result.get("meshReceiptDigest")==data["meshReceiptDigest"] and result.get("local")==data["local"] and
            result.get("clusterID")==data["clusterID"] and result.get("expiresAt")==expires and result.get("podBindings")==data["podBindings"],"Service receipt or current authenticated plan differs")
    gateway=address(local);cidr=local["podCIDR"]
    require(result.get("dnsGateway")==gateway,"wrong DNS gateway")
    require(signal_owned(read_json(state/"watcher.json",4096),argv,0),"owned Service watchdog not live")
    require(signal_owned(read_json(state/"dns-process.json",4096),[str(binary),"-conf",str(state/"Corefile")],0),"owned CoreDNS not live")
    limit=service.cutoff(expires)
    check_rules("filter",service.FENCE,[["-m","time","--datestop",limit,"-j","RETURN"],["-j","DROP"]])
    check_rules("filter",DNS_CHAIN,[["-i","lo","-s",gateway+"/32","-j","ACCEPT"],["-i","blood0","-s",cidr,"-m","time","--datestop",limit,"-j","ACCEPT"],["-j","DROP"]])
    for proto in ("udp","tcp"):
        mesh.run("iptables","-w","5","-t","filter","-C","INPUT","-d",gateway+"/32","-p",proto,"-m",proto,"--dport","53","-j",DNS_CHAIN)
    for direction in ("-i","-o"):
        mesh.run("iptables","-w","5","-t","filter","-C","FORWARD",direction,"blood0","-m","conntrack","--ctstate","DNAT","--ctorigdst",service.VIP,"-j",service.FENCE)
    mesh.run("iptables","-w","5","-t","nat","-C","PREROUTING","-i","blood0","-d",service.VIP,"-j",service.SVC)
    mesh.run("iptables","-w","5","-t","nat","-C","POSTROUTING","-o","blood0","-j",service.SNAT)
    for parent in ("FORWARD","INPUT"):
        mesh.run("iptables","-w","5","-t","filter","-C",parent,"-i","blood0","-d",service.VIP,"-j",service.BLOCK)
    check_rules("filter",service.BLOCK,[["-j","REJECT"]])
    # Revalidate all exact native DNAT rows and scoped same-bridge SNAT.
    for chain in (service.SVC,service.SNAT):
        expected=[]
        for line in service.nat(local,services_).splitlines():
            words=shlex.split(line)
            if words[:2]==["-A",chain]:expected.append(words[2:])
        check_rules("nat",chain,expected)
    serial=zone_serial(state)
    require(result.get("zoneSerial")==serial and mesh.secure_file(state/"db.cluster.local")==service.svc.render_zone(services_,serial,headless,gateway),"DNS zone differs from exact Service plan")
    require(soa(gateway)==serial,"CoreDNS did not answer current authoritative zone")
    # Catch concurrent local generation/plan replacement before returning proof.
    owner_check()
    require(read_json(plan)==data and read_json(mesh_state/"receipt.json",262144)==receipt and read_json(state/"worker-services.json")==result and
            time.time()<expires and time.monotonic_ns()<result["monotonicDeadlineNs"],"Service proof changed or expired")
    return {k:v for k,v in result.items() if k not in ("bootID","monotonicDeadlineNs")}

def apply_spool(data,mesh_state,state,plan,binary,owner_check,watcher_argv):
    """Authenticated worker publishes a plan, not a receipt or a status."""
    owner_check();legacy_conflict();mesh.secure_dir(mesh_state);mesh.secure_dir(state);mesh.secure_dir(plan.parent)
    receipt=read_json(mesh_state/"receipt.json",262144)
    _,_,_,expires=service.validate(data,receipt,int(time.time()))
    digest=mesh.digest(data)
    fd=os.open(plan.parent/"service-plan.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        info=os.fstat(fd);require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600,"unsafe plan spool lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if plan.exists():
            old=read_json(plan)
            require(old.get("clusterID")==data["clusterID"] and old.get("local")==data["local"] and
                    type(old.get("stateRevision")) is int and old["stateRevision"]<=data["stateRevision"] and
                    (old["stateRevision"]<data["stateRevision"] or mesh.digest(old)==digest),"stale or foreign Service spool plan")
        mesh.durable(plan,data)
        stop=min(time.monotonic()+8,time.monotonic()+max(0,expires-time.time()))
        while time.monotonic()<stop and time.time()<expires:
            owner_check()
            try:
                proof=verify(mesh_state,state,plan,binary,owner_check,watcher_argv)
                if proof["servicePlanDigest"]==digest:return proof
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError,KeyError,TypeError,struct.error):pass
            time.sleep(.1)
        # Failed/unapplied plan is not retained as desired input. The live
        # watchdog observes withdrawal and closes any old state; kernel
        # deadline remains independently enforced.
        if plan.exists() and mesh.digest(read_json(plan))==digest:plan.unlink()
        raise ValueError("actual Service/DNS application unavailable before lease")
    finally:os.close(fd)

def withdraw(mesh_state,state,plan,binary,owner_check,watcher_argv):
    """Withdraw desired input and await owned watcher's actual fence ACK."""
    owner_check();mesh.secure_dir(mesh_state);mesh.secure_dir(state);mesh.secure_dir(plan.parent)
    fd=os.open(plan.parent/"service-plan.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        info=os.fstat(fd);require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600,"unsafe plan spool lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        nonce={"nonce":secrets.token_hex(32)}
        mesh.durable(plan.parent/"withdraw-request.json",nonce)
        if plan.exists():
            read_json(plan);plan.unlink()
        stop=time.monotonic()+8
        while time.monotonic()<stop:
            owner_check()
            require(signal_owned(read_json(state/"watcher.json",4096),watcher_argv,0),"Service watcher not alive")
            ack=state/"withdraw-ack.json"
            if ack.exists() and read_json(ack,4096)==nonce:
                result=read_json(state/"worker-services.json")
                require(result.get("applied") is False and result.get("dnsReady") is False and not (state/"dns-process.json").exists(),"withdraw ACK did not fence worker DNS")
                receipt=state/"receipt.json"
                if receipt.exists():
                    prior=read_json(receipt);require(prior.get("applied") is False,"withdraw ACK left Service applied")
                    check_rules("filter",service.FENCE,[["-j","DROP"]])
                    gateway=address(prior["local"])
                    check_rules("filter",DNS_CHAIN,[["-i","lo","-s",gateway+"/32","-j","ACCEPT"],["-j","DROP"]])
                require(set(result)=={"applied","dnsReady","stateRevision"} and type(result["stateRevision"]) is int and result["stateRevision"]>=0,"invalid withdrawal result")
                return result
            time.sleep(.1)
        raise ValueError("actual Service/DNS withdrawal unavailable")
    finally:os.close(fd)

def expected_watcher(state):
    record=read_json(state/"watcher.json",4096)
    candidate=record["argv"]
    require(len(candidate)==3 and Path(shutil.which(candidate[0]) or candidate[0]).resolve()==Path(sys.executable).resolve() and Path(candidate[1]).resolve()==Path(__file__).resolve() and candidate[2]=="watch","unexpected watcher command")
    return candidate

def main():
    require(os.geteuid()==0 and sys.platform=="linux","dedicated Linux root worker required")
    worker=module(ROOT/"scripts/worker-network.py")
    argv=[sys.executable,str(Path(__file__).resolve()),"watch"]
    if sys.argv[1:]==["watch"]:
        # Require a canonical process argv for later owned-PID verification.
        actual=[os.fsdecode(v) for v in Path("/proc/self/cmdline").read_bytes().rstrip(b"\0").split(b"\0")]
        require(len(actual)==3 and Path(shutil.which(actual[0]) or actual[0]).resolve()==Path(sys.executable).resolve() and Path(actual[1]).resolve()==Path(__file__).resolve() and actual[2]=="watch","canonical supervisor invocation required")
        Supervisor(MESH,STATE,PLAN,BINARY,worker.host_guard,actual).watch()
    elif sys.argv[1:]==["apply"]:
        data=parse_json(sys.stdin.buffer.read(MAX_PLAN+1))
        proof=apply_spool(data,MESH,STATE,PLAN,BINARY,worker.host_guard,expected_watcher(STATE))
        print(json.dumps(proof,sort_keys=True,separators=(",",":")))
    elif sys.argv[1:]==["withdraw"]:
        print(json.dumps(withdraw(MESH,STATE,PLAN,BINARY,worker.host_guard,expected_watcher(STATE)),sort_keys=True,separators=(",",":")))
    elif sys.argv[1:]==["verify"]:
        print(json.dumps(verify(MESH,STATE,PLAN,BINARY,worker.host_guard,expected_watcher(STATE)),sort_keys=True,separators=(",",":")))
    elif sys.argv[1:]==["quarantine"]:
        # The external caller may invoke python3 by basename; derive exactly
        # the expected watcher argv from its private record, independently
        # constrain paths before ever signaling it.
        rec=STATE/"watcher.json"
        if rec.exists():argv=expected_watcher(STATE)
        quarantine(MESH,STATE,PLAN,BINARY,worker.host_guard,argv)
    else:raise ValueError("usage: worker-network-services.py watch|apply|verify|withdraw|quarantine")
if __name__=="__main__":main()
