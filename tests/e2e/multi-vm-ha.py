#!/usr/bin/env python3
"""Real two separately booted Linux workers, real HA writer and mesh acceptance.

This fixture has no simulated CRI or fabricated Node/Pod status. Each guest
has its own kernel/boot ID, containerd state, CNI, WireGuard, CoreDNS and mTLS
worker. Only run on a rootful disposable public CI Linux amd64 VM.
"""
import concurrent.futures
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import ssl
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[2]
IMAGE_URL="https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-amd64.img"
IMAGE_SHA="04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94"
CONTAINERD_URL="https://github.com/containerd/containerd/releases/download/v2.4.2/containerd-2.4.2-linux-amd64.tar.gz"
CONTAINERD_SHA="35880c1dd4627e8ce56526bfabb39c144e83458ffdb197ce6f05d17d94d7d91e"
RUNC_URL="https://github.com/opencontainers/runc/releases/download/v1.3.4/runc.amd64"
RUNC_SHA="5966ca40b6187b30e33bfc299c5f1fe72e8c1aa01cf3fefdadf391668f47f103"
BRIDGE="bloodvm0"
POOL=ipaddress.ip_network("172.29.248.0/24")
API_IP="172.29.248.1"
COMMON="api.bloodk8s.internal"
HA=runpy.run_path(str(ROOT/"tests/ha-api-failover-live.py"))
LB=runpy.run_path(str(ROOT/"tests/ha-lb-live.py"))
IDENTITY=runpy.run_path(str(ROOT/"tests/node-identity-live.py"))
Cluster,rbac,Instance,await_leader,owner=map(HA.__getitem__,("Cluster","rbac","Instance","await_leader","owner"))
PREFIX=HA["PREFIX"]
make_ca,cert,fingerprint=map(IDENTITY.__getitem__,("make_ca","cert","fingerprint"))

def require(ok,message):
    if not ok:raise AssertionError(message)
def run(*args,timeout=60,env=None,cwd=None,input=None):
    return subprocess.run([str(a) for a in args],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,env=env,cwd=cwd,input=input).stdout
def private(path,data):
    path.write_bytes(data);path.chmod(0o600)
def json_run(*args,**kw):return json.loads(run(*args,**kw))
def wait(label,fn,seconds=120,interval=.5,progress=None):
    started=time.monotonic();until=started+seconds;next_progress=started+30
    attempts=0;last="predicate-false"
    while time.monotonic()<until:
        attempts+=1
        try:
            result=fn()
            if result:
                print(f"Actual QEMU gate verified: {label} attempts={attempts} elapsedSeconds={int(time.monotonic()-started)}",flush=True)
                return result
            last="predicate-false"
        except (OSError,http.client.HTTPException,subprocess.CalledProcessError,subprocess.TimeoutExpired,ValueError) as exc:
            # Individual SSH/CLI timeouts are transient during slow TCG boot.
            # Record only exception class, not command args/credential paths.
            last=type(exc).__name__
        now=time.monotonic()
        if progress is not None and now>=next_progress:
            progress(attempts,int(now-started),last);next_progress=now+30
        if now<until:time.sleep(min(interval,until-now))
    if progress is not None:progress(attempts,int(time.monotonic()-started),last)
    raise AssertionError(f"timeout: {label} attempts={attempts} elapsedSeconds={int(time.monotonic()-started)} last={last}")
def download(url,sha,path):
    run("curl","--fail","--silent","--show-error","--location","--retry","3","--max-time","240",url,"-o",path,timeout=300)
    digest=hashlib.file_digest(path.open("rb"),"sha256").hexdigest()
    require(digest==sha,"pinned dependency SHA-256 mismatch")
def stop(p):
    if p and p.poll() is None:
        p.terminate()
        try:p.wait(timeout=15)
        except subprocess.TimeoutExpired:p.kill();p.wait(timeout=10)

class Underlay:
    def __init__(self):
        self.created=[]
    def start(self):
        names={x["ifname"] for x in json_run("ip","-j","link","show")}
        for name in (BRIDGE,"bloodvma","bloodvmb"):require(name not in names,"test underlay interface already present")
        for route in json_run("ip","-j","-4","route","show","table","main"):
            if route.get("dst","default")!="default":
                require(not ipaddress.ip_network(route["dst"],strict=False).overlaps(POOL),"test underlay overlaps existing host route")
        run("ip","link","add",BRIDGE,"type","bridge");self.created.append(BRIDGE)
        run("ip","address","add",API_IP+"/24","dev",BRIDGE)
        run("ip","link","set",BRIDGE,"up")
        # Scoped to this test bridge only. No global routing/NAT change.
        run("ip","link","set","dev",BRIDGE,"type","bridge","nf_call_iptables","0")
        for name in ("bloodvma","bloodvmb"):
            run("ip","tuntap","add","dev",name,"mode","tap");self.created.append(name)
            run("ip","link","set",name,"master",BRIDGE);run("ip","link","set",name,"up")
    def close(self):
        for name in reversed(self.created):
            subprocess.run(["ip","link","del",name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)

class Guest:
    def __init__(self,work,tag,slot,base,key,known,artifact,containerd,runc):
        self.work=work;work.mkdir(mode=0o700);self.tag=tag;self.name="worker-"+tag
        self.ip=f"172.29.248.{slot+1}";self.tap="bloodvm"+tag;self.base=base
        self.key=key;self.known=known;self.artifact=artifact;self.containerd=containerd;self.runc=runc;self.process=None
        self.meshmac=f"52:54:00:fe:10:{slot:02x}";self.uplinkmac=f"52:54:00:fe:20:{slot:02x}"
        self.disk=work/"disk.qcow2";self.seed=work/"seed.iso"
        run("qemu-img","create","-f","qcow2","-F","qcow2","-b",base,self.disk,"12G")
        public=key.with_suffix(".pub").read_text().strip()
        (work/"user-data").write_text("#cloud-config\nusers:\n  - default\nssh_authorized_keys:\n  - "+public+"\nssh_pwauth: false\ndisable_root: true\npackage_update: false\nruncmd:\n  - [sh, -c, 'echo "+API_IP+" "+COMMON+" >> /etc/hosts']\n")
        (work/"meta-data").write_text("instance-id: blood-vm-"+tag+"\nlocal-hostname: "+self.name+"\n")
        (work/"network-config").write_text("version: 2\nethernets:\n  underlay:\n    match:\n      macaddress: "+self.meshmac+"\n    set-name: bloodmesh0\n    addresses: ["+self.ip+"/24]\n    dhcp4: false\n    dhcp6: false\n  uplink:\n    match:\n      macaddress: "+self.uplinkmac+"\n    set-name: egress0\n    dhcp4: true\n    dhcp6: false\n")
        run("cloud-localds","--network-config",work/"network-config",self.seed,work/"user-data",work/"meta-data")
    def start(self):
        require(self.process is None,"guest already running")
        kvm=os.environ.get("BLOODK8S_VM_KVM")=="1" and os.path.exists("/dev/kvm") and os.access("/dev/kvm",os.R_OK|os.W_OK)
        accel="kvm" if kvm else "tcg,thread=multi"
        cpu="host" if kvm else "max"
        args=["qemu-system-x86_64","-accel",accel,"-cpu",cpu,"-smp","2","-m","2048","-no-reboot","-display","none",
              "-serial",f"file:{self.work/'serial.log'}","-drive",f"file={self.disk},if=virtio,format=qcow2,cache=writeback",
              "-drive",f"file={self.seed},media=cdrom,readonly=on,format=raw",
              "-netdev",f"tap,id=mesh,ifname={self.tap},script=no,downscript=no","-device",f"virtio-net-pci,netdev=mesh,mac={self.meshmac}",
              "-netdev","user,id=egress","-device",f"virtio-net-pci,netdev=egress,mac={self.uplinkmac}"]
        with (self.work/"qemu.log").open("ab") as out:self.process=subprocess.Popen(args,stdout=out,stderr=out)
        print(f"Actual QEMU started: {self.name} accelerator={accel} underlay={self.ip}",flush=True)
    def ssh(self,command,timeout=60,input=None):
        return run("ssh","-i",self.key,"-o","BatchMode=yes","-o","ConnectTimeout=8","-o","ConnectionAttempts=1","-o","StrictHostKeyChecking=accept-new","-o",f"UserKnownHostsFile={self.known}","-o","LogLevel=ERROR",f"ubuntu@{self.ip}",command,timeout=timeout,input=input)
    def upload(self,path,remote):
        run("scp","-i",self.key,"-o","BatchMode=yes","-o","ConnectTimeout=8","-o","StrictHostKeyChecking=yes","-o",f"UserKnownHostsFile={self.known}",path,f"ubuntu@{self.ip}:{remote}",timeout=150)
    def boot_progress(self,attempts,elapsed,last):
        # Serial evidence is already retained separately. Only fixed
        # milestone booleans enter console diagnostics, never SSH keys.
        try:
            with (self.work/"serial.log").open("rb") as source:
                source.seek(max(0,source.seek(0,os.SEEK_END)-262144));serial=source.read(262144)
        except OSError:serial=b""
        facts={"guest":self.name,"attempts":attempts,"elapsedSeconds":elapsed,"last":last,
               "qemuRunning":self.process is not None and self.process.poll() is None,
               "kernelBooted":b"Linux version" in serial,"underlayConfigured":self.ip.encode() in serial,
               "sshSocketListening":b"OpenBSD Secure Shell server socket" in serial,
               "cloudInitFinished":b"finished at" in serial and b"DataSourceNoCloud" in serial}
        print("Actual QEMU boot progress: "+json.dumps(facts,sort_keys=True),flush=True)
    def boot_probe(self,command,expected):
        # A dead QEMU process is a real permanent failure, not a transient
        # SSH retry. Never treat a spawned process as a booted VM.
        require(self.process is not None and self.process.poll() is None,"QEMU guest exited before readiness: "+self.name)
        return self.ssh(command,timeout=20).strip()==expected
    def prepare(self):
        # Two TCG guests can spend several minutes in cloud-init and SSH
        # key generation. A single bounded handshake timeout must not end
        # the entire readiness window while both real kernels keep booting.
        wait("guest SSH "+self.name,lambda:self.boot_probe("true",b""),seconds=600,interval=2,progress=self.boot_progress)
        wait("guest cloud-init status "+self.name,lambda:self.boot_probe("cloud-init status",b"status: done"),seconds=300,interval=2,progress=self.boot_progress)
        self.ssh("cloud-init status --wait",timeout=60) # still require actual successful final status
        self.boot_id=self.ssh("cat /proc/sys/kernel/random/boot_id").decode().strip()
        require(self.ssh("cat /proc/1/comm").strip()==b"systemd","guest is not booted Linux system")
        print("Actual QEMU Linux systemd guest boot verified: "+self.name,flush=True)
        self.upload(self.artifact,"/tmp/blood-vm-artifact.tar.gz")
        self.upload(self.containerd,"/tmp/containerd.tar.gz")
        self.upload(self.runc,"/tmp/runc.amd64")
        self.ssh(f"printf '%s  /tmp/containerd.tar.gz\\n%s  /tmp/runc.amd64\\n' {CONTAINERD_SHA} {RUNC_SHA} | sha256sum -c -")
        self.ssh("sudo install -d -m 0755 /opt/bloodk8s/current /usr/local/bin && sudo tar --no-same-owner -xzf /tmp/blood-vm-artifact.tar.gz -C /opt/bloodk8s/current && sudo tar --no-same-owner -xzf /tmp/containerd.tar.gz -C /usr/local && sudo install -m 0755 /tmp/runc.amd64 /usr/local/bin/runc && cd /opt/bloodk8s/current && sudo sha256sum -c bin/VM-SHA256SUMS && sudo chmod 0755 bin/bloodk8s-worker bin/blood-cri && sudo env BLOODK8S_WORKER_HOST=1 bash scripts/setup-worker-runtime.sh install && sudo env BLOODK8S_WORKER_HOST=1 bash scripts/setup-worker-runtime.sh prepare && sudo systemd-run --unit=bloodk8s-worker-runtime-ci --property=Delegate=yes /bin/bash /opt/bloodk8s/current/scripts/setup-worker-runtime.sh foreground && sudo bash scripts/setup-worker-runtime.sh ready",timeout=420)
        require(b"2.4.2" in self.ssh("/usr/local/bin/containerd --version") and b"1.3.4" in self.ssh("/usr/local/bin/runc --version"),"guest runtime pin mismatch")
        # WireGuard private key is generated inside the real guest and never
        # leaves it. Only public material is returned to operator enrollment.
        self.ssh("sudo install -d -m 0700 /etc/bloodk8s && sudo sh -c 'umask 077; wg genkey >/etc/bloodk8s/wg.key'")
        self.public=self.ssh("sudo sh -c 'wg pubkey </etc/bloodk8s/wg.key'").decode().strip()
    def configure(self,pair,ca,port):
        for local,remote in ((pair[0],"client.crt"),(pair[1],"client.key"),(ca,"api-ca.pem")):
            self.upload(local,"/tmp/"+remote)
            self.ssh(f"sudo install -m 0600 /tmp/{remote} /etc/bloodk8s/{remote} && rm -f /tmp/{remote}")
        cfg=dict(endpoint=f"https://{COMMON}:{port}",nodeName=self.name,caFile="/etc/bloodk8s/api-ca.pem",certFile="/etc/bloodk8s/client.crt",keyFile="/etc/bloodk8s/client.key",maxPods=20)
        self.ssh("sudo sh -c 'umask 077; cat >/etc/bloodk8s/worker.json'",input=json.dumps(cfg).encode())
        # Restart survives a real control-plane lease transition. No manual
        # fake session, mesh ACK, Ready or Pod status is injected.
        self.ssh("sudo systemd-run --unit=bloodk8s-native-worker-ci --property=Restart=on-failure --property=RestartSec=2 --property=StartLimitIntervalSec=0 --property=TimeoutStopSec=60 --setenv=BLOODK8S_WORKER_WIREGUARD_KEY=/etc/bloodk8s/wg.key /bin/bash /opt/bloodk8s/current/scripts/run-worker.sh /etc/bloodk8s/worker.json --mesh --execute-assigned")
    def cri_json(self,args):
        return json.loads(self.ssh("sudo crictl --runtime-endpoint unix:///run/bloodk8s/containerd.sock "+args,timeout=12))
    def container_for(self,pod):
        rows=self.cri_json("ps -o json").get("containers",[])
        found=[c for c in rows if c.get("labels",{}).get("io.kubernetes.pod.uid")==pod["metadata"]["uid"] and c["metadata"]["name"]=="vm-web"]
        require(len(found)==1,"expected one real owned guest workload container")
        cid=found[0]["id"];require(self.cri_json("inspect "+cid)["status"]["state"]=="CONTAINER_RUNNING","guest container not actually Running")
        return cid
    def pod_request(self,cid,url):
        require(len(cid)==64 and all(c in "0123456789abcdef" for c in cid),"invalid CRI ID")
        require(url.startswith("http://") and all(c.isalnum() or c in ":./-" for c in url),"unsafe URL")
        # Same actual bounded noninteractive CRI ExecSync verified by the
        # ordinary worker gate. The streaming Exec endpoint is independent.
        return self.ssh(f"sudo crictl --runtime-endpoint unix:///run/bloodk8s/containerd.sock exec --sync --timeout 5 {cid} wget -T 4 -q -O - {url}",timeout=12)
    def stop(self):
        stop(self.process);self.process=None

def copy_guest_bundle(work):
    archive=work/"worker.tar.gz"
    # Exact tested build artifact; validate the two guest binaries after copy.
    files=["bin/bloodk8s-worker","bin/blood-cri","scripts","network"]
    sums="".join(hashlib.file_digest((ROOT/name).open("rb"),"sha256").hexdigest()+"  "+name+"\n" for name in files[:2])
    stage=work/"bundle";(stage/"bin").mkdir(parents=True)
    (stage/"bin/VM-SHA256SUMS").write_text(sums)
    run("tar","-czf",archive,"-C",ROOT,*files,"-C",stage,"bin/VM-SHA256SUMS")
    return archive

def main():
    require(os.geteuid()==0 and os.environ.get("BLOODK8S_MULTI_VM_DISPOSABLE")=="1","explicit disposable root CI only")
    require(not Path("/run/bloodk8s/containerd.sock").exists() and not Path("/run/bloodk8s/containerd.sock").is_symlink(),"refuse existing host dedicated runtime")
    os.umask(0o077)
    base=Path(os.environ.get("BLOODK8S_VM_TEST_TMPDIR",str(ROOT/".deps/multi-vm-tmp")));base.mkdir(mode=0o700,parents=True,exist_ok=True)
    evidence=Path(os.environ.get("BLOODK8S_VM_EVIDENCE",str(ROOT/"build/multi-vm-evidence")));evidence.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="blood-multi-vm-",dir=base) as temp:
        work=Path(temp);underlay=Underlay();guests=[];cluster=None;primary=standby=lb_proc=None
        try:
            image=work/"ubuntu.qcow2";containerd=work/"containerd.tar.gz";runc=work/"runc.amd64"
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                jobs=[pool.submit(download,u,h,p) for u,h,p in ((IMAGE_URL,IMAGE_SHA,image),(CONTAINERD_URL,CONTAINERD_SHA,containerd),(RUNC_URL,RUNC_SHA,runc))]
                for job in jobs:job.result()
            require(json_run("qemu-img","info","--output=json",image)["format"]=="qcow2","unexpected cloud image format")
            key=work/"ssh";run("ssh-keygen","-q","-t","ed25519","-N","","-f",key)
            artifact=copy_guest_bundle(work);underlay.start()
            for slot,tag in enumerate(("a","b"),1):
                guest=Guest(work/("guest-"+tag),tag,slot,image,key,work/("known-hosts-"+tag),artifact,containerd,runc);guests.append(guest);guest.start()
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                for f in [pool.submit(g.prepare) for g in guests]:f.result()
            boots={g.boot_id for g in guests}
            require(len(boots)==2 and Path("/proc/sys/kernel/random/boot_id").read_text().strip() not in boots,"workers do not have distinct kernel boots")
            # Actual three-member encrypted/authenticated etcd + two native HA replicas.
            control=work/"control";control.mkdir(mode=0o700)
            cluster=Cluster(control)
            for i in range(3):cluster.start(i)
            cluster.healthy([0,1,2]);rbac["gateway_client_certificate"](cluster)
            cluster.accounts=rbac["provision"](cluster,{"native-writer":PREFIX,"ha-primary":PREFIX,"ha-standby":PREFIX})
            ports=HA["E"]["free_ports"](4)
            primary=Instance(control/"primary",cluster,ports[:2],initialize=True,layout="records-v1",endpoint=cluster.endpoints[0],account="ha-primary")
            standby=Instance(control/"standby",cluster,ports[2:],initialize=False,layout="records-v1",endpoint=cluster.endpoints[0],account="ha-standby",keyring=(primary.state/"storage.keys").read_bytes(),auth_source=primary.state)
            # This manually dispatched qualification explicitly enables
            # protected health bootstrap and verified remote scheduling on
            # both actual HA replicas. Their normal defaults stay off.
            for instance in (primary,standby):
                instance.env["BLOODK8S_REMOTE_HEALTH_BOOTSTRAP"]="1"
                instance.env["BLOODK8S_REMOTE_SCHEDULING"]="1"
            ca=control/"node-ca";make_ca(ca)
            pairs={g.name:cert(ca,control,g.name,g.name) for g in guests}
            candidates=[]
            for tag,instance in (("a",primary),("b",standby)):
                cert_pair=LB["cert_server"](control,"candidate-"+tag,tag+".bloodk8s.internal",shared=COMMON)
                private(instance.state/"api.crt",cert_pair[0].read_bytes());private(instance.state/"api.key",cert_pair[1].read_bytes())
                instance.context=ssl.create_default_context(cafile=instance.state/"api.crt")
                run("python3",ROOT/"scripts/node-transport.py","--state-dir",instance.state,"--ca",ca.with_suffix(".crt"),env=instance.env)
                candidates.append(dict(name="candidate-"+tag,address=f"127.0.0.1:{instance.tls_port}",healthName=tag+".bloodk8s.internal",certificate=str(instance.state/"api.crt")))
            primary.start();await_leader(primary,200);first_owner=owner(cluster);require(first_owner is not None,"missing active etcd owner")
            standby.start();await_leader(standby,503)
            fallback=LB["cert_server"](control,"fallback",shared=COMMON)
            grant=control/"leader.grant";private(grant,run("bash",ROOT/"scripts/auth-readers.sh","read","ha-probe",env=primary.env))
            lb_port=16443;fallback_port=HA["E"]["free_ports"](1)[0]
            config=dict(bind=f"{API_IP}:{lb_port}",serverName=COMMON,fallbackPort=fallback_port,leaderGrantFile=str(grant),fallbackCert=str(fallback[0]),fallbackKey=str(fallback[1]),candidates=candidates)
            cfg=control/"lb.json";private(cfg,json.dumps(config).encode());out=control/"lb"
            run("python3",ROOT/"scripts/ha-lb-config.py","--config",cfg,"--output-dir",out)
            haproxy=ROOT/".deps/haproxy-3.2.31/haproxy"
            run(haproxy,"-c","-q","-f",out/"haproxy.cfg")
            with (control/"haproxy.log").open("wb") as log:lb_proc=subprocess.Popen([str(haproxy),"-db","-f",str(out/"haproxy.cfg")],stdout=log,stderr=log)
            kc=control/"kubeconfig"
            private(kc,json.dumps(dict(apiVersion="v1",kind="Config",clusters=[{"name":"vm","cluster":{"server":f"https://{API_IP}:{lb_port}","tls-server-name":COMMON,"certificate-authority":str(out/"client-ca.pem")}}],users=[{"name":"admin","user":{"token":primary.token}}],contexts=[{"name":"vm","context":{"cluster":"vm","user":"admin"}}],**{"current-context":"vm"})).encode())
            def kubectl(*args,timeout=60):return run("kubectl","--kubeconfig",kc,"--request-timeout=20s",*args,timeout=timeout)
            def kubejson(*args):return json.loads(kubectl(*args,"-o","json"))
            def actual_endpoint_rows():
                # Compare both Kubernetes-facing discovery resources with
                # exact actually Running Pod UIDs/IPs/node names.
                obj=kubejson("get","endpoints","vm-web")
                classic=[]
                for subset in obj.get("subsets",[]):
                    if not any(port.get("port")==8080 and port.get("protocol","TCP")=="TCP" for port in subset.get("ports",[])):return None
                    for address in subset.get("addresses",[]):
                        ref=address.get("targetRef",{})
                        if ref.get("kind")!="Pod" or ref.get("namespace")!="default":return None
                        classic.append((ref.get("uid"),address.get("ip"),address.get("nodeName")))
                sliced=[]
                for item in kubejson("get","endpointslices","-l","kubernetes.io/service-name=vm-web")["items"]:
                    if item.get("addressType")!="IPv4":return None
                    if item.get("endpoints") and not any(port.get("port")==8080 and port.get("protocol","TCP")=="TCP" for port in item.get("ports",[])):return None
                    for endpoint in item.get("endpoints",[]):
                        ref=endpoint.get("targetRef",{})
                        if ref.get("kind")!="Pod" or ref.get("namespace")!="default" or endpoint.get("conditions",{}).get("ready") is not True:return None
                        ips=endpoint.get("addresses",[])
                        if len(ips)!=1:return None
                        sliced.append((ref.get("uid"),ips[0],endpoint.get("nodeName")))
                return classic,sliced
            def endpoints_exact(pods):
                expected={(p["metadata"]["uid"],p["status"]["podIP"],p["spec"]["nodeName"]) for p in pods}
                rows=actual_endpoint_rows()
                return rows is not None and all(len(group)==len(expected) and set(group)==expected for group in rows)
            wait("active-only actual HA LB",lambda:kubejson("get","nodes")["items"]==[],seconds=90)
            for g in guests:
                body=dict(fingerprint=fingerprint(pairs[g.name]),transportIPv4=g.ip,transportPort=51820,transportPublicKey=g.public)
                # Enrollment uses the current active, not a fabricated Node.
                code,raw=primary.req("POST","/internal/v1/node-enrollments/"+g.name,body)
                require(code==201,"real VM worker enrollment rejected")
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                for f in [pool.submit(g.configure,pairs[g.name],out/"client-ca.pem",lb_port) for g in guests]:f.result()
            def ready_nodes():
                nodes=kubejson("get","nodes")["items"]
                ready={n["metadata"]["name"] for n in nodes if any(c["type"]=="Ready" and c["status"]=="True" for c in n["status"]["conditions"]) and n["spec"].get("unschedulable") is not True}
                return nodes if ready=={g.name for g in guests} else None
            nodes=wait("two actually Ready worker VMs",ready_nodes,seconds=300)
            require(len({n["spec"]["podCIDR"] for n in nodes})==2,"worker CIDRs not disjoint")
            manifest={"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"vm-web"},"spec":{"replicas":2,"selector":{"matchLabels":{"app":"vm-web"}},"template":{"metadata":{"labels":{"app":"vm-web"}},"spec":{"containers":[{"name":"vm-web","image":"docker.io/library/busybox@sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f","command":["sh","-c","mkdir -p /www; echo bloodk8s-vm-http >/www/index.html; exec httpd -f -p 8080 -h /www"],"ports":[{"name":"http","containerPort":8080}],"resources":{"requests":{"cpu":"100m","memory":"16Mi"}}}]}}}}
            run("kubectl","--kubeconfig",kc,"--request-timeout=20s","create","-f","-",input=json.dumps(manifest).encode(),timeout=60)
            kubectl("expose","deployment","vm-web","--port=80","--target-port=8080")
            def ready_pods():
                rows=kubejson("get","pods","-l","app=vm-web")["items"]
                good=[p for p in rows if p["status"].get("phase")=="Running" and any(c["type"]=="Ready" and c["status"]=="True" for c in p["status"].get("conditions",[]))]
                return good if len(rows)==len(good)==2 and {p["spec"]["nodeName"] for p in good}=={g.name for g in guests} else None
            pods=wait("two actual workloads scheduled on different VMs",ready_pods,seconds=300)
            by_node={p["spec"]["nodeName"]:p for p in pods}
            wait("actual Ready remote Kubernetes Endpoints and EndpointSlices",lambda:endpoints_exact(pods),seconds=90)
            vip=kubejson("get","service","vm-web")["spec"]["clusterIP"]
            require(vip.startswith("10.96."),"no real ClusterIP")
            for g,peer in ((guests[0],guests[1]),(guests[1],guests[0])):
                cid=g.container_for(by_node[g.name]);other=by_node[peer.name]["status"]["podIP"]
                wait("actual cross-VM Pod traffic "+g.name,lambda:b"bloodk8s-vm-http" in g.pod_request(cid,"http://"+other+":8080/"),seconds=60)
                wait("actual cross-VM Service traffic "+g.name,lambda:b"bloodk8s-vm-http" in g.pod_request(cid,"http://vm-web.default.svc.cluster.local/"),seconds=60)
            # Actual leader loss with stable LB endpoint, distinct candidate TLS,
            # durable same Node/Pod UIDs and reauthorization of real workers.
            primary.kill();await_leader(standby,200,deadline=90)
            require(owner(cluster)!=first_owner,"no actual new etcd writer")
            wait("actual worker capabilities after control-plane failover",ready_nodes,seconds=180)
            recovered=wait("actual workload recovery after control-plane failover",ready_pods,seconds=180)
            require({p["metadata"]["uid"] for p in recovered}=={p["metadata"]["uid"] for p in pods},"acknowledged Pod UID lost/rebound")
            wait("actual endpoint projection after control-plane failover",lambda:endpoints_exact(recovered),seconds=90)
            by_node={p["spec"]["nodeName"]:p for p in recovered}
            for g in guests:
                pod=next(p for p in recovered if p["spec"]["nodeName"]==g.name);cid=g.container_for(pod)
                wait("post-failover actual Service traffic "+g.name,lambda:b"bloodk8s-vm-http" in g.pod_request(cid,"http://vm-web.default.svc.cluster.local/"),seconds=90)
            # Actual VM power loss is stronger than a network partition, but
            # controller must not infer permission to rebind from heartbeat
            # expiry; the durable old Pod remains scoped to the failed node.
            failed,live=guests;old=by_node[failed.name];failed.process.kill();failed.process.wait(timeout=15);failed.process=None
            def failed_fenced():
                node=kubejson("get","node",failed.name)
                return node if not any(c["type"]=="Ready" and c["status"]=="True" for c in node["status"]["conditions"]) else None
            wait("failed VM no longer schedulable",failed_fenced,seconds=90)
            after=kubejson("get","pods","-l","app=vm-web")["items"]
            matching=[p for p in after if p["metadata"]["uid"]==old["metadata"]["uid"]]
            require(len(matching)==1 and matching[0]["spec"]["nodeName"]==failed.name,"old workload reassigned without explicit fencing")
            live_rows=live.cri_json("ps -a -o json").get("containers",[])
            require(not any(c.get("labels",{}).get("io.kubernetes.pod.uid")==old["metadata"]["uid"] for c in live_rows),"duplicate stale workload on surviving VM")
            def absent_failed():
                rows=actual_endpoint_rows()
                return rows is not None and all(all(uid!=old["metadata"]["uid"] and ip!=old["status"]["podIP"] for uid,ip,_ in group) for group in rows)
            wait("failed VM stale Endpoints/EndpointSlices removed",absent_failed,seconds=90)
            # Actual verified VM poweroff above is explicit operator fencing,
            # not merely heartbeat timeout. Revoke the retired worker's durable
            # certificate identity; controller waits out old ACK and advances
            # mesh generation without recycling the CIDR or rebinding its Pod.
            code,raw=standby.req("DELETE","/internal/v1/node-enrollments/"+failed.name)
            require(code==200,"operator-fenced worker enrollment revocation rejected")
            def surviving_ready():
                node=kubejson("get","node",live.name)
                return node if node["spec"].get("unschedulable") is not True and any(c["type"]=="Ready" and c["status"]=="True" for c in node["status"]["conditions"]) else None
            wait("surviving VM Ready after explicit peer retirement",surviving_ready,seconds=180)
            def surviving_pod():
                rows=kubejson("get","pods","-l","app=vm-web")["items"]
                result=[p for p in rows if p["spec"]["nodeName"]==live.name and p["status"].get("phase")=="Running" and any(c["type"]=="Ready" and c["status"]=="True" for c in p["status"].get("conditions",[]))]
                return result[0] if len(result)==1 else None
            restored=wait("real surviving workload after peer retirement",surviving_pod,seconds=180)
            cid=live.container_for(restored)
            wait("actual surviving Service and DNS after peer retirement",lambda:b"bloodk8s-vm-http" in live.pod_request(cid,"http://vm-web.default.svc.cluster.local/"),seconds=90)
            wait("exact surviving Endpoints and EndpointSlices after retirement",lambda:endpoints_exact([restored]),seconds=90)
            after=kubejson("get","pods","-l","app=vm-web")["items"]
            require(any(p["metadata"]["uid"]==old["metadata"]["uid"] and p["spec"]["nodeName"]==failed.name for p in after),"retired runtime ownership was unsafely reassigned")
            print(json.dumps({"status":"passed","actual_separate_linux_boots":2,"actual_ha_etcd_members":3,"actual_active_passive_api_replicas":2,"real_worker_VM_placement":True,"actual_cross_VM_pod_and_service_dns":True,"leader_failover_preserved_Pod_UIDs":True,"failed_worker_no_unsafe_reassignment":True,"actual_remote_Endpoint_and_EndpointSlice":True,"explicit_operator_fenced_peer_retirement_restored_survivor_service_dns":True,"physical_hosts_verified":False},sort_keys=True),flush=True)
        finally:
            for g in guests:
                try:
                    if g.process and g.process.poll() is None:
                        raw=g.ssh("sudo journalctl -u bloodk8s-native-worker-ci --no-pager -n 250",timeout=10)
                        (evidence/(g.name+"-worker.log")).write_bytes(raw)
                except Exception:pass
                g.stop()
                for file in ("serial.log","qemu.log"):
                    if (g.work/file).exists():shutil.copyfile(g.work/file,evidence/(g.name+"-"+file))
            stop(lb_proc)
            if primary:primary.stop()
            if standby:standby.stop()
            if cluster:cluster.cleanup()
            underlay.close()
            require(not Path("/run/bloodk8s/containerd.sock").exists() and not Path("/run/bloodk8s/containerd.sock").is_symlink(),"test touched host dedicated runtime")
if __name__=="__main__":main()
