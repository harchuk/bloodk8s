#!/usr/bin/env python3
"""Run unmodified kubectl clients against the real isolated native TLS API."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
PINNED = {version: checksum for checksum, version in (
    line.split() for line in (ROOT / ".github/actions/pinned-kubectl/checksums.txt").read_text().splitlines()
)}
# These are concrete known incompatibilities in the old JSON-only transport,
# not expected successes. Remove this allowance after protobuf create support
# is verified and use --require-full at the production release gate.
PROTOBUF_CREATE_GAPS = {
    "create namespace": ("namespaces", ""),
    "create configmap": ("configmaps", "cli-config"),
    "create deployment": ("deployments", "cli-deploy"),
    "create job": ("jobs", "cli-job"),
    "create cronjob": ("cronjobs", "cli-cron"),
}



def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def until(f, seconds=8):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            result = f()
            if result:
                return result
        except (AssertionError, ValueError, KeyError, subprocess.SubprocessError) as err:
            last = err
        time.sleep(.25)
    raise AssertionError(f"timed out after {seconds}s" + (f": {last}" if last else ""))


class Client:
    def __init__(self, version, path, work, output, env, strict):
        self.version, self.work, self.output, self.env = version, work, output, env.copy()
        self.strict = strict
        self.ns = "matrix-" + version.lstrip("v").replace(".", "-")
        self.cache = work / self.ns
        self.cache.mkdir()
        self.env["HOME"] = str(self.cache)
        self.base = [str(path), "--kubeconfig", str(work / "kubeconfig"), "--cache-dir", str(self.cache / "discovery"),
                     "--request-timeout=8s"]
        self.report = {"client": version, "sha256": digest(path), "checks": []}
        require(self.report["sha256"] == PINNED[version], "kubectl checksum differs from official pin")
        self.report["clientVersion"] = json.loads(self.call("version", "--client", "-o", "json"))["clientVersion"]
        require(self.report["clientVersion"]["gitVersion"] == version, "kubectl version mismatch")

    def call(self, *args, input=None):
        p = subprocess.run([*self.base, *args], input=input, text=True, capture_output=True,
                           env=self.env, timeout=14)
        if p.returncode:
            # No credentials are echoed; command output only references synthetic namespace/resources.
            raise RuntimeError(p.stderr.strip() or p.stdout.strip() or f"kubectl exit {p.returncode}")
        return p.stdout

    def obj(self, *args):
        return json.loads(self.call(*args, "-o", "json"))

    def check(self, label, f, category="manifest"):
        step = {"check": label, "category": category}
        started = time.monotonic()
        try:
            f()
            step["result"] = "pass"
        except (RuntimeError, AssertionError, ValueError, KeyError, subprocess.SubprocessError) as err:
            step["result"] = "fail"
            step["error"] = str(err)[-1200:]
            if (
                self.version != "v1.30.0" and label in PROTOBUF_CREATE_GAPS
                and "JSON, JSON merge patch and supported strategic merge patch only" in str(err)
            ):
                resource, name = PROTOBUF_CREATE_GAPS[label]
                args = ["get", resource, "--field-selector=metadata.name=" + (name or self.ns + "-cli")]
                if name:
                    args.extend(["-n", self.ns])
                try:
                    require(not self.obj(*args)["items"], "rejected request created an object")
                    step["known_gap"] = "typed-protobuf-create-explicitly-rejected"
                except (RuntimeError, AssertionError, ValueError, KeyError, subprocess.SubprocessError) as check_err:
                    step["error"] += "; no-mutation check failed: " + str(check_err)[-400:]
        step["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        self.report["checks"].append(step)
        print(self.version, category, label, step["result"], step.get("error", ""), flush=True)

    def apply(self, obj):
        return self.call("apply", "-f", "-", input=json.dumps(obj))

    def manifest(self, kind, name, spec=None, group="v1", **fields):
        obj = dict(apiVersion=group, kind=kind, metadata={"name":name,"namespace":self.ns}, **fields)
        if spec is not None:
            obj["spec"] = spec
        return obj

    def run(self):
        ns = self.ns
        podspec = {"containers":[{"name":"main","image":"nginx:1.28-alpine"}]}
        jobpod = {"restartPolicy":"Never","containers":[{"name":"probe","image":"busybox:1.36","command":["true"]}]}
        deployment = self.manifest("Deployment", "manifest-deploy", {
            "replicas":2,"selector":{"matchLabels":{"app":"manifest-deploy"}},
            "template":{"metadata":{"labels":{"app":"manifest-deploy"}},"spec":podspec}
        }, "apps/v1")
        configmap = self.manifest("ConfigMap", "manifest-config", data={"key":"first"})
        job = self.manifest("Job", "manifest-job", {"template":{"spec":jobpod}}, "batch/v1")
        cronjob = self.manifest("CronJob", "manifest-cron",
            {"schedule":"0 0 1 1 *", "suspend":True, "jobTemplate":{"spec":{"template":{"spec":jobpod}}}}, "batch/v1")
        service = self.manifest("Service","manifest-svc",{"selector":{"app":"manifest-deploy"},"ports":[{"port":80,"targetPort":80}]})
        def discovery():
            text = self.call("api-resources", "-o", "name").splitlines()
            require(set(["namespaces","nodes","pods","configmaps","services","deployments.apps","replicasets.apps",
                         "jobs.batch","cronjobs.batch"]) <= set(text), "missing expected legacy discovery resources")
            require(self.obj("get","nodes")["items"], "missing node")
            require(self.obj("get","namespaces")["items"], "missing namespace list")
        self.check("discovery+list", discovery)
        def explain():
            doc = json.loads(self.call("get","--raw","/openapi/v3"))
            require("apis/apps/v1" in doc["paths"] and "apis/batch/v1" in doc["paths"], "missing OpenAPI v3 groups")
            text = self.call("explain","deployment.spec.template.spec.containers","--output=plaintext")
            require("Container" in text and "image" in text, "unexpected v3 explain")
            require("schedule" in self.call("explain","cronjob.spec.schedule","--output=plaintext"),"missing CronJob explain")
        self.check("OpenAPI v3 explain", explain)
        self.check("create namespace", lambda: self.call("create","namespace",ns+"-cli"), "typed-cli")
        self.check("apply namespace", lambda: self.apply({"apiVersion":"v1","kind":"Namespace","metadata":{"name":ns}}))
        self.check("create configmap",lambda:self.call("create","configmap","cli-config","-n",ns,"--from-literal=key=cli"),"typed-cli")
        def config_apply():
            self.apply(configmap)
            orig = self.obj("get","configmap","manifest-config","-n",ns)
            configmap["data"]["key"] = "second"
            self.apply(configmap)
            new = self.obj("get","configmap","manifest-config","-n",ns)
            require(new["data"]["key"]=="second" and new["metadata"]["uid"]==orig["metadata"]["uid"],"apply did not preserve UID/update data")
        self.check("manifest ConfigMap create+reapply", config_apply)
        def config_ssa():
            obj=self.manifest("ConfigMap","ssa-config",data={"key":"first"})
            def server_apply(manager, force=False):
                args=["apply","--server-side","--field-manager="+manager,"-f","-"]
                if force: args.append("--force-conflicts")
                return self.call(*args,input=json.dumps(obj))
            def live():
                return self.obj("get","configmap","ssa-config","-n",ns,"--show-managed-fields")
            try:
                server_apply("matrix-one")
                before=live()
                server_apply("matrix-one")
                require(before==live(),"identical SSA mutated the resource")
                obj["data"]["key"]="second"
                try:
                    server_apply("matrix-two")
                except RuntimeError as err:
                    require("conflict" in str(err).lower(),str(err))
                else: raise AssertionError("conflicting SSA succeeded")
                require(before==live(),"conflicting SSA mutated the resource")
                server_apply("matrix-two",True)
                after=live()
                require(after["data"]["key"]=="second" and after["metadata"]["uid"]==before["metadata"]["uid"],"force failed to update live data")
                entries=after["metadata"]["managedFields"]
                require(len(entries)==1 and entries[0]["manager"]=="matrix-two" and entries[0]["operation"]=="Apply" and entries[0]["fieldsV1"]=={"f:data":{"f:key":{}}},"force ownership not transferred")
            finally:
                self.call("delete","configmap","ssa-config","-n",ns,"--ignore-not-found","--wait=false")
        self.check("ConfigMap SSA create/no-op/conflict/force",config_ssa)
        if self.strict:
            self.check("protobuf auth/strict admission/no mutation", self.protobuf_rejections, "wire")
        self.check("create deployment",lambda:self.call("create","deployment","cli-deploy","-n",ns,"--image=nginx:1.28-alpine","--replicas=1"),"typed-cli")
        def wait_pods(num):
            def actual():
                pods=self.obj("get","pods","-n",ns,"-l","app=manifest-deploy")["items"]
                return len(pods)==num and all(x["status"]["phase"]=="Pending" and x["metadata"]["ownerReferences"] for x in pods)
            until(actual, 15)
        def deploy_apply():
            self.apply(deployment)
            wait_pods(2)
            rs=self.obj("get","replicasets","-n",ns,"-l","app=manifest-deploy")["items"]
            require(len(rs)==1 and rs[0]["metadata"]["ownerReferences"],"missing ReplicaSet ownership")
        self.check("manifest Deployment apply+2 Pending Pods", deploy_apply)
        def scale():
            self.call("scale","deployment","manifest-deploy","-n",ns,"--replicas=3")
            wait_pods(3)
        self.check("scale deployment",scale,"typed-cli")
        def patch():
            self.call("patch","deployment","manifest-deploy","-n",ns,"--type=merge","-p",'{"spec":{"replicas":4}}')
            wait_pods(4)
        self.check("JSON merge patch+reconcile",patch)
        self.check("expose deployment",lambda:self.call("expose","deployment","manifest-deploy","-n",ns,"--name=cli-svc","--port=80"),"typed-cli")
        def service_apply():
            self.apply(service)
            require(self.obj("get","service","manifest-svc","-n",ns)["spec"]["clusterIP"].startswith("10.96."),"missing allocated ClusterIP")
        self.check("manifest Service apply+ClusterIP",service_apply)
        def service_ssa():
            obj=self.manifest("Service","ssa-svc",{
                "selector":{"app":"manifest-deploy","tier":"first"},
                "ports":[{"name":"http","port":80,"targetPort":8080},
                         {"name":"udp","port":80,"protocol":"UDP","targetPort":8081}]})
            def server_apply(manager,force=False):
                args=["apply","--server-side","--field-manager="+manager,"-f","-"]
                if force:args.append("--force-conflicts")
                return self.call(*args,input=json.dumps(obj))
            def live():
                return self.obj("get","service","ssa-svc","-n",ns,"--show-managed-fields")
            try:
                server_apply("matrix-one")
                before=live()
                vip=before["spec"]["clusterIP"]
                require(vip.startswith("10.96.") and before["spec"]["clusterIPs"]==[vip],"Service Apply did not allocate exact ClusterIP")
                server_apply("matrix-one")
                require(live()==before,"identical Service Apply mutated resource")
                obj["spec"]["selector"]={"app":"other"}
                try:server_apply("matrix-two")
                except RuntimeError as err:require("conflict" in str(err).lower(),str(err))
                else:raise AssertionError("conflicting Service selector Apply succeeded")
                require(live()==before,"conflicting Service Apply mutated resource or VIP")
                server_apply("matrix-two",True)
                after=live()
                require(after["spec"]["selector"]=={"app":"other"} and after["spec"]["clusterIP"]==vip and after["spec"]["clusterIPs"]==[vip] and after["metadata"]["uid"]==before["metadata"]["uid"],"atomic Service selector force changed immutable identity or merged keys")
                owners={entry["manager"]:entry["fieldsV1"] for entry in after["metadata"]["managedFields"] if entry["operation"]=="Apply"}
                require(set(owners)=={"matrix-one","matrix-two"},"unexpected Service field managers")
                require("f:selector" not in owners["matrix-one"]["f:spec"] and owners["matrix-two"]["f:spec"]["f:selector"]=={},"atomic selector ownership not transferred")
                keys={'k:{"port":80,"protocol":"TCP"}','k:{"port":80,"protocol":"UDP"}'}
                for fields in owners.values():
                    require(set(fields["f:spec"]["f:ports"])==keys,"Service associative port/protocol FieldsV1 keys differ")
                    require("clusterIP" not in json.dumps(fields),"allocated VIP incorrectly became Apply-owned")
            finally:
                self.call("delete","service","ssa-svc","-n",ns,"--ignore-not-found","--wait=false")
        self.check("Service SSA create/no-op/conflict/force+immutable VIP",service_ssa)
        self.check("create job",lambda:self.call("create","job","cli-job","-n",ns,"--image=busybox:1.36","--","true"),"typed-cli")
        def job_apply():
            self.apply(job)
            def observed():
                items=self.obj("get","pods","-n",ns)["items"]
                return any(x["status"]["phase"]=="Pending" and any(o["kind"]=="Job" and o["name"]=="manifest-job" for o in x["metadata"].get("ownerReferences",[])) for x in items)
            until(observed,15)
            require(self.obj("get","job","manifest-job","-n",ns)["status"].get("succeeded",0)==0,"synthetic job completion")
        self.check("manifest Job apply+Pending owner",job_apply)
        self.check("create cronjob",lambda:self.call("create","cronjob","cli-cron","-n",ns,"--image=busybox:1.36","--schedule=0 0 1 1 *","--","true"),"typed-cli")
        def cron_apply():
            self.apply(cronjob)
            j=self.obj("get","cronjob","manifest-cron","-n",ns)
            require(j["spec"]["suspend"] is True and j["spec"]["schedule"]=="0 0 1 1 *","CronJob manifest mismatch")
        self.check("manifest CronJob apply+suspend",cron_apply)
        self.check("watch ConfigMap", self.watch)
        def delete():
            self.call("delete","-n",ns,"configmap","manifest-config","--wait=false")
            require(not self.obj("get","configmaps","-n",ns,"--field-selector=metadata.name=manifest-config")["items"],"deleted ConfigMap still present")
            self.call("delete","-n",ns,"deployment","manifest-deploy","--wait=false")
            until(lambda:not self.obj("get","pods","-n",ns,"-l","app=manifest-deploy")["items"],15)
        self.check("delete ConfigMap+Deployment cascade", delete)
        # Unsupported features must not silently succeed, but don't exercise a live runtime.
        def unsupported_job_ssa():
            obj=self.manifest("Job","ssa-unsupported",{"template":{"spec":jobpod}},"batch/v1")
            self.must_reject_ssa(obj)
            require(not self.obj("get","jobs","-n",ns,"--field-selector=metadata.name=ssa-unsupported")["items"],"unsupported Job Apply created a resource")
        self.check("Job server-side Apply explicitly refused without mutation",unsupported_job_ssa,"unsupported")
        failures = [c for c in self.report["checks"] if c["result"] == "fail"]
        self.report["compatibility"] = (
            "blocked" if any("known_gap" not in c for c in failures)
            else "partial" if failures else "full-tested-profile"
        )
        self.report["passed"] = len(self.report["checks"]) - len(failures)
        self.report["blocked"] = len(failures)
        self.output.write_text(json.dumps(self.report, indent=2) + "\n")
        return self.report

    def protobuf_rejections(self):
        # Synthetic wire bytes following official runtime.Unknown and
        # ConfigMap descriptors. Verify the actual TLS/Blood endpoint,
        # including native strict admission, not merely a proxy unit test.
        def varint(n):
            out = bytearray()
            while n > 127:
                out.append((n & 127) | 128)
                n >>= 7
            out.append(n)
            return bytes(out)
        def f(n, data):
            return varint(n*8+2) + varint(len(data)) + data
        def wire(raw):
            return b"k8s\x00" + f(1, f(1,b"v1") + f(2,b"ConfigMap")) + f(2,raw)
        metadata = f(1,b"wire-reject")
        raw = f(1,metadata)
        unknown = f(1,metadata+varint(999*8)+varint(1))
        # Known Kubernetes BinaryData field is intentionally unsupported
        # by native ConfigMap admission; translating it must not strip it.
        unsupported = raw + f(3,f(1,b"raw")+f(2,b"data"))
        header = self.work / (self.ns+"-auth-header")
        token = subprocess.check_output(["bash",str(ROOT/"scripts/auth-token.sh"),"read"],env=self.env,text=True).strip()
        header.write_text("Authorization: Bearer "+token+"\n")
        endpoint = "https://127.0.0.1:6443/api/v1/namespaces/"+self.ns+"/configmaps"
        for body, authorized, code in [(wire(raw),False,401),(wire(unknown),True,400),(wire(unsupported),True,422)]:
            args=["curl","--cacert",str(self.work/"api.crt"),"-sS","--max-time","5","-o","/dev/null","-w","%{http_code}","-H","Content-Type: application/vnd.kubernetes.protobuf","--data-binary","@-"]
            if authorized:
                args.extend(["--header","@"+str(header)])
            observed=subprocess.check_output([*args,endpoint],input=body).decode()
            require(observed==str(code),f"expected HTTP {code}, got {observed}")
        header.unlink()
        require(not self.obj("get","configmaps","-n",self.ns,"--field-selector=metadata.name=wire-reject")["items"],
                "rejected protobuf request created an object")

    def must_reject_ssa(self, obj):
        try:
            self.call("apply","--server-side","-f","-",input=json.dumps(obj))
        except RuntimeError as err:
            require(any(x in str(err).lower() for x in ("unsupported","media type","server-side apply")),str(err))
            return
        raise AssertionError("server-side apply unexpectedly accepted")

    def watch(self):
        ns=self.ns
        obj=self.manifest("ConfigMap","watch-probe",data={"key":"initial"})
        self.apply(obj)
        path=self.work/(ns+"-watch.json")
        errpath=self.work/(ns+"-watch.stderr")
        with path.open("w") as stream, errpath.open("w") as stderr:
            process=subprocess.Popen([*self.base,"get","configmap","watch-probe","-n",ns,
                "--watch","--output-watch-events","-o","json"], text=True, stdout=stream, stderr=stderr, env=self.env)
            try:
                until(lambda:"watch-probe" in path.read_text(),5)
                self.call("patch","configmap","watch-probe","-n",ns,"--type=merge","-p",'{"data":{"key":"updated"}}')
                self.call("delete","configmap","watch-probe","-n",ns,"--wait=false")
                def events():
                    raw=path.read_text(); dec=json.JSONDecoder(); out=[]
                    while raw.strip():
                        raw=raw.lstrip()
                        try:
                            item,end=dec.raw_decode(raw)
                        except json.JSONDecodeError:
                            break
                        raw=raw[end:]
                        out.append(item)
                    m=[e for e in out if e.get("type")=="MODIFIED" and e.get("object",{}).get("data",{}).get("key")=="updated"]
                    d=[e for e in out if e.get("type")=="DELETED" and e.get("object",{}).get("metadata",{}).get("name")=="watch-probe"]
                    return bool(m and d and m[0]["object"]["metadata"]["uid"]==d[0]["object"]["metadata"]["uid"])
                until(events,6)
            finally:
                process.terminate()
                try: process.wait(timeout=3)
                except subprocess.TimeoutExpired: process.kill(); process.wait()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--client",action="append",required=True,help="VERSION=/absolute/path/to/kubectl")
    p.add_argument("--output-dir",required=True,type=Path)
    p.add_argument("--require-full",action="store_true",
                   help="Fail on any incompatible command including known typed protobuf gaps")
    args=p.parse_args()
    output=args.output_dir.resolve()
    output.mkdir(parents=True,mode=0o700,exist_ok=False)
    if Path("/run/bloodk8s/containerd.sock").exists() or Path("/run/bloodk8s/containerd.sock").is_symlink():
        raise RuntimeError("Refusing API-only matrix with real runtime present")
    for port in (8080,6443):
        with socket.socket() as s:
            s.settimeout(.5)
            require(s.connect_ex(("127.0.0.1",port))!=0, f"port {port} busy")
    binaries={name:ROOT/"bin"/name for name in ("bloodk8s","blood-tls","blood-cri")}
    for path in binaries.values(): require(os.access(path,os.X_OK),f"Missing executable {path.name}")
    report={"source_commit": os.environ.get("GITHUB_SHA"), "timestamp_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(), "scope":"native TLS API only; real runtime intentionally absent",
            "binary_sha256":{n:digest(p) for n,p in binaries.items()}, "clients":[]}
    with tempfile.TemporaryDirectory(prefix="bloodk8s-kubectl-matrix-") as tmp:
        work=Path(tmp)
        state=work
        (work/"bin").mkdir()
        env=dict(os.environ,BLOODK8S_STATE_DIR=str(state),KUBECONFIG=str(work/"kubeconfig"),
                 PATH=str(work/"bin")+":"+os.environ["PATH"],BLOODK8S_TEST_CRI_BIN=str(binaries["blood-cri"]),
                 BLOODK8S_TEST_CRI_SOCKET="unix://"+str(work/"missing-cri.sock"))
        for k in ("BLOODK8S_CRI_ENDPOINT","BLOODK8S_NETWORK_SYNC"): env.pop(k,None)
        wrapper=work/"bin"/"blood-cri"
        wrapper.write_text('#!/usr/bin/env bash\nexec "$BLOODK8S_TEST_CRI_BIN" --endpoint "$BLOODK8S_TEST_CRI_SOCKET" "$@"\n')
        wrapper.chmod(0o700)
        with (work/"kubeconfig").open("x") as f:
            subprocess.run(["bash",str(ROOT/"scripts/kubeconfig.sh")],env=env,stdout=f,check=True)
        (work/"kubeconfig").chmod(0o600)
        with (work/"server.log").open("w") as log:
            server=subprocess.Popen(["bash",str(ROOT/"scripts/serve-api.sh"),str(binaries["bloodk8s"]),str(binaries["blood-tls"])],
                                    cwd=state,env=env,stdout=log,stderr=subprocess.STDOUT)
            try:
                def ready():
                    require(server.poll() is None,"API supervisor exited")
                    return subprocess.run(["curl","--cacert",str(work/"api.crt"),"-fsS","--max-time","1","https://127.0.0.1:6443/healthz"],
                                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
                until(ready,12)
                for entry in args.client:
                    version,path=entry.split("=",1)
                    client=Client(version,Path(path).resolve(),work,output/(version+".json"),env,args.require_full)
                    report["clients"].append(client.run())
            finally:
                server.terminate()
                try: server.wait(timeout=8)
                except subprocess.TimeoutExpired: server.kill(); server.wait()
    failures = [c for r in report["clients"] for c in r["checks"] if c["result"] == "fail"]
    print("Matrix profiles:", ", ".join(r["client"] + "=" + r["compatibility"] for r in report["clients"]))
    if failures:
        print(f"Blocked checks: {len(failures)}; this is NOT full compatibility")
    report["strict"] = args.require_full
    report["gate_result"] = "fail" if any("known_gap" not in c for c in failures) or (
        args.require_full and failures
    ) else "partial-known-gaps" if failures else "pass"
    (output/"matrix.json").write_text(json.dumps(report,indent=2)+"\n")
    return int(report["gate_result"] == "fail")


if __name__=="__main__":
    os.umask(0o077)
    raise SystemExit(main())
