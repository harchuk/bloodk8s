#!/usr/bin/env python3
"""Real native worker + native mTLS server. Missing CRI or actual disposable CRI.
Reports never materialize synthetic Kubernetes Nodes.
"""
from pathlib import Path
import importlib.util
import http.client, json, os, secrets, socket, ssl, subprocess, tempfile, time
ROOT=Path(__file__).resolve().parents[1]
SERVER=Path(os.environ.get("BLOODK8S_WORKER_TEST_SERVER_ROOT",str(ROOT))).resolve()
PORT=int(os.environ.get("BLOODK8S_WORKER_TEST_API_PORT","6443"))
BACKEND=int(os.environ.get("BLOODK8S_WORKER_TEST_BACKEND_PORT","8080"))
REAL=os.environ.get("BLOODK8S_WORKER_REAL_RUNTIME")=="1"
spec=importlib.util.spec_from_file_location("identity_fixture",SERVER/"tests/node-identity-live.py")
identity=importlib.util.module_from_spec(spec);spec.loader.exec_module(identity)

def main():
    os.umask(0o077)
    if REAL:
        assert os.geteuid()==0 and os.environ.get("BLOODK8S_E2E_DISPOSABLE")=="1"
        assert Path("/run/bloodk8s/containerd.sock").is_socket(), "real dedicated CRI unavailable"
    for port in (PORT,BACKEND):
        with socket.socket() as s:
            s.settimeout(.2)
            assert s.connect_ex(("127.0.0.1",port))!=0,"test ports occupied"
    with tempfile.TemporaryDirectory(prefix="worker-heartbeat-") as temp:
        work=Path(temp);state=work/"api";state.mkdir(mode=0o700)
        isolated_bin=work/"bin";isolated_bin.mkdir()
        native=SERVER/"bin/bloodk8s";proxy=SERVER/"bin/blood-tls";cri=SERVER/"bin/blood-cri"
        worker=ROOT/"bin/bloodk8s-worker"
        assert all(p.is_file() for p in (native,proxy,cri,worker))
        if REAL:
            cli=isolated_bin/"blood-cri"
            cli.symlink_to(cri)
        else:
            cli=isolated_bin/"blood-cri"
            cli.write_text(f'#!/bin/sh\nexec "{cri}" --endpoint "unix://{work}/missing.sock" "$@"\n')
            cli.chmod(0o700)
        env=dict(os.environ,BLOODK8S_STATE_DIR=str(state),PATH=f'{isolated_bin}:{os.environ["PATH"]}')
        for key in ("BLOODK8S_NETWORK_SYNC","BLOODK8S_CRI_ENDPOINT","BLOODK8S_RUNTIME_GUARD","BLOODK8S_HA_CONTROL_PLANE"):
            env.pop(key,None)
        run=identity.run
        run('bash',SERVER/'scripts/api-tls.sh',env=env)
        ca=work/"node-ca";identity.make_ca(ca)
        a=identity.cert(ca,work,"worker-a","worker-a")
        b=identity.cert(ca,work,"worker-b","worker-b")
        run('python3',SERVER/'scripts/node-transport.py','--state-dir',state,'--ca',ca.with_suffix('.crt'),env=env)
        admin=(state/'auth.token').read_text().strip()
        context=ssl.create_default_context(cafile=str(state/'api.crt'))
        contexts={None:context}
        for label,pair in [('a',a),('b',b)]:
            ctx=ssl.create_default_context(cafile=str(state/'api.crt'))
            ctx.load_cert_chain(str(pair[0]),str(pair[1]));contexts[label]=ctx
        def request(method,path,body=None,who=None,admin_auth=False):
            headers={"Content-Type":"application/json"} if body is not None else {}
            if admin_auth:headers["Authorization"]="Bearer "+admin
            conn=http.client.HTTPSConnection("127.0.0.1",PORT,context=contexts[who],timeout=5)
            try:
                conn.request(method,path,None if body is None else json.dumps(body,separators=(",",":")),headers=headers)
                reply=conn.getresponse();data=reply.read()
                return reply.status,json.loads(data) if data.startswith(b"{") else data
            finally:conn.close()
        def want(code,*args,**kwargs):
            got,body=request(*args,**kwargs)
            assert got==code,(args[0],args[1],got,code)
            return body
        def start():
            out=open(work/"server.log","ab")
            p=subprocess.Popen(['flock','-n','-F',str(state/'cluster.lock'),'bash',str(SERVER/'scripts/serve-api.sh'),str(native),str(proxy)],cwd=state,env=env,stdout=out,stderr=out)
            out.close()
            for _ in range(150):
                if p.poll() is not None:raise AssertionError("native worker fixture server exited")
                try:
                    if request("GET","/healthz")[0]==200:return p
                except (OSError,http.client.HTTPException):pass
                time.sleep(.1)
            p.terminate();p.wait(timeout=20);raise AssertionError("health timeout")
        def stop(p):p.terminate();p.wait(timeout=30)
        def config(name,pair):
            p=work/f"{name}.json"
            p.write_text(json.dumps({"endpoint":f"https://127.0.0.1:{PORT}","nodeName":name,"caFile":str(state/"api.crt"),"certFile":str(pair[0]),"keyFile":str(pair[1]),"maxPods":123}))
            p.chmod(0o600);return p
        def workdir(name):
            p=work/name;p.mkdir(mode=0o700);return p
        def run_worker(cfg,directory,success=True,replace=False):
            args=["flock","-n","-F",str(directory/"worker.lock"),str(worker),str(cfg),"--once"]
            if replace:args.append("--replace-session")
            worker_env=dict(env,BLOODK8S_WORKER_TRANSPORT=str(ROOT/"scripts/worker-transport.py"))
            result=subprocess.run(args,cwd=directory,env=worker_env,capture_output=True,timeout=50)
            assert (result.returncode==0)==success,(result.returncode,result.stderr.decode(errors="replace")[:2000])
            if success:
                assert b"Worker heartbeat acknowledged" in result.stderr
                f=directory/"worker-session.json"
                assert f.stat().st_mode&0o777==0o600
                return json.loads(f.read_text())
        def session(name,who):
            return want(200,"GET",f"/internal/v1/nodes/{name}/session",who=who)
        def observed(name):
            envelope=json.loads((state/"cluster.json").read_text())
            data=json.loads(envelope["payload"]) if "payload" in envelope else envelope
            return next(r["value"]["status"]["observed"] for r in data["records"] if r["kind"]=="nodeagents" and r["name"]==name)
        p=start()
        try:
            enroll_a=want(201,"POST","/internal/v1/node-enrollments/worker-a",{"fingerprint":identity.fingerprint(a)},admin_auth=True)
            enroll_b=want(201,"POST","/internal/v1/node-enrollments/worker-b",{"fingerprint":identity.fingerprint(b)},admin_auth=True)
            cfg=config("worker-a",a);wd=workdir("worker-a-state")
            first=run_worker(cfg,wd)
            actual=session("worker-a","a")
            assert first["epoch"]==actual["epoch"] and first["seq"]==actual["sequence"]==1
            obs=observed("worker-a")
            cpus=sum(1 for line in Path("/proc/cpuinfo").read_text().splitlines() if ":" in line and line.split(":",1)[0].strip()=="processor")
            memory=int(next(line.split()[1] for line in Path("/proc/meminfo").read_text().splitlines() if line.startswith("MemTotal:")))*1024
            assert obs["cpuMilli"]==cpus*1000 and obs["memoryBytes"]==memory and obs["pods"]==123
            if REAL:
                current=json.loads(run(cri,"--endpoint","unix:///run/bloodk8s/containerd.sock","status",stdin=b"{}",env=env))
                conditions={x["type"]:x["status"] for x in current["status"]["conditions"]}
                assert conditions["RuntimeReady"] and conditions["NetworkReady"]
                assert obs["runtimeReady"] and obs["networkReady"]
            else:
                assert obs["runtimeReady"] is False and obs["networkReady"] is False
            # Real accepted heartbeat where the worker never received its ACK.
            payload={"epoch":first["epoch"],"sequence":2,"observed":obs}
            want(200,"POST","/internal/v1/nodes/worker-a/heartbeat",payload,who="a")
            stop(p);p=start()
            second=run_worker(cfg,wd)
            assert second["epoch"]==first["epoch"] and second["seq"]==3 and session("worker-a","a")["sequence"]==3
            # Existing identity without durable state is not silently taken over.
            other=workdir("duplicate-worker-state");run_worker(cfg,other,success=False)
            assert session("worker-a","a")["epoch"]==first["epoch"]
            # Exact pending registration recovery after server accepted, before
            # local state was rewritten. No fabricated observation is sent.
            cfg_b=config("worker-b",b);wd_b=workdir("worker-b-state")
            nonce=secrets.token_hex(32);gen=enroll_b["spec"]["generation"];uid=enroll_b["metadata"]["uid"]
            registered=want(200,"POST","/internal/v1/nodes/worker-b/register",{"previousEpoch":"","nonce":nonce,"enrollmentGeneration":gen},who="b")
            (wd_b/"worker-session.json").write_text(json.dumps({"node":"worker-b","uid":uid,"generation":gen,"epoch":"","seq":0,"nonce":nonce,"previous":""}))
            (wd_b/"worker-session.json").chmod(0o600)
            recovered=run_worker(cfg_b,wd_b)
            assert recovered["epoch"]==registered["epoch"] and recovered["seq"]==1
            # Explicit replacement fences prior local state and old epoch.
            replacement=run_worker(cfg,other,replace=True)
            assert replacement["epoch"]!=first["epoch"] and replacement["seq"]==1
            run_worker(cfg,wd,success=False)
            want(200,"DELETE","/internal/v1/node-enrollments/worker-a",admin_auth=True)
            run_worker(cfg,other,success=False)
            nodes=want(200,"GET","/api/v1/nodes",admin_auth=True)
            assert all(x["metadata"]["name"] not in ("worker-a","worker-b") for x in nodes["items"])
        finally:stop(p)
    print("PASS: real native worker mTLS registration, actual "+("containerd runtime/network" if REAL else "missing CRI rejection")+" and host capacity, exact persisted heartbeat recovery, registration retry, explicit replacement fencing and no synthesized Nodes")

if __name__=="__main__":main()
