#!/usr/bin/env python3
"""Actual native worker mTLS expiration, certificate rotation and bridge file fencing.

Uses a disposable dedicated CA, real TLS proxy/native API and native worker
heartbeat with absent dedicated CRI. No synthesized runtime/Ready claim.
"""
from pathlib import Path
from datetime import datetime,timedelta,timezone
import hashlib,hmac,http.client,json,os,runpy,socket,ssl,subprocess,tempfile,time

ROOT=Path(__file__).resolve().parents[1]
SERVER=Path(os.environ.get("BLOODK8S_WORKER_TEST_SERVER_ROOT",str(ROOT))).resolve()
PORT=int(os.environ.get("BLOODK8S_WORKER_TEST_API_PORT","6443"))
BACKEND=int(os.environ.get("BLOODK8S_WORKER_TEST_BACKEND_PORT","8080"))
H=runpy.run_path(str(ROOT/"tests/node-identity-live.py"))
run,cert,make_ca,fingerprint=H["run"],H["cert"],H["make_ca"],H["fingerprint"]
EP="/internal/v1/node-enrollments/worker-a"
AP="/internal/v1/nodes/worker-a"


def private(path,raw):
    path.write_bytes(raw);path.chmod(0o600)


def short_cert(ca,work):
    key,csr,crt,conf=(work/f"short.{x}" for x in ("key","csr","crt","conf"))
    run("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN=worker-a-expiring","-keyout",key,"-out",csr)
    db=work/"ca-index";serial=work/"ca-serial";issued=work/"issued";issued.mkdir(mode=0o700)
    private(db,b"");private(serial,b"01\n")
    private(conf,("""[ca]
default_ca=local
[local]
database=%s
new_certs_dir=%s
certificate=%s
private_key=%s
serial=%s
default_md=sha256
policy=policy
unique_subject=no
[policy]
commonName=supplied
[client]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=URI:spiffe://bloodk8s/node/worker-a
"""%(db,issued,ca.with_suffix(".crt"),ca.with_suffix(".key"),serial)).encode())
    now=datetime.now(timezone.utc).replace(microsecond=0)
    expiry=now+timedelta(seconds=15)
    run("openssl","ca","-batch","-config",conf,"-extensions","client","-notext","-startdate",
        (now-timedelta(seconds=10)).strftime("%Y%m%d%H%M%SZ"),"-enddate",expiry.strftime("%Y%m%d%H%M%SZ"),"-in",csr,"-out",crt)
    key.chmod(0o600)
    return (crt,key),expiry.timestamp()


def main():
    os.umask(0o077)
    assert 1024<=PORT<=65535 and 1024<=BACKEND<=65535 and PORT!=BACKEND
    runtime=Path("/run/bloodk8s/containerd.sock")
    assert not runtime.exists() and not runtime.is_symlink(),"refuse pre-existing runtime"
    for port in (PORT,BACKEND):
        with socket.socket() as s:
            s.settimeout(.2);assert s.connect_ex(("127.0.0.1",port))!=0,"worker credential fixture ports occupied"
    with tempfile.TemporaryDirectory(prefix="worker-credential-live-") as temp:
        work=Path(temp);state=work/"control";state.mkdir(mode=0o700);wd=work/"worker";wd.mkdir(mode=0o700)
        missing=work/"bin";missing.mkdir(mode=0o700)
        native=SERVER/"bin/bloodk8s";proxy=SERVER/"bin/blood-tls";worker=SERVER/"bin/bloodk8s-worker";cri=SERVER/"bin/blood-cri"
        assert all(f.is_file() for f in (native,proxy,worker,cri))
        helper=missing/"blood-cri";private(helper,f'#!/bin/sh\nexec "{cri}" --endpoint "unix://{work}/missing.sock" "$@"\n'.encode());helper.chmod(0o700)
        env=dict(os.environ,BLOODK8S_STATE_DIR=str(state),PATH=str(missing)+":"+os.environ["PATH"])
        for k in ("BLOODK8S_NETWORK_SYNC","BLOODK8S_CRI_ENDPOINT","BLOODK8S_RUNTIME_GUARD","BLOODK8S_HA_CONTROL_PLANE"):
            env.pop(k,None)
        run("bash",SERVER/"scripts/api-tls.sh",env=env)
        ca=work/"node-ca";make_ca(ca)
        pairs={"second":cert(ca,work,"worker-a-second","worker-a"),"third":cert(ca,work,"worker-a-third","worker-a")}
        run("python3",SERVER/"scripts/node-transport.py","--state-dir",state,"--ca",ca.with_suffix(".crt"),env=env)
        admin=(state/"auth.token").read_text().strip()
        def context(pair=None):
            ctx=ssl.create_default_context(cafile=str(state/"api.crt"));ctx.minimum_version=ssl.TLSVersion.TLSv1_3
            if pair:ctx.load_cert_chain(str(pair[0]),str(pair[1]))
            return ctx
        admin_ctx=context()
        def getconn(pair=None,direct=False):
            return http.client.HTTPConnection("127.0.0.1",BACKEND,timeout=10) if direct else http.client.HTTPSConnection("127.0.0.1",PORT,context=context(pair) if pair else admin_ctx,timeout=10)
        def send(conn,method,path,obj=None,auth=False,extra=None):
            headers={"Content-Type":"application/json"} if obj is not None else {}
            if auth:headers["Authorization"]="Bearer "+admin
            headers.update(extra or {})
            conn.request(method,path,json.dumps(obj,separators=(",",":")) if obj is not None else None,headers)
            r=conn.getresponse();data=r.read(1024*1024+1);assert len(data)<=1024*1024
            return r.status,json.loads(data) if data.startswith(b"{") else data
        def req(method,path,obj=None,pair=None,auth=False,direct=False,extra=None):
            conn=getconn(pair,direct)
            try:return send(conn,method,path,obj,auth,extra)
            finally:conn.close()
        def must(code,*args,**kw):
            got,value=req(*args,**kw);assert got==code,(args[0],args[1],got,code)
            return value
        def grant(label,code):
            return must(code,"POST",EP,{"fingerprint":fingerprint(pairs[label])},auth=True)
        def cfg(label):
            path=work/"worker.json";pair=pairs[label]
            private(path,json.dumps({"endpoint":f"https://127.0.0.1:{PORT}","nodeName":"worker-a",
                          "caFile":str(state/"api.crt"),"certFile":str(pair[0]),"keyFile":str(pair[1]),"maxPods":10}).encode())
            return path
        def run_worker(config,success=True,replace=False):
            args=["flock","-n","-F",str(wd/"worker.lock"),str(worker),str(config),"--once"]
            if replace:args.append("--replace-session")
            result=subprocess.run(args,cwd=wd,env=dict(env,BLOODK8S_WORKER_TRANSPORT=str(SERVER/"scripts/worker-transport.py")),capture_output=True,timeout=40)
            assert (result.returncode==0)==success,"unexpected native worker outcome"
            assert admin.encode() not in result.stdout+result.stderr
            if success:
                assert b"Worker heartbeat acknowledged" in result.stderr
                f=wd/"worker-session.json";assert f.stat().st_mode&0o777==0o600
                return json.loads(f.read_bytes())
        def session(pair):return must(200,"GET",AP+"/session",pair=pair)
        def start():
            log=(work/"server.log").open("ab")
            p=subprocess.Popen(["flock","-n","-F",str(state/"cluster.lock"),"bash",str(SERVER/"scripts/serve-api.sh"),str(native),str(proxy)],cwd=state,env=env,stdout=log,stderr=log,start_new_session=True);log.close()
            until=time.monotonic()+30
            while time.monotonic()<until:
                assert p.poll() is None,"native API/TLS exited"
                try:
                    if req("GET","/healthz")[0]==200:return p
                except (OSError,http.client.HTTPException):pass
                time.sleep(.1)
            p.terminate();p.wait(timeout=25);raise AssertionError("native TLS startup unavailable")
        p=start();oldconn=secondconn=None
        try:
            pairs["short"],expiry=short_cert(ca,work)
            original=grant("short",201);uid=original["metadata"]["uid"]
            assert original["spec"]["generation"]==1
            config=cfg("short")
            first=run_worker(config);assert first["seq"]==1 and first["generation"]==1 and first["uid"]==uid
            oldconn=getconn(pairs["short"])
            first_status,first_session=send(oldconn,"GET",AP+"/session")
            assert first_status==200 and first_session["epoch"]==first["epoch"] and oldconn.sock is not None
            old_socket=oldconn.sock
            # Real certificate expiry, no clock manipulation and no TLS
            # renegotiation. Existing TCP/TLS connection remains the same.
            delay=expiry-time.time()+.2
            assert delay>0,"short credential expired before the first genuine worker heartbeat"
            time.sleep(delay)
            assert oldconn.sock is old_socket
            status,_=send(oldconn,"GET",AP+"/session")
            # Gateway deliberately closes a denied connection; the request
            # was sent on the existing socket (never a new handshake).
            assert status==403 and (oldconn.sock is None or oldconn.sock is old_socket),"expired cert on existing TLS connection was not denied"
            oldconn.close();oldconn=None
            try:req("GET",AP+"/session",pair=pairs["short"])
            except (ssl.SSLError,http.client.HTTPException,ConnectionError):pass
            else:raise AssertionError("expired cert reconnected")
            first_file=(wd/"worker-session.json").read_bytes()
            run_worker(config,success=False)
            assert (wd/"worker-session.json").read_bytes()==first_file,"expired credential advanced local worker state"
            second_grant=grant("second",200);assert second_grant["metadata"]["uid"]==uid and second_grant["spec"]["generation"]==2
            assert session(pairs["second"])["epoch"]==""
            config=cfg("second")
            # Valid replacement cert alone does not silently reuse old worker
            # state/epoch. Explicit fenced replacement is required.
            run_worker(config,success=False)
            assert (wd/"worker-session.json").read_bytes()==first_file
            second=run_worker(config,replace=True)
            assert second["seq"]==1 and second["generation"]==2 and second["uid"]==uid and second["epoch"]!=first["epoch"]
            secondconn=getconn(pairs["second"]);assert send(secondconn,"GET",AP+"/session")[0]==200
            old_socket=secondconn.sock;assert old_socket is not None
            third_grant=grant("third",200);assert third_grant["metadata"]["uid"]==uid and third_grant["spec"]["generation"]==3
            # Still-unexpired prior cert is immediately fenced even on the
            # original established TLS connection, not only new handshake.
            assert secondconn.sock is old_socket
            assert send(secondconn,"GET",AP+"/session")[0] in (401,403) and (secondconn.sock is None or secondconn.sock is old_socket)
            secondconn.close();secondconn=None
            assert req("GET",AP+"/session",pair=pairs["second"])[0] in (401,403)
            second_file=(wd/"worker-session.json").read_bytes()
            run_worker(config,success=False);assert (wd/"worker-session.json").read_bytes()==second_file
            config=cfg("third");run_worker(config,success=False)
            third=run_worker(config,replace=True)
            assert third["seq"]==1 and third["generation"]==3 and third["uid"]==uid and len({first["epoch"],second["epoch"],third["epoch"]})==3
            # Actual native HMAC endpoint rejects unsafe credential file even
            # with a valid disposable proof. No production bridge key read.
            bridge=state/"node-bridge.token";bridge_raw=bridge.read_bytes();fp=fingerprint(pairs["third"])
            path=AP+"/session";message=f"bloodk8s.node.bridge.v1\nGET\n{path}\nworker-a\n{fp}\n{hashlib.sha256(b'').hexdigest()}"
            proof=hmac.new(bridge_raw.strip(),message.encode(),hashlib.sha256).hexdigest()
            hdr={"X-Blood-Node-Name":"worker-a","X-Blood-Node-Fingerprint":fp,"X-Blood-Node-Proof":proof}
            def native_ok():return req("GET",path,direct=True,extra=hdr)[0]==200
            def denied():
                assert req("GET",path,direct=True,extra=hdr)[0] in (401,403)
                assert req("GET",path,pair=pairs["third"])[0] in (401,403,503)
            assert native_ok()
            bridge.chmod(0o644)
            try:denied()
            finally:bridge.chmod(0o600)
            assert native_ok()
            alias=state/"bridge-extra-link";os.link(bridge,alias)
            try:denied()
            finally:alias.unlink()
            assert native_ok()
            bridge.rename(alias);bridge.symlink_to(alias)
            try:denied()
            finally:bridge.unlink();alias.rename(bridge)
            assert native_ok()
            bridge.rename(alias);os.mkfifo(bridge,0o600)
            try:denied()
            finally:bridge.unlink();alias.rename(bridge)
            assert native_ok() and session(pairs["third"])["sequence"]==1
            nodes=must(200,"GET","/api/v1/nodes",auth=True);assert all(n["metadata"]["name"]!="worker-a" for n in nodes["items"])
            print("PASS: actual native worker expiry on existing TLS, reconnect refused, live certificate rotation fences prior connection, explicit worker session replacement, valid proof cannot bypass unsafe bridge files, no synthesized Node")
        finally:
            if oldconn:oldconn.close()
            if secondconn:secondconn.close()
            if p.poll() is None:p.terminate();p.wait(timeout=30)

if __name__=="__main__":main()
