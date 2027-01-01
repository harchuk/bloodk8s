#!/usr/bin/env python3
"""Privileged private-netns mechanism fixture; never a production bypass."""
import importlib.util,json,os,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("worker_services",ROOT/"scripts/worker-network-services.py")
worker=importlib.util.module_from_spec(spec);spec.loader.exec_module(worker)
def owner_fixture():
    if os.geteuid()!=0 or os.getenv("BLOODK8S_E2E_DISPOSABLE")!="1" or os.readlink("/proc/self/ns/net")==os.readlink("/proc/1/ns/net"):
        raise RuntimeError("requires an isolated privileged test namespace")
def main():
    owner_fixture()
    action=sys.argv[1]
    mesh,state,plan,binary=map(Path,sys.argv[2:6])
    if action=="watch":
        argv=[os.fsdecode(v) for v in Path("/proc/self/cmdline").read_bytes().rstrip(b"\0").split(b"\0")]
        worker.Supervisor(mesh,state,plan,binary,owner_fixture,argv).watch()
    elif action in ("apply","verify","withdraw","quarantine"):
        record=worker.read_json(state/"watcher.json",4096)
        argv=record["argv"]
        if action=="verify":print(json.dumps(worker.verify(mesh,state,plan,binary,owner_fixture,argv)))
        elif action=="apply":
            data=worker.parse_json(sys.stdin.buffer.read(worker.MAX_PLAN+1))
            print(json.dumps(worker.apply_spool(data,mesh,state,plan,binary,owner_fixture,argv)))
        elif action=="withdraw":worker.withdraw(mesh,state,plan,binary,owner_fixture,argv)
        else:worker.quarantine(mesh,state,plan,binary,owner_fixture,argv)
    else:raise RuntimeError("invalid fixture operation")
if __name__=="__main__":main()
