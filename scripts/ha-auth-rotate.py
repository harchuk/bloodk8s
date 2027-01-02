#!/usr/bin/env python3
"""Rotate every shared HA API bearer offline; resume the exact interrupted plan.

The operator selects two offline private state directories. The native
Blood process verifies and changes only the bound etcd policy digest.
This utility never prints old/new credentials or digests.
"""
import argparse
import base64
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys

spec = importlib.util.spec_from_file_location("ha_provision", Path(__file__).with_name("ha-auth-provision.py"))
ha = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ha)
private = ha.private
PLAN = "ha-auth.rotation.json"
INTENT = "ha-auth.rotate.intent"
PENDING_VALUE = b"bloodk8s-ha-auth-rotate-v1"
VERSION = "bloodk8s-ha-auth-rotation-v1"
PLAN_LIMIT = 40000


def enc(raw):
    return None if raw is None else base64.b64encode(raw).decode("ascii")


def dec(raw):
    if raw is None:
        return None
    private.require(isinstance(raw,str), "Invalid rotation plan field")
    result = base64.b64decode(raw, validate=True)
    private.require(enc(result) == raw, "Noncanonical rotation plan")
    return result


def validate_policy(policy):
    token, readers = policy[ha.TOKEN],policy[private.READERS]
    private.require(token is not None and re.fullmatch(rb"[0-9a-f]{64}\n",token), "Invalid rotation administrator")
    if readers is not None:
        private.validate_readers(readers, token)


def encode_policy(policy):
    return {name:enc(value) for name,value in policy.items()}


def decode_policy(value):
    private.require(isinstance(value,dict) and set(value)=={ha.TOKEN,private.READERS},"Invalid rotation policy")
    policy={name:dec(raw) for name,raw in value.items()}
    validate_policy(policy)
    return policy


def replacement(old):
    validate_policy(old)
    used={old[ha.TOKEN].rstrip(b"\n")}
    readers=old[private.READERS]
    rows=[] if readers is None else [line.split(b" ") for line in readers.splitlines()]
    used.update(row[2] for row in rows)
    def fresh():
        while True:
            value=secrets.token_hex(32).encode("ascii")
            if value not in used:
                used.add(value)
                return value
    admin=fresh()+b"\n"
    for row in rows:
        row[2]=fresh()
    new_readers=None if readers is None else b"".join(b" ".join(row)+b"\n" for row in rows)
    result={ha.TOKEN:admin,private.READERS:new_readers}
    validate_policy(result)
    return result


def make_plan(old,source,destination,identity):
    new=replacement(old)
    return {"version":VERSION,"source":str(source),"destination":str(destination),
            "identity":list(identity),"old":encode_policy(old),"new":encode_policy(new),
            "previous":ha.policy_digest(old).decode("ascii"),"next":ha.policy_digest(new).decode("ascii")}


def parse_plan(raw,source,destination,identity):
    value=private.decode_json(raw)
    private.require(isinstance(value,dict) and set(value)=={"version","source","destination","identity","old","new","previous","next"}
                    and value["version"]==VERSION and value["source"]==str(source)
                    and value["destination"]==str(destination) and value["identity"]==list(identity),
                    "Rotation plan identity mismatch")
    old,new=decode_policy(value["old"]),decode_policy(value["new"])
    previous,next_=ha.policy_digest(old),ha.policy_digest(new)
    private.require(value["previous"]==previous.decode("ascii") and value["next"]==next_.decode("ascii") and previous!=next_,
                    "Rotation plan digest mismatch")
    # Rotation never changes names, scopes, expiry or reader-file presence.
    def structure(policy):
        raw=policy[private.READERS]
        return None if raw is None else [row.split(b" ")[:2]+row.split(b" ")[3:] for row in raw.splitlines()]
    private.require(structure(old)==structure(new),"Rotation altered grant scopes")
    def tokens(policy):
        raw=policy[private.READERS]
        return {policy[ha.TOKEN].rstrip(b"\n")} | (set() if raw is None else {row.split(b" ")[2] for row in raw.splitlines()})
    private.require(not (tokens(old)&tokens(new)), "Rotation reused a credential")
    return old,new,previous,next_


def marker(fd,name,raw):
    if private.exists(fd,name):
        private.require(private.read_file(fd,name,max(len(raw),128))==raw,"Rotation intent mismatch")
    else:
        private.publish_file(fd,name,raw)


def check_partial(fd,old,new,previous,next_):
    for name in (ha.TOKEN,private.READERS):
        expected_old,expected_new=old[name],new[name]
        if expected_old is None:
            private.require(expected_new is None and not private.exists(fd,name),"Reader policy presence changed")
        else:
            current=private.read_file(fd,name,65 if name==ha.TOKEN else private.MAX_READER_POLICY)
            private.require(current in (expected_old,expected_new),"Unexpected partial credential file")
    current=private.read_file(fd,ha.SHARED,64)
    private.require(current in (previous,next_),"Unexpected partial frozen policy marker")


def publish_policy(fd,new,next_):
    for name,value in new.items():
        if value is not None:
            current=private.read_file(fd,name,65 if name==ha.TOKEN else private.MAX_READER_POLICY)
            if current!=value:
                private.publish_file(fd,name,value,replace=True)
    if private.read_file(fd,ha.SHARED,64)!=next_:
        private.publish_file(fd,ha.SHARED,next_,replace=True)
    private.require(ha.credentials(fd)==new and private.read_file(fd,ha.SHARED,64)==next_,
                    "New HA policy verification failed")


def native(binary,source,command):
    result=subprocess.run([str(binary),command],cwd=source,stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=180)
    private.require(result.returncode==0,"Native offline policy transaction refused or uncertain")


def remove(fd,name):
    if private.exists(fd,name):
        os.unlink(name,dir_fd=fd)
        os.fsync(fd)


def operate(source,destination,binary):
    source,destination=private.normalize(source),private.normalize(destination)
    private.require(source!=destination,"Distinct private state directories required")
    with contextlib.ExitStack() as stack:
        fds={}
        for path in sorted((source,destination)):
            fd=stack.enter_context(private.directory(path,private=True))
            stack.enter_context(private.locks(fd))
            fds[path]=fd
        src,dst=fds[source],fds[destination]
        a,b=os.fstat(src),os.fstat(dst)
        private.require((a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino),"Distinct private state directories required")
        sid,skeys,sc=ha.config(src)
        did,dkeys,dc=ha.config(dst)
        private.require(sc.get("control_plane_mode")=="ha-api-only" and dc.get("control_plane_mode")=="ha-api-only",
                        "Bound HA runtime credential rotation not versioned")
        private.require(sid==did and skeys==dkeys and sc["auth_file"]!=dc["auth_file"],"HA identity mismatch")
        private.require(not any(private.exists(fd,p) for fd in (src,dst) for p in ("etcd.pending",".tls-rotation")),
                        "Pending unrelated state operation")
        if not private.exists(src,PLAN):
            private.require(not any(private.exists(fd,p) for fd in (src,dst) for p in (ha.PENDING,INTENT,PLAN)),
                            "Existing unknown rotation intent")
            old=ha.credentials(src)
            private.require(ha.credentials(dst)==old and private.read_file(src,ha.SHARED,64)==ha.policy_digest(old)
                            and private.read_file(dst,ha.SHARED,64)==ha.policy_digest(old),"HA credential policy differs")
            # Prove the actual durable old digest, full encrypted state and
            # absence of an epoch BEFORE writing any new credential material.
            native(binary,source,"--verify-ha-policy-offline")
            plan=make_plan(old,source,destination,sid)
            encoded=json.dumps(plan,separators=(",",":"),sort_keys=True).encode("ascii")
            private.require(len(encoded)<=PLAN_LIMIT,"Rotation plan too large")
            private.publish_file(src,PLAN,encoded)
        old,new,previous,next_=parse_plan(private.read_file(src,PLAN,PLAN_LIMIT),source,destination,sid)
        for fd in (src,dst):
            check_partial(fd,old,new,previous,next_)
        private.require(not private.exists(dst,PLAN),"Unexpected destination rotation plan")
        # Both startup gates are durable before replacing either policy. A
        # partially completed attempt resumes only the exact private plan.
        for fd in (src,dst):
            marker(fd,ha.PENDING,PENDING_VALUE)
        for fd in (src,dst):
            publish_policy(fd,new,next_)
        marker(src,INTENT,previous+b"\n"+next_)
        private.require(not private.exists(dst,INTENT),"Unexpected destination rotation intent")
        # Native CAS compares actual old digest, durable mode, no writer and
        # current storage revision. Lost ACK leaves exact local plan/pending.
        native(binary,source,"--rotate-ha-policy")
        native(binary,source,"--verify-ha-policy-offline")
        for fd in (src,dst):
            private.require(ha.credentials(fd)==new and private.read_file(fd,ha.SHARED,64)==next_,
                            "New HA policy differs")
        # All new files and actual remote digest are verified before either
        # candidate can start. Plan is last, so any intermediate crash can
        # resume the identical change, never generate another policy.
        for fd in (dst,src):
            remove(fd,ha.PENDING)
        remove(src,INTENT)
        remove(src,PLAN)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source",required=True)
    parser.add_argument("--destination",required=True)
    parser.add_argument("--binary",type=Path,default=Path(__file__).resolve().parents[1]/"bin/bloodk8s")
    args=parser.parse_args()
    os.umask(0o077)
    try:
        operate(args.source,args.destination,args.binary.resolve())
    except (private.BackupError,OSError,ValueError,subprocess.SubprocessError):
        print("HA API rotation refused or incomplete; preserve both private state directories and resume offline.",
              file=sys.stderr)
        return 1
    print("HA API policy rotated and verified. Regenerate all client and leader-probe credentials.")
    return 0


if __name__=="__main__":
    sys.exit(main())
