#!/usr/bin/env python3
"""Offline provisioning of dedicated node CA and per-replica private bridge key.

The CA private key is deliberately not read or copied by this operator tool.
Enrollment is a separate authenticated native API update, not a local grant file.
"""
import argparse
import fcntl
import os
from pathlib import Path
import secrets
import stat
import subprocess
import tempfile


def private_state(path):
    s=path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o700:
        raise ValueError('state directory must be owner-only 0700')


def fsync_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def write_new(path,data):
    fd,tmp=tempfile.mkstemp(prefix='.node-transport-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data);f.flush();os.fsync(f.fileno())
        os.link(tmp,path,follow_symlinks=False)
        fsync_directory(path.parent)
    finally:
        os.unlink(tmp)


def provision(state,ca):
    private_state(state)
    # Never accept a path inside the state directory as a CA source; the CA
    # key and issuance materials belong independently with the operator.
    if ca.is_symlink() or not ca.is_file() or ca.stat().st_size>65536:
        raise ValueError('invalid CA certificate file')
    certificate=ca.read_bytes()
    if certificate.count(b'-----BEGIN CERTIFICATE-----')!=1 or b'PRIVATE KEY' in certificate:
        raise ValueError('exactly one public CA certificate is required')
    result=subprocess.run(['openssl','x509','-noout','-checkend','0','-text'],input=certificate,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True)
    if b'CA:TRUE' not in result.stdout or b'Certificate Sign' not in result.stdout:
        raise ValueError('CA certificate must permit certificate signing')
    # Parent control-plane lock is held by all standard serve/run paths.
    lock=os.open(state/'cluster.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(lock)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600:
            raise ValueError('unsafe cluster lock')
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        targets=[state/'node-ca.crt',state/'node-bridge.token']
        if any(p.exists() or p.is_symlink() for p in targets):
            raise ValueError('node transport already provisioned or incomplete; operator reconciliation required')
        write_new(targets[0],certificate)
        write_new(targets[1],(secrets.token_hex(32)+'\n').encode())
    finally:
        os.close(lock)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir',type=Path,required=True)
    parser.add_argument('--ca',type=Path,required=True)
    args=parser.parse_args()
    try: provision(args.state_dir,args.ca)
    except (OSError,ValueError,subprocess.CalledProcessError):
        parser.exit(1,'Node transport provisioning refused; verify offline lock, CA, ownership and existing configuration\n')
    print('Node transport configured: dedicated public CA and private per-replica bridge key')

if __name__=='__main__': main()
