#!/usr/bin/env python3
"""Independent disposable GitHub-hosted release-rebuild proof.
No signing, raw machine identity, secrets or upload of local state.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

HEX32=re.compile('[0-9a-f]{32}')
HEX40=re.compile('[0-9a-f]{40}')
HEX64=re.compile('[0-9a-f]{64}')
BOOT=re.compile('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
POS=re.compile('[1-9][0-9]{0,20}')
FIELDS={'sourceCommit','runId','runAttempt','runnerEnvironment','jobId','saltedMachineIdSha256','saltedBootIdSha256'}
JOBS={'package','reproduce-independent'}


class Refused(ValueError):pass


def require(ok,reason):
    if not ok:raise Refused(reason)


def make(commit,run,attempt,job,machine,boot):
    require(HEX40.fullmatch(commit) and POS.fullmatch(run) and POS.fullmatch(attempt) and job in JOBS, 'invalid workflow source/run/job identity')
    require(HEX32.fullmatch(machine) and BOOT.fullmatch(boot) and machine!='0'*32 and boot!='00000000-0000-0000-0000-000000000000','invalid disposable runner identity')
    # Same salt across the two jobs, so a reused boot cannot be disguised
    # by different job names. This is a disposable VM/boot fingerprint,
    # not an attestation of physical hardware or globally unique machine-id.
    salt=f'bloodk8s-release-vm-v2\0{commit}\0{run}\0{attempt}\0'.encode()
    return {'sourceCommit':commit,'runId':run,'runAttempt':attempt,'runnerEnvironment':'github-hosted','jobId':job,
            'saltedMachineIdSha256':hashlib.sha256(salt+b'machine\0'+machine.encode()).hexdigest(),
            'saltedBootIdSha256':hashlib.sha256(salt+b'boot\0'+boot.encode()).hexdigest()}


def actual():
    require(os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted' and sys.platform=='linux','requires actual disposable GitHub-hosted Linux runner')
    return make(os.environ.get('GITHUB_SHA',''),os.environ.get('GITHUB_RUN_ID',''),os.environ.get('GITHUB_RUN_ATTEMPT',''),os.environ.get('GITHUB_JOB',''),
                Path('/etc/machine-id').read_text().strip(),Path('/proc/sys/kernel/random/boot_id').read_text().strip())


def validate(v):
    require(isinstance(v,dict) and set(v)==FIELDS and all(isinstance(x,str) for x in v.values()),'invalid runner proof shape')
    require(HEX40.fullmatch(v['sourceCommit']) and POS.fullmatch(v['runId']) and POS.fullmatch(v['runAttempt']) and
            v['runnerEnvironment']=='github-hosted' and v['jobId'] in JOBS and HEX64.fullmatch(v['saltedMachineIdSha256']) and HEX64.fullmatch(v['saltedBootIdSha256']), 'invalid runner proof values')
    return v


def read_proof(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as source:
        info=os.fstat(source.fileno());require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and 0<info.st_size<=1024,'unsafe runner proof file');raw=source.read(1025)
    def unique(pairs):
        result={}
        for key,value in pairs:
            require(key not in result,'duplicate runner proof field');result[key]=value
        return result
    return validate(json.loads(raw,object_pairs_hook=unique))


def distinct(before,after):
    validate(before);validate(after)
    require(all(before[k]==after[k] for k in ('sourceCommit','runId','runAttempt','runnerEnvironment')),'runner proof source/run/attempt mismatch; repeat whole workflow')
    require(before['jobId']=='package' and after['jobId']=='reproduce-independent','distinct exact GitHub hosted job identities not established')
    # Standard GitHub-hosted Ubuntu jobs use a fresh VM for each job.
    # Machine-id can be image-cloned (observed 688adc4); boot-id is a
    # separate actual kernel boot sample. Do not require or claim a
    # different physical machine-id, and never accept the same boot.
    require(before['saltedBootIdSha256']!=after['saltedBootIdSha256'],'distinct hosted VM boot identity not established')
    return True


def artifacts(directory,commit):
    require(directory.is_dir() and not directory.is_symlink(),'invalid artifact directory')
    top='bloodk8s-'+commit[:12]+'-linux-amd64'
    names=(top+'.tar.gz',top+'.tar.gz.sha256',top+'.sbom.cdx.json',top+'.build-info.json')
    require({p.name for p in directory.iterdir()}==set(names),'unexpected artifact members')
    return {name:directory/name for name in names}


def safe_open(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    source=os.fdopen(fd,'rb');info=os.fstat(source.fileno())
    if not (stat.S_ISREG(info.st_mode) and info.st_nlink==1 and 0<info.st_size<=128*1024*1024):
        source.close();raise ValueError('unsafe artifact member')
    return source


def compare(a,b,commit):
    first,second=artifacts(a,commit),artifacts(b,commit)
    result=[];all_equal=True
    for name in first:
        left,right=hashlib.sha256(),hashlib.sha256();size_a=size_b=0;equal=True
        with safe_open(first[name]) as f,safe_open(second[name]) as g:
            while True:
                x,y=f.read(1024*1024),g.read(1024*1024)
                if not x and not y:break
                left.update(x);right.update(y);size_a+=len(x);size_b+=len(y)
                if x!=y:equal=False
        result.append({'member':name,'firstBytes':size_a,'secondBytes':size_b,'firstSha256':left.hexdigest(),'secondSha256':right.hexdigest(),'equal':equal})
        all_equal=all_equal and equal
    print(json.dumps({'exactAllFourArchiveAndSidecarsEqual':all_equal,'members':result},sort_keys=True),flush=True)
    require(all_equal,'independent runner artifact bytes differ')


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='action',required=True)
    write=sub.add_parser('write');write.add_argument('proof',type=Path)
    check=sub.add_parser('compare');check.add_argument('firstProof',type=Path);check.add_argument('firstArtifacts',type=Path);check.add_argument('secondArtifacts',type=Path)
    args=p.parse_args();now=actual()
    if args.action=='write':
        require(now['jobId']=='package','only exact package job may emit the first runner proof')
        fd=os.open(args.proof,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        with os.fdopen(fd,'w') as out:json.dump(now,out,sort_keys=True);out.write('\n');out.flush();os.fsync(out.fileno())
    else:
        require(now['jobId']=='reproduce-independent','only exact independent job may compare runner proof')
        # Safe equality diagnostics; a source/job/boot refusal still fails
        # qualification even if every archive byte matches. No raw IDs.
        proof_ok=False
        try:
            previous=read_proof(args.firstProof)
            print(json.dumps({'sameSaltedMachineFingerprint':previous['saltedMachineIdSha256']==now['saltedMachineIdSha256'],
                              'sameSaltedBootFingerprint':previous['saltedBootIdSha256']==now['saltedBootIdSha256'],
                              'sameSourceRunAttempt':all(previous[k]==now[k] for k in ('sourceCommit','runId','runAttempt','runnerEnvironment')),
                              'exactDistinctJobs':previous['jobId']=='package' and now['jobId']=='reproduce-independent'},sort_keys=True),flush=True)
            proof_ok=distinct(previous,now)
            print('PASS: distinct exact hosted jobs and actual kernel boot fingerprints, exact same source/run/attempt',flush=True)
        except Refused as exc:
            print('Observed runner identity refusal (not qualified): '+str(exc),flush=True)
        except (ValueError,OSError,TypeError):
            print('Observed invalid runner identity proof (not qualified)',flush=True)
        compare(args.firstArtifacts,args.secondArtifacts,now['sourceCommit'])
        require(proof_ok,'independent runner identity not qualified despite exact artifact bytes')
        print('PASS: independent fresh hosted VM/job reproduced complete archive and all sidecars byte-for-byte (not physical hardware proof)',flush=True)


if __name__=='__main__':
    try:main()
    except Refused as exc:
        print('FAIL: independent runner gate refused: '+str(exc),file=sys.stderr);sys.exit(1)
    except (ValueError,OSError,TypeError):
        print('FAIL: invalid local runner proof or artifact member',file=sys.stderr);sys.exit(1)
