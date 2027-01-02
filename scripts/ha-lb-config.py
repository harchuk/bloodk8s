#!/usr/bin/env python3
"""Create a private standard HAProxy TLS-passthrough active-only configuration.

No candidate private key or administrator token is read/copied. The only LB
credential is a scope-tagged dedicated leader probe grant. Output is new-only;
review and validate it before switching the private listener.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess


class Invalid(ValueError):
    pass


def require(ok, message):
    if not ok: raise Invalid(message)


def unique_object(pairs):
    v = {}
    for key, value in pairs:
        require(key not in v, "duplicate JSON key")
        v[key] = value
    return v


def file_bytes(path, limit, private=False):
    require(isinstance(path, str) and path.startswith('/'), "file path must be absolute")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        before = os.fstat(f.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit and
                before.st_uid == os.geteuid() and before.st_nlink == 1 and not (before.st_mode & 0o022),
                "unsafe, writable, foreign-owned or oversized input file")
        if private:
            require(before.st_uid == os.geteuid() and stat.S_IMODE(before.st_mode) == 0o600 and before.st_nlink == 1,
                    "private input must be owner-only single-link 0600")
        raw = f.read(limit + 1)
        after = os.fstat(f.fileno())
        require(len(raw) == before.st_size and before.st_mtime_ns == after.st_mtime_ns
                and before.st_ctime_ns == after.st_ctime_ns, "input changed while reading")
        return raw


def safe_ipv4(value):
    require(isinstance(value, str), "IPv4 address must be a string")
    ip = ipaddress.IPv4Address(value)
    # Refuse public/wildcard/link-local/container overlay addresses. The first
    # operational endpoint is RFC1918 or loopback only, never public Internet.
    require(str(ip) == value and any(ip in ipaddress.IPv4Network(network) for network in
            ('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
            and ip not in ipaddress.IPv4Network('10.244.0.0/16')
            and ip not in ipaddress.IPv4Network('10.96.0.0/24')
            and int(value.split('.')[-1]) not in (0, 255), "only explicit private IPv4 endpoints are permitted")
    return value


def port(value):
    require(type(value) is int and 1024 <= value <= 65535, "invalid nonprivileged port")
    return value


def endpoint(value):
    require(isinstance(value, str) and value.count(':') == 1, "endpoint must be IPv4:port")
    host, raw = value.split(':')
    require(re.fullmatch(r'[1-9][0-9]{3,4}', raw), "noncanonical port")
    return f'{safe_ipv4(host)}:{port(int(raw))}'


def dns(value):
    require(isinstance(value, str) and 1 <= len(value) <= 253 and all(
        re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p) for p in value.split('.')),
        "invalid exact DNS name")
    return value


def client_san(value, bind):
    try:
        ip = ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        return 'DNS:' + dns(value)
    require(str(ip) == bind.split(':')[0], "shared IP certificate identity must equal private bind IP")
    return 'IP Address:' + safe_ipv4(value)


def write(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())


def openssl(*args, stdin=None):
    # Never expose OpenSSL input, raw errors or a private key to logs.
    res = subprocess.run(['openssl', *map(str, args)], input=stdin, check=False,
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
    require(res.returncode == 0, "certificate verification failed")
    return res.stdout


def verify_cert(path, required):
    raw = path.read_bytes()
    require(raw.count(b'-----BEGIN CERTIFICATE-----') == 1 and b'PRIVATE KEY' not in raw,
            "exactly one public self-signed leaf certificate required")
    openssl('x509', '-in', path, '-noout', '-checkend', '0')
    openssl('verify', '-check_ss_sig', '-purpose', 'sslserver', '-CAfile', path, path)
    extensions = openssl('x509', '-in', path, '-noout', '-ext', 'basicConstraints,extendedKeyUsage,keyUsage').decode('ascii')
    require('CA:FALSE' in extensions and 'CA:TRUE' not in extensions and
            'TLS Web Server Authentication' in extensions and 'Certificate Sign' not in extensions,
            "certificate must be a non-CA TLS server leaf")
    lines = openssl('x509', '-in', path, '-noout', '-ext', 'subjectAltName').decode('ascii').splitlines()
    require(len(lines) >= 2 and 'Subject Alternative Name' in lines[0], "explicit SAN required")
    sans = {x.strip() for x in ','.join(lines[1:]).split(',')}
    require(required <= sans and all('*' not in x for x in sans), "certificate lacks exact required SAN or includes wildcard")
    der = openssl('x509', '-in', path, '-outform', 'DER')
    public = openssl('x509', '-in', path, '-noout', '-pubkey')
    return hashlib.sha256(der).hexdigest(), hashlib.sha256(public).hexdigest(), sans, public


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def metadata(config, token):
    return {"format": "bloodk8s-ha-lb/v1", "bind": config["bind"],
            "serverName": config["serverName"], "fallbackPort": config["fallbackPort"],
            "grantSHA256": sha(token.encode("ascii")),
            "candidates": sorted([{k: c[k] for k in ("name","address","healthName")}
                                  for c in config["candidates"]], key=lambda c: c["name"])}


def read_generation(path):
    path = path.absolute()
    require(path.resolve(strict=True) == path, "previous generation cannot contain symlinks")
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700, "previous generation must be private mode 0700")
    manifest = json.loads(file_bytes(str(path/"generation.json"), 65536, private=True),
                          object_pairs_hook=unique_object)
    require(isinstance(manifest,dict) and set(manifest)=={"identity","leaves","configSHA256"},
            "invalid previous generation manifest")
    require(isinstance(manifest["identity"],dict) and manifest["identity"].get("format")=="bloodk8s-ha-lb/v1"
            and isinstance(manifest["leaves"],dict), "invalid previous generation format")
    require(sha(file_bytes(str(path/"haproxy.cfg"),65536,private=True))==manifest["configSHA256"],
            "previous configuration differs from generated manifest")
    raw = {}
    identities = manifest["identity"]
    bind=endpoint(identities["bind"]); common=client_san(identities["serverName"],bind)
    names = {c["name"]: c["healthName"] for c in identities["candidates"]}
    require(set(manifest["leaves"])==set(names)|{"fallback"}, "invalid previous leaf set")
    # Validate actual public pins and fingerprints, never read former fallback
    # private key into this new generation.
    for name,sans in [(n,{common,"DNS:"+h}) for n,h in names.items()]+[("fallback",{common})]:
        p = path/("fallback.crt" if name=="fallback" else "candidate-"+dns(name)+".crt")
        pem = file_bytes(str(p),65536,private=True)
        fp,pk,actual_sans,_=verify_cert(p,sans)
        require(manifest["leaves"][name]=={"derSHA256":fp,"publicSHA256":pk,
                "sans":sorted(actual_sans)}, "previous leaf differs from manifest")
        raw[name]=pem.rstrip()+b"\n"
    return manifest,raw


def generate(config, out, previous=None):
    require(isinstance(config, dict) and set(config) == {'bind','serverName','fallbackPort','leaderGrantFile','fallbackCert','fallbackKey','candidates'},
            "invalid LB configuration keys")
    bind = endpoint(config['bind'])
    shared = client_san(config['serverName'], bind)
    fallback = f"127.0.0.1:{port(config['fallbackPort'])}"
    require(bind != fallback, "fallback port collides with shared endpoint")
    candidates = config['candidates']
    require(isinstance(candidates, list) and 2 <= len(candidates) <= 8, "require 2–8 candidate endpoints")
    labels, addresses, healths = set(), set(), set()
    for c in candidates:
        require(isinstance(c, dict) and set(c) == {'name','address','healthName','certificate'}, "invalid candidate configuration")
        name = dns(c['name']); require('.' not in name and name != 'fallback' and name not in labels, "candidate name must be unique DNS label")
        addr = endpoint(c['address']); require(addr not in addresses and addr not in (bind, fallback), "candidate endpoint collision")
        h = dns(c['healthName']); require(h not in healths and 'DNS:'+h != shared and '.' in h, "candidate health identity must be distinct exact DNS name")
        labels.add(name); addresses.add(addr); healths.add(h)
    # This must be exported by `auth-readers.sh read NAME` from the shared
    # policy. A raw token or a metrics/RBAC/admin-style grant is never accepted.
    raw = file_bytes(config['leaderGrantFile'], 80, private=True)
    m = re.fullmatch(rb'--- ([0-9a-f]{64})\n', raw)
    require(m is not None, "leader probe grant must have exact --- scope")
    token = m.group(1).decode('ascii')
    identity = metadata(config,token)
    old_manifest,old_raw = read_generation(previous) if previous else (None,None)
    if old_manifest:
        require(identity == old_manifest["identity"],
                "rotation cannot change bind, stable identity, candidate inventory or probe grant")
    # Paths are HAProxy config tokens, not shell arguments. A private new
    # directory with a deliberately narrow path alphabet prevents config injection.
    out = out.absolute()
    require(re.fullmatch(r'/[A-Za-z0-9/_.-]+', str(out)) and '..' not in out.parts,
            "output directory path must be canonical and safe for HAProxy config")
    require(out.parent.resolve(strict=True) == out.parent, "output parent cannot contain symlinks")
    parent=out.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.geteuid() and not (parent.st_mode & 0o022),
            "output parent must be caller-owned and not group/world writable")
    require(not out.exists() and not out.is_symlink(), "output directory must not exist")
    out.mkdir(mode=0o700)
    try:
        written = []; fingerprints = set(); public_keys = set(); leaves = {}; raw_leaves = {}
        health_sans = {'DNS:'+h for h in healths}
        server_lines = []
        for c in candidates:
            p = out/f"candidate-{c['name']}.crt"
            pem = file_bytes(c['certificate'], 65536)
            write(p, pem)
            fp, pk, sans, _ = verify_cert(p, {shared, 'DNS:'+c['healthName']})
            require(fp not in fingerprints and pk not in public_keys and sans.intersection(health_sans)=={'DNS:'+c['healthName']},
                    "candidate must have independent key, certificate and health SAN")
            fingerprints.add(fp); public_keys.add(pk); written.append(pem.rstrip()+b'\n')
            leaves[c["name"]]={"derSHA256":fp,"publicSHA256":pk,"sans":sorted(sans)}
            raw_leaves[c["name"]]=written[-1]
            server_lines.append(f"    server {c['name']} {c['address']} check check-ssl check-sni {c['healthName']} verify required ca-file {p} verifyhost {c['healthName']} ssl-min-ver TLSv1.3 init-state fully-down inter 3s fall 1 rise 1")
        fallback_cert = out/'fallback.crt'; fallback_key = out/'fallback.key'
        pem = file_bytes(config['fallbackCert'], 65536); key = file_bytes(config['fallbackKey'], 65536, private=True)
        write(fallback_cert,pem); write(fallback_key,key)
        fp,pk,sans,public=verify_cert(fallback_cert,{shared})
        require(fp not in fingerprints and pk not in public_keys and not sans.intersection(health_sans),
                "fallback requires independent shared-identity leaf and key")
        require(openssl('pkey','-in',fallback_key,'-passin','pass:','-pubout') == public,
                "fallback certificate/private key mismatch")
        # HAProxy requires the key+leaf. Only fallback key is present on LB.
        fallback_pem=out/'fallback.pem';write(fallback_pem,pem.rstrip()+b'\n'+key.rstrip()+b'\n')
        fallback_key.unlink() # no duplicate private-key copy
        written.append(pem.rstrip()+b'\n')
        leaves["fallback"]={"derSHA256":fp,"publicSHA256":pk,"sans":sorted(sans)}
        raw_leaves["fallback"]=written[-1]
        write(out/'client-ca.pem',b''.join(written))
        if old_manifest:
            old = old_manifest["leaves"]
            changed = [n for n in leaves if leaves[n]!=old[n]]
            require(len(changed)==1, "rotate exactly one endpoint per generation")
            name=changed[0]
            require(leaves[name]["sans"]==old[name]["sans"],"rotated leaf must preserve exact SAN set")
            require(all(leaves[name]["publicSHA256"]!=v["publicSHA256"] for v in old.values()),
                    "rotated leaf must use a fresh independent private key")
            p=out/("fallback.crt" if name=="fallback" else "candidate-"+name+".crt")
            openssl("x509","-in",p,"-noout","-checkend",str(30*86400))
            # Trust overlap is PUBLIC ONLY, one previous leaf plus all current
            # leaves. Repeated stages retain only the immediate predecessor:
            # never start another rotation before all clients retire old pins.
            write(out/"client-ca-overlap.pem", b"".join(written)+old_raw[name])
            write(out/"rotation.json",(json.dumps({"format":"bloodk8s-ha-lb-rotation/v1",
                    "endpoint":name,"oldDER":old[name]["derSHA256"],
                    "newDER":leaves[name]["derSHA256"]},sort_keys=True)+"\n").encode("ascii"))
        # Two separate backends: nbsrv must count only authenticated leader
        # candidates, never the always-present fallback responder.
        status='{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"ServiceUnavailable","message":"No unique healthy control-plane leader","code":503}'
        cfg=f'''global
    maxconn 512
    nbthread 1
    hard-stop-after 15s

defaults
    mode tcp
    timeout connect 2s
    timeout client 620s
    timeout server 620s
    timeout check 5s
    timeout queue 1s
    retries 0

frontend shared_api
    bind {bind}
    mode tcp
    acl unique_leader nbsrv(leader_pool) eq 1
    use_backend leader_pool if unique_leader
    default_backend no_leader

backend leader_pool
    mode tcp
    option httpchk
    http-check connect default ssl
    http-check send meth GET uri /leaderz ver HTTP/1.1 hdr Host {config['serverName']} hdr Authorization "Bearer {token}"
    http-check expect status 200
    http-check expect hdr name content-length value -m str 2
    http-check expect hdr name x-blood-ha-connection-mode value -m str single-request-v1
    http-check expect rstring ^ok$
{chr(10).join(server_lines)}

backend no_leader
    mode tcp
    server fallback {fallback}

frontend fallback_tls
    bind {fallback} ssl crt {fallback_pem} ssl-min-ver TLSv1.3 alpn http/1.1
    mode http
    timeout http-request 5s
    http-request return status 503 content-type application/json string '{status}' hdr Cache-Control no-store hdr Retry-After 1
'''
        # Write executable configuration LAST, after all trust inputs. Do not
        # print config; it contains the only LB credential.
        write(out/'generation.json',(json.dumps({"identity":identity,"leaves":leaves,
             "configSHA256":sha(cfg.encode("ascii"))},sort_keys=True)+"\n").encode("ascii"))
        write(out/'haproxy.cfg',cfg.encode('ascii'))
        fd=os.open(out,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
    except BaseException:
        shutil.rmtree(out)
        raise


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--output-dir',type=Path,required=True)
    parser.add_argument('--previous-dir',type=Path,
                        help='Stage exactly one TLS leaf/key rotation with overlapping public client trust')
    args=parser.parse_args()
    try:
        config=json.loads(file_bytes(str(args.config.absolute()),65536,private=True),object_pairs_hook=unique_object)
        generate(config,args.output_dir,args.previous_dir)
    except (Invalid,ValueError,OSError,UnicodeError,KeyError,TypeError,subprocess.SubprocessError) as e:
        # Do not echo arbitrary source JSON, credentials, TLS material or raw
        # subprocess errors. Controlled invalid messages only.
        parser.exit(1,'HA LB configuration refused: '+(str(e) if isinstance(e,Invalid) else 'invalid input or TLS provisioning')+'\n')
    print('Private HAProxy configuration and client trust bundle generated; validate before starting')

if __name__=='__main__':main()
