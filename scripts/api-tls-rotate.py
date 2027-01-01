#!/usr/bin/env python3
"""Offline, restart-safe rotation of the local self-signed API identity.

The durable private .tls-rotation directory is a write-ahead intent containing
the validated new pair. A crash can leave an active-file mismatch, but never
permit startup with incomplete rotation. Resume installs the same staged pair.
No old key or token contents are printed. Linux/openssl only.
"""
import argparse
import contextlib
import fcntl
import ipaddress
import re
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys

PENDING = ".tls-rotation"
HA_AUTH_PENDING = ("ha-auth.pending", "ha-auth.rotation.json", "ha-auth.rotate.intent")
PAIR = ("api.key", "api.crt")
FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC
MAX_FILE = 65536

class RotationError(Exception):
    pass

def require(ok, message):
    if not ok:
        raise RotationError(message)

def exists(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True

def private_dir(fd):
    info = os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700,
            "State/staging directory must be caller-owned mode 0700")

def private_file(fd):
    info = os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1,
            "TLS and lock files must be caller-owned regular mode 0600 files")

@contextlib.contextmanager
def directory(path, parent=None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | FLAGS, dir_fd=parent)
    try:
        private_dir(fd)
        yield fd
    finally:
        os.close(fd)

@contextlib.contextmanager
def locks(fd, offline=True):
    # Same order as the backup tool. Mutation requires the control plane
    # stopped. Status needs only the TLS lock and is safe while serving.
    with contextlib.ExitStack() as stack:
        for name in (("cluster.lock", "tls.lock") if offline else ("tls.lock",)):
            lock = os.open(name, os.O_RDWR | os.O_CREAT | os.O_NONBLOCK | FLAGS,
                           0o600, dir_fd=fd)
            stack.callback(os.close, lock)
            private_file(lock)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RotationError("Control plane or TLS provisioning is active; stop it first") from exc
        yield

def read_file(fd, name):
    handle = os.open(name, os.O_RDONLY | os.O_NONBLOCK | FLAGS, dir_fd=fd)
    with os.fdopen(handle, "rb") as source:
        private_file(source.fileno())
        data = source.read(MAX_FILE + 1)
        require(0 < len(data) <= MAX_FILE, "Invalid TLS file size")
        return data

def openssl(args, data=None, fds=()):
    result = subprocess.run(["openssl", *args], input=data,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            pass_fds=fds, check=False, timeout=30)
    require(result.returncode == 0, "OpenSSL validation or generation failed")
    return result.stdout

def fd_path(fd, name):
    return f"/proc/self/fd/{fd}/{name}"

def validate_pair(fd, minimum=None):
    key = read_file(fd, "api.key")
    crt = read_file(fd, "api.crt")
    public_cert = openssl(["x509", "-pubkey", "-noout"], crt)
    public_key = openssl(["pkey", "-pubout", "-passin", "pass:"], key)
    require(public_cert and public_key and public_cert == public_key,
            "API certificate/private key mismatch")
    check = openssl(["x509", "-noout", "-checkip", "127.0.0.1"], crt)
    require(b"does match certificate" in check, "API certificate does not cover loopback")
    if minimum is not None:
        result = subprocess.run(["openssl", "x509", "-noout", "-checkend", str(minimum)],
                                input=crt, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=30)
        require(result.returncode == 0, "API certificate expires within the requested interval")
        path = fd_path(fd, "api.crt")
        openssl(["verify", "-purpose", "sslserver", "-verify_ip", "127.0.0.1",
                 "-CAfile", path, path], fds=(fd,))
    return key, crt

def fsync_file(parent, name):
    fd = os.open(name, os.O_RDONLY | FLAGS, dir_fd=parent)
    try:
        private_file(fd)
        os.fsync(fd)
    finally:
        os.close(fd)

def publish(parent, name, data):
    temporary = ".tls-write-" + secrets.token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | FLAGS,
                 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as target:
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    finally:
        if exists(parent, temporary):
            os.unlink(temporary, dir_fd=parent)

def cleanup_stage(parent, name):
    # Only the known staged credentials can be removed. Never recurse into
    # unexpected paths or state data.
    with directory(name, parent) as stage:
        for item in PAIR:
            if exists(stage, item):
                require(stat.S_ISREG(os.stat(item, dir_fd=stage, follow_symlinks=False).st_mode),
                        "Unsafe staging member")
                os.unlink(item, dir_fd=stage)
        os.fsync(stage)
    os.rmdir(name, dir_fd=parent)
    os.fsync(parent)

def clean_retired(parent):
    names=[name for name in os.listdir(parent)
           if re.fullmatch(r"\.tls-(?:retired|stage)-[0-9a-f]{32}",name)]
    for name in names:
        with directory(name,parent) as retired:
            require(set(os.listdir(retired)) <= set(PAIR), "Unexpected unpublished/retired TLS staging members")
            for item in os.listdir(retired):
                read_file(retired,item)
        cleanup_stage(parent,name)
    return bool(names)


def require_no_ha_auth_recovery(parent):
    # HA shared-policy recovery holds the same cluster/TLS locks and may
    # leave a durable intent after a process crash. Don't interleave a new
    # certificate identity with that incomplete two-candidate operation.
    # Probe with lstat semantics, including malformed/broken symlinks.
    require(not any(exists(parent, name) for name in HA_AUTH_PENDING),
            "HA shared authentication recovery pending; complete it before TLS rotation")


def certificate_sans(cert):
    raw = openssl(["x509", "-noout", "-ext", "subjectAltName"], cert).decode("ascii")
    lines=raw.splitlines()
    require(len(lines)>=2 and "Subject Alternative Name" in lines[0], "Explicit certificate SAN required")
    names=set()
    for item in ",".join(lines[1:]).split(","):
        item=item.strip()
        if item.startswith("IP Address:"):
            ip=ipaddress.IPv4Address(item.removeprefix("IP Address:"))
            names.add("IP:"+str(ip))
        elif item.startswith("DNS:"):
            host=item.removeprefix("DNS:")
            require(1 <= len(host) <= 253 and all(re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                for part in host.split(".")), "Unsafe/noncanonical DNS SAN")
            names.add(item)
        else:
            raise RotationError("Unsupported certificate SAN")
    require("IP:127.0.0.1" in names and 1<=len(names)<=8, "Invalid native certificate SAN set")
    return names


def prepare(parent, preserve_ha_sans=False):
    require_no_ha_auth_recovery(parent)
    require(not exists(parent, PENDING), "Pending rotation exists; use resume")
    # The active cert may be expired, but malformed/mismatched identities need
    # operator recovery rather than silent replacement.
    _, old_cert=validate_pair(parent)
    clean_retired(parent)
    names=certificate_sans(old_cert)
    if preserve_ha_sans:
        require(len(names)>=2 and any(x.startswith("DNS:") for x in names),
                "HA candidate requires additional exact DNS health SAN")
    else:
        require(names=={"IP:127.0.0.1"}, "Additional TLS identities require prepare-ha")
    name = ".tls-stage-" + secrets.token_hex(16)
    os.mkdir(name, 0o700, dir_fd=parent)
    try:
        with directory(name, parent) as stage:
            openssl(["req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "365",
                     "-subj", "/CN=bloodk8s-local", "-addext", "subjectAltName="+",".join(sorted(names)),
                     "-addext", "basicConstraints=critical,CA:FALSE",
                     "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
                     "-addext", "extendedKeyUsage=serverAuth",
                     "-keyout", fd_path(stage, "api.key"),
                     "-out", fd_path(stage, "api.crt")], fds=(stage,))
            # OpenSSL honors the process umask; enforce modes independently.
            for item in PAIR:
                os.chmod(item, 0o600, dir_fd=stage, follow_symlinks=False)
                fsync_file(stage, item)
            _, new_cert=validate_pair(stage, 30 * 86400)
            require(certificate_sans(new_cert)==names and openssl(["x509","-pubkey","-noout"],new_cert)!=
                    openssl(["x509","-pubkey","-noout"],old_cert), "Staged TLS certificate identity/key validation failed")
            os.fsync(stage)
        os.rename(name, PENDING, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    except Exception:
        if exists(parent, name):
            cleanup_stage(parent, name)
        raise

def resume(parent):
    require_no_ha_auth_recovery(parent)
    if not exists(parent, PENDING):
        validate_pair(parent,0)
        require(clean_retired(parent),"No pending rotation to resume")
        print("Unpublished/retired TLS staging removed. Active identity unchanged.")
        return
    with directory(PENDING, parent) as stage:
        require(set(os.listdir(stage)) == set(PAIR), "Unexpected files in rotation staging")
        key, cert = validate_pair(stage, 0)
        # Staged pair remains intact throughout both replacements. API startup
        # refuses the pending marker even if both active files already match.
        publish(parent, "api.key", key)
        publish(parent, "api.crt", cert)
        require(validate_pair(parent, 0) == (key, cert), "Active certificate validation failed")
    # Retire marker atomically before deleting its duplicate new key. A crash
    # during cleanup cannot strand a partially deleted pending directory.
    retired = ".tls-retired-" + secrets.token_hex(16)
    os.rename(PENDING, retired, src_dir_fd=parent, dst_dir_fd=parent)
    os.fsync(parent)
    cleanup_stage(parent, retired)
    print("TLS rotation complete. Restart control plane and refresh pinned client trust.")

def status(parent, minimum_days):
    require(not exists(parent, PENDING), "Pending rotation exists; use resume")
    _key, cert = validate_pair(parent, minimum_days * 86400)
    public = openssl(["x509", "-noout", "-dates", "-fingerprint", "-sha256"], cert)
    print(public.decode("ascii").strip())
    print(f"Certificate valid for at least {minimum_days} days.")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", default=os.environ.get("BLOODK8S_STATE_DIR", "/var/lib/bloodk8s/control-plane"))
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("rotate", help="Generate and install a new local TLS identity")
    commands.add_parser("resume", help="Complete a durable interrupted rotation")
    commands.add_parser("prepare-ha", help="Stage fresh key and exact existing HA SANs offline; distribute staged public leaf before resume")
    check = commands.add_parser("status", help="Check pinned identity and certificate expiry")
    check.add_argument("--min-days", type=int, default=0, help="Fail if expiry is within N days")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        require(args.command != "status" or 0 <= args.min_days <= 3650, "Invalid expiry interval")
        with directory(Path(args.state)) as parent, locks(parent, offline=args.command != "status"):
            if args.command == "status":
                status(parent, args.min_days)
            elif args.command == "rotate":
                prepare(parent)
                resume(parent)
            elif args.command == "prepare-ha":
                prepare(parent, True)
                print("HA TLS pair staged; distribute only .tls-rotation/api.crt, update overlap trust and pin, then resume.")
            else:
                resume(parent)
    except (RotationError, ValueError, OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
        # No raw error paths, key contents or OpenSSL stderr in operational logs.
        message = str(exc) if isinstance(exc, RotationError) else "Unsafe state path or I/O failure"
        print(f"TLS operation refused: {message}", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
