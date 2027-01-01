#!/usr/bin/env python3
"""Offline control-plane snapshot export/import (Linux only). Never print data."""
import argparse
import base64
import binascii
import contextlib
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys

FORMAT = "bloodk8s-backup-v2"
LEGACY_FORMAT = "bloodk8s-backup-v1"
ENCRYPTED_FORMAT = "bloodk8s-backup-v3-encrypted-local"
MARKER_V3 = b"bloodk8s-state-v3-encrypted"
CONTEXT = "cluster.encryption"
KEYRING = "storage.keys"
ENCRYPTION_FILES = (CONTEXT, KEYRING)
CONTEXT_PREFIX = b"bloodk8s-local-encrypted-v1:"
KEY_ID = re.compile(rb"[0-9a-f]{32}")
MAX_KEYS = 8
NATIVE_BINARY = Path(__file__).resolve().parents[1] / "bin/bloodk8s"
MARKER_V1 = b"bloodk8s-state-v1"
MARKER_V2 = b"bloodk8s-state-v2"
SNAPSHOT_FORMAT = "bloodk8s-snapshot-v2"
FILES = ("cluster.json", "cluster.initialized", "auth.token", "api.crt", "api.key")
IDENTITY = FILES[1:]
READERS = "auth.readers"
LABEL = rb"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
READER_ROW = re.compile(rb"(" + LABEL + rb") (" + LABEL + rb"|---|--|-) ([0-9a-f]{64})(?: ([1-9][0-9]{0,9}))?")
MAX_READER_POLICY = 13200
MAX_READER_EXPIRY = 4102444800
MAX_SNAPSHOT = 128 * 1024 * 1024
MAX_BUNDLE = 180 * 1024 * 1024
MAX_CMS = MAX_BUNDLE + 64 * 1024
# CMS ContentInfo authenticated-enveloped data OID (RFC 5083).
AUTH_ENVELOPED_OID = bytes.fromhex("060b2a864886f70d0109100117")
MAX_CREDENTIAL = 64 * 1024
MAX_REV = (1 << 64) - 1
CLOEXEC = os.O_CLOEXEC
NOFOLLOW = os.O_NOFOLLOW
DIRECTORY = os.O_DIRECTORY


class BackupError(Exception):
    pass


def require(ok, message):
    if not ok:
        raise BackupError(message)


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON field")
        result[key] = value
    return result


def unsafe_number(_):
    raise BackupError("Non-finite JSON number")


def decode_json(data):
    return json.loads(data, object_pairs_hook=strict_object, parse_constant=unsafe_number)


def normalize(path):
    require(".." not in Path(path).parts, "Parent traversal is forbidden")
    absolute = Path(os.path.abspath(path))
    require(absolute != Path("/"), "Refusing filesystem root")
    require(absolute == absolute.resolve(strict=False), "Symlink paths are forbidden")
    return absolute


def owner_mode(info, mode):
    return info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == mode


def check_file(info):
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and owner_mode(info, 0o600),
            "Expected an owner-only regular file (0600, no hard links)")


@contextlib.contextmanager
def directory(path, private=False):
    fd = os.open(path, os.O_RDONLY | DIRECTORY | NOFOLLOW | CLOEXEC)
    try:
        info = os.fstat(fd)
        if private:
            require(owner_mode(info, 0o700), "State directory must be owned by caller and mode 0700")
        else:
            require(info.st_uid == os.geteuid() and not (info.st_mode & 0o022),
                    "Parent directory must be owned by caller and not group/world writable")
        yield fd
    finally:
        os.close(fd)


def exists(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


@contextlib.contextmanager
def locks(fd):
    with contextlib.ExitStack() as stack:
        for name in ("cluster.lock", "tls.lock", "auth-readers.lock"):
            lock = os.open(name, os.O_RDWR | os.O_CREAT | NOFOLLOW | CLOEXEC | os.O_NONBLOCK,
                           0o600, dir_fd=fd)
            stack.callback(os.close, lock)
            check_file(os.fstat(lock))
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise BackupError("Control plane or TLS provisioning is active; stop it first") from exc
        yield


def read_file(fd, name, limit):
    handle = os.open(name, os.O_RDONLY | NOFOLLOW | CLOEXEC | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(handle, "rb") as source:
        before = os.fstat(source.fileno())
        check_file(before)
        require(before.st_size <= limit, "Input exceeds backup size limit")
        data = source.read(limit + 1)
        after = os.fstat(source.fileno())
        require(len(data) <= limit and len(data) == before.st_size and
                before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns,
                "Input changed while reading")
        return data


@contextlib.contextmanager
def key_file(path, private):
    # Pass already-open descriptors to OpenSSL. No key/passphrase contents in
    # argv, environment, shell expansion, or a temporary plaintext file.
    with directory(path.parent) as parent:
        fd = os.open(path.name, os.O_RDONLY | NOFOLLOW | CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
        try:
            info = os.fstat(fd)
            mode = stat.S_IMODE(info.st_mode)
            allowed = (0o400, 0o600) if private else (0o400, 0o444, 0o600, 0o644)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                    info.st_uid == os.geteuid() and mode in allowed and
                    0 < info.st_size <= MAX_CREDENTIAL,
                    "Invalid recipient credential file permissions or size")
            yield fd
        finally:
            os.close(fd)


def authenticated_cms(data):
    # Only dispatch canonical DER ContentInfo with AuthEnvelopedData. OpenSSL
    # handles the actual ASN.1 structure, algorithm selection and authentication.
    # Reject an attacker-supplied unauthenticated CMS EnvelopedData (e.g., CBC)
    # before any decryption, even if it contains a syntactically valid bundle.
    if len(data) < 16 or data[0] != 0x30:
        return False
    size = data[1]
    pos = 2
    if size & 0x80:
        count = size & 0x7f
        if not 1 <= count <= 4 or len(data) < pos + count or data[pos] == 0:
            return False
        size = int.from_bytes(data[pos:pos + count], "big")
        if size < 128:
            return False
        pos += count
    return size == len(data) - pos and data[pos:pos + len(AUTH_ENVELOPED_OID)] == AUTH_ENVELOPED_OID


def cms(args, data, fds):
    try:
        return subprocess.run(
            ["openssl", "cms", *args], input=data, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, pass_fds=tuple(fds), check=True, timeout=120
        ).stdout
    except (subprocess.SubprocessError, OSError) as exc:
        # A failed process can have produced unauthenticated plaintext on stdout.
        # Never consume or report it. Only return complete successful output.
        raise BackupError("CMS encryption/decryption failed; check credentials and integrity") from exc


def assert_independent_recipient(fd, cluster_cert):
    # Use the same opened descriptor for comparison and actual wrapping.
    recipient = os.read(fd, MAX_CREDENTIAL + 1)
    require(len(recipient) <= MAX_CREDENTIAL, "Recipient certificate exceeds size limit")
    os.lseek(fd, 0, os.SEEK_SET)
    require(quiet_openssl(["x509", "-pubkey", "-noout"], recipient) !=
            quiet_openssl(["x509", "-pubkey", "-noout"], cluster_cert),
            "Encrypted backup requires an independent recipient key, not a cluster TLS key")


def encrypt_bundle(data, cert, cluster_cert=None):
    with key_file(cert, private=False) as cert_fd:
        # Existing local caller passes a single PEM certificate. Remote
        # export may require independence from API, etcd client and CA keys.
        certificates = ((cluster_cert,) if isinstance(cluster_cert, bytes)
                        else (cluster_cert or ()))
        for certificate in certificates:
            assert_independent_recipient(cert_fd, certificate)
        encrypted = cms(
            ["-encrypt", "-binary", "-aes-256-gcm", "-outform", "DER",
             "-recip", f"/proc/self/fd/{cert_fd}", "-keyopt", "rsa_padding_mode:oaep",
             "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256"],
            data, [cert_fd]
        )
    require(authenticated_cms(encrypted) and len(encrypted) <= MAX_CMS,
            "Invalid encrypted backup envelope")
    return encrypted


def decrypt_bundle(data, cert, key, pass_file):
    require(authenticated_cms(data), "Expected authenticated CMS backup (DER)")
    with contextlib.ExitStack() as stack:
        cert_fd = stack.enter_context(key_file(cert, private=False))
        key_fd = stack.enter_context(key_file(key, private=True))
        descriptors = [cert_fd, key_fd]
        # An empty passin disables interactive prompt for unencrypted PEM keys.
        password = "pass:"
        if pass_file is not None:
            pass_fd = stack.enter_context(key_file(pass_file, private=True))
            descriptors.append(pass_fd)
            password = f"fd:{pass_fd}"
        plain = cms(
            ["-decrypt", "-binary", "-inform", "DER", "-recip", f"/proc/self/fd/{cert_fd}",
             "-inkey", f"/proc/self/fd/{key_fd}", "-passin", password], data, descriptors
        )
    require(len(plain) <= MAX_BUNDLE, "Decrypted backup exceeds size limit")
    return plain


def separate_credentials(state, backup, *paths):
    present = [p for p in paths if p is not None]
    require(len(set(present)) == len(present), "Recipient files must be distinct")
    require(all(p != state and state not in p.parents and p != backup for p in present),
            "Keep recipient credentials separate from cluster state and backup file")


def stage(fd, data):
    name = ".backup-" + secrets.token_hex(16)
    handle = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW | CLOEXEC,
                     0o600, dir_fd=fd)
    try:
        with os.fdopen(handle, "wb") as target:
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
        return name
    except BaseException:
        os.unlink(name, dir_fd=fd)
        raise


def publish_file(fd, name, data, replace=False):
    tmp = stage(fd, data)
    try:
        if replace:
            # Existing snapshot may be corrupt, but must still be a safe file.
            if exists(fd, name):
                check_file(os.stat(name, dir_fd=fd, follow_symlinks=False))
            os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        else:
            rename_noreplace(fd, tmp, name)
        os.fsync(fd)
    finally:
        if exists(fd, tmp):
            os.unlink(tmp, dir_fd=fd)
            os.fsync(fd)


MESH_ACK_RECORD = "meshacks"
MESH_ACK_OBJECT = "BloodMeshAck"
MESH_ACK_FIELDS = {"clusterID", "meshGeneration", "nodeUID", "enrollmentUid",
                   "enrollmentGeneration", "epoch", "receiptDigest", "sequence",
                   "observedUnixSeconds", "leaseUntilUnixSeconds"}
MESH_ACK_SEQUENCE_MAX = (1 << 53) - 1


def validate_mesh_ack_record(record, value):
    # Plain/legacy snapshot validation mirrors native record shape and the
    # retained ACK transition floor. Historical leases may be expired or
    # invalidated by newer enrollment/ledger state; do not revive them here.
    if record["kind"] != MESH_ACK_RECORD and value.get("kind") != MESH_ACK_OBJECT:
        return
    name = record["name"]
    require(record["kind"] == MESH_ACK_RECORD and value.get("kind") == MESH_ACK_OBJECT
            and record["namespace_"] == "" and name != "bloodk8s"
            and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", name)
            and set(value) == {"kind", "metadata", "spec"}
            and set(value["metadata"]) == {"name", "uid", "resourceVersion"},
            "Invalid mesh ACK identity")
    spec = value.get("spec")
    require(isinstance(spec, dict) and set(spec) == MESH_ACK_FIELDS, "Invalid mesh ACK shape")
    for field in ("clusterID", "epoch", "receiptDigest"):
        require(isinstance(spec[field], str) and re.fullmatch(r"[0-9a-f]{64}", spec[field]),
                "Invalid mesh ACK digest or epoch")
    for field in ("nodeUID", "enrollmentUid"):
        require(isinstance(spec[field], str) and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?", spec[field]),
                "Invalid mesh ACK node identity")
    for field, maximum in (("meshGeneration", 508), ("enrollmentGeneration", MESH_ACK_SEQUENCE_MAX),
                           ("sequence", MESH_ACK_SEQUENCE_MAX), ("observedUnixSeconds", MAX_REV),
                           ("leaseUntilUnixSeconds", MAX_REV)):
        require(type(spec[field]) is int and 0 < spec[field] <= maximum, "Invalid mesh ACK counter")
    require(0 < spec["leaseUntilUnixSeconds"] - spec["observedUnixSeconds"] <= 30,
            "Invalid mesh ACK bounded lease")


def validate_mesh_ack_transition(event, record, previous):
    if record["kind"] != MESH_ACK_RECORD:
        return
    b = record["value"]["spec"]
    if event["action"] == "ADDED":
        require(b["sequence"] == 1, "Invalid initial mesh ACK sequence")
        return
    require(event["action"] == "MODIFIED" and previous is not None,
            "Mesh ACK sequence floor cannot be deleted")
    a = previous["value"]["spec"]
    require(a["clusterID"] == b["clusterID"] and b["meshGeneration"] >= a["meshGeneration"]
            and b["observedUnixSeconds"] >= a["observedUnixSeconds"], "Mesh ACK regressed")
    identity = ("nodeUID", "enrollmentUid", "enrollmentGeneration", "epoch")
    if all(a[k] == b[k] for k in identity):
        require(b["sequence"] == a["sequence"] + 1 and
                (a["meshGeneration"] != b["meshGeneration"] or a["receiptDigest"] == b["receiptDigest"]),
                "Mesh ACK sequence or digest regressed")
    else:
        require(b["meshGeneration"] > a["meshGeneration"] and b["sequence"] == 1
                and a["nodeUID"] != b["nodeUID"] and a["epoch"] != b["epoch"]
                and (a["enrollmentUid"] != b["enrollmentUid"] or b["enrollmentGeneration"] > a["enrollmentGeneration"]),
                "Mesh ACK replacement did not fence prior identity")


NODE_ENROLLMENTS = "nodeenrollments"
NODE_SESSIONS = "nodeagents"
NODE_OBJECTS = {NODE_ENROLLMENTS: "BloodNodeEnrollment", NODE_SESSIONS: "BloodNodeSession"}
NODE_MAX_SEQUENCE = (1 << 53) - 1
NODE_MAX_ENROLLMENTS = 128
NODE_TRANSPORT = {"transportIPv4", "transportPublicKey", "transportPort"}
NODE_OBSERVATION = {"runtimeReady", "networkReady", "cpuMilli", "memoryBytes", "pods"}


def node_hex(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def valid_node_transport(spec):
    if not NODE_TRANSPORT.intersection(spec):
        return True
    if not NODE_TRANSPORT <= set(spec):
        return False
    ip, key, port = (spec["transportIPv4"], spec["transportPublicKey"], spec["transportPort"])
    if not isinstance(ip, str) or not isinstance(key, str) or not (type(port) is int and 1 <= port <= 65535):
        return False
    parts = ip.split(".")
    if len(parts) != 4 or any(not re.fullmatch(r"0|[1-9][0-9]{0,2}", p) or int(p)>255 for p in parts):
        return False
    a,b,c,d=map(int,parts)
    if not (0<a<224 and a!=127 and (a,b)!=(169,254) and (a,b)!=(10,244) and (a,b,c)!=(10,96,0) and 0<d<255):
        return False
    try:
        raw=base64.b64decode(key,validate=True)
        return len(raw)==32 and any(raw) and base64.b64encode(raw).decode("ascii")==key
    except (ValueError,binascii.Error):
        return False


def validate_node_record(record,value):
    kind=record["kind"]
    if kind not in NODE_OBJECTS and value.get("kind") not in NODE_OBJECTS.values():
        return
    require(kind in NODE_OBJECTS and value.get("kind")==NODE_OBJECTS[kind] and record["namespace_"]=="" and
            record["name"]!="bloodk8s" and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",record["name"]) and
            set(value["metadata"])=={"name","uid","resourceVersion"},"Invalid node identity metadata")
    spec=value.get("spec")
    require(isinstance(spec,dict),"Invalid node identity spec")
    if kind==NODE_ENROLLMENTS:
        require(set(value)=={"kind","metadata","spec"} and
                set(spec) in ({"fingerprint","generation","active"},{"fingerprint","generation","active"}|NODE_TRANSPORT) and
                node_hex(spec["fingerprint"]) and type(spec["generation"]) is int and 0<spec["generation"]<=NODE_MAX_SEQUENCE and
                type(spec["active"]) is bool and valid_node_transport(spec),"Invalid node enrollment")
        return
    require(set(value)=={"kind","metadata","spec","status"} and
            set(spec)=={"epoch","enrollmentGeneration","enrollmentUid","registrationNonce","previousEpoch"} and
            node_hex(spec["epoch"]) and node_hex(spec["registrationNonce"]) and
            spec["previousEpoch"]!=spec["epoch"] and (spec["previousEpoch"]=="" or node_hex(spec["previousEpoch"])) and
            isinstance(spec["enrollmentUid"],str) and bool(spec["enrollmentUid"]) and
            type(spec["enrollmentGeneration"]) is int and 0<spec["enrollmentGeneration"]<=NODE_MAX_SEQUENCE,"Invalid node session identity")
    status=value.get("status")
    require(isinstance(status,dict) and set(status)=={"sequence","lastHeartbeatUnixSeconds","observed"} and
            type(status["sequence"]) is int and 0<=status["sequence"]<=NODE_MAX_SEQUENCE and
            type(status["lastHeartbeatUnixSeconds"]) is int and 0<=status["lastHeartbeatUnixSeconds"]<=MAX_REV,
            "Invalid node session sequence")
    obs=status["observed"]
    if status["sequence"]==0:
        require(status["lastHeartbeatUnixSeconds"]==0 and obs is None,"Invalid initial node session observation")
    else:
        require(status["lastHeartbeatUnixSeconds"]>0 and isinstance(obs,dict) and set(obs)==NODE_OBSERVATION and
                all(type(obs[k]) is bool for k in ("runtimeReady","networkReady")) and
                all(type(obs[k]) is int and 0<=obs[k]<=maximum for k,maximum in
                    (("cpuMilli",1000000000),("memoryBytes",1125899906842624),("pods",10000))),
                "Invalid node heartbeat observation")


def validate_node_transition(event,record,previous):
    kind=record["kind"]
    if kind not in NODE_OBJECTS:return
    value=record["value"];b=value["spec"]
    if event["action"]=="ADDED":
        if kind==NODE_ENROLLMENTS:
            require(b["generation"]==1 and b["active"],"Invalid initial enrollment generation")
        else:
            require(value["status"]["sequence"]==0 and b["previousEpoch"]=="","Invalid initial node session")
        return
    require(event["action"]=="MODIFIED" and previous is not None,"Node identity history cannot be deleted")
    old=previous["value"];a=old["spec"]
    if kind==NODE_ENROLLMENTS:
        require(b["generation"]==a["generation"]+1,"Node enrollment generation regressed or skipped")
        if not b["active"]:
            require(a["active"] and all(a.get(k)==b.get(k) for k in {"fingerprint"}|NODE_TRANSPORT),"Invalid node revocation")
        return
    x,y=old["status"],value["status"]
    require(a["enrollmentUid"]==b["enrollmentUid"] and b["enrollmentGeneration"]>=a["enrollmentGeneration"],"Node enrollment identity regressed")
    if a["epoch"]==b["epoch"]:
        require(a==b and y["sequence"]==x["sequence"]+1 and y["lastHeartbeatUnixSeconds"]>=x["lastHeartbeatUnixSeconds"],"Node heartbeat regressed")
    else:
        require(y["sequence"]==0 and a["registrationNonce"]!=b["registrationNonce"] and
                b["previousEpoch"]==(a["epoch"] if a["enrollmentGeneration"]==b["enrollmentGeneration"] else ""),
                "Node registration did not fence prior epoch")


def validate_node_current(records):
    enroll={r["name"]:r["value"] for r in records if r["kind"]==NODE_ENROLLMENTS}
    require(len(enroll)<=NODE_MAX_ENROLLMENTS,"Too many node enrollments")
    used_fp=set();used_ip=set();used_key=set()
    for v in enroll.values():
        spec=v["spec"]
        if not spec["active"]:continue
        require(spec["fingerprint"] not in used_fp,"Duplicate active enrolled fingerprint")
        used_fp.add(spec["fingerprint"])
        if "transportIPv4" in spec:
            require(spec["transportIPv4"] not in used_ip and spec["transportPublicKey"] not in used_key,"Duplicate active transport identity")
            used_ip.add(spec["transportIPv4"]);used_key.add(spec["transportPublicKey"])
    for r in records:
        if r["kind"]!=NODE_SESSIONS:continue
        spec=r["value"]["spec"];e=enroll.get(r["name"])
        require(e is not None and e["metadata"]["uid"]==spec["enrollmentUid"],"Node session enrollment missing or mismatched")
        current=e["spec"]
        require(spec["enrollmentGeneration"]<=current["generation"] and
                (current["active"] or spec["enrollmentGeneration"]<current["generation"]),"Node session enrollment generation invalid")


ATTEMPT_ANNOTATION = "bloodk8s.io/node-container-attempts"
TERMINAL_ANNOTATION = "bloodk8s.io/node-terminal-proof"
REPORT_ANNOTATION = "bloodk8s.io/node-report-sequence"
BIND_UID_ANNOTATION = "bloodk8s.io/binding-node-uid"
BIND_EPOCH_ANNOTATION = "bloodk8s.io/binding-node-epoch"
SANDBOX_ANNOTATION = "bloodk8s.io/node-sandbox-proof"
EMPTY_LOG_DIGEST = hashlib.sha256(b"").hexdigest()


def canonical_counter(value, maximum=MAX_REV):
    return isinstance(value,str) and re.fullmatch(r"[1-9][0-9]{0,19}",value) is not None and int(value)<=maximum


def worker_annotations(pod):
    annotations=pod["metadata"].get("annotations")
    return annotations if isinstance(annotations,dict) else {}


def worker_container_names(pod):
    spec=pod.get("spec")
    require(isinstance(spec,dict),"Invalid worker Pod spec")
    containers=spec.get("containers")
    require(isinstance(containers,list) and 1<=len(containers)<=32 and
            all(isinstance(c,dict) and isinstance(c.get("name"),str) and
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",c["name"]) for c in containers),
            "Invalid worker container identities")
    names=[c["name"] for c in containers]
    require(len(set(names))==len(names),"Duplicate worker container identity")
    return names


def worker_statuses(pod):
    status=pod.get("status") or {}
    require(isinstance(status,dict),"Invalid worker status")
    statuses=status.get("containerStatuses") or []
    require(isinstance(statuses,list) and all(isinstance(c,dict) for c in statuses),"Invalid worker container status")
    return statuses


def worker_report_seq(annotations):
    if REPORT_ANNOTATION not in annotations:return 0
    raw=annotations[REPORT_ANNOTATION]
    require(canonical_counter(raw,NODE_MAX_SEQUENCE),"Invalid worker report sequence")
    return int(raw)


def worker_attempt_floors(pod):
    names=worker_container_names(pod);a=worker_annotations(pod);statuses=worker_statuses(pod)
    def legacy(name):
        c=next((c for c in statuses if c.get("name")==name),{})
        count=c.get("restartCount",0);cid=c.get("containerID","")
        # Native legacy selection defaults malformed optional fields to zero/empty.
        count=count if type(count) is int and count>=0 else 0
        cid=cid if isinstance(cid,str) else ""
        return count,cid
    if ATTEMPT_ANNOTATION not in a:
        seq=worker_report_seq(a)
        result=[]
        for name in names:
            count,cid=legacy(name);last=cid.removeprefix("containerd://") if cid.startswith("containerd://") else ""
            require(count<=1000000 and (not cid or node_hex(last)),"Invalid legacy worker attempt")
            result.append((name,count,bool(cid or count or seq),last))
        return result
    raw=a[ATTEMPT_ANNOTATION]
    require(isinstance(raw,str) and len(raw.encode())<=16384,"Invalid worker attempt proof")
    rows=decode_json(raw)
    require(isinstance(rows,list) and len(rows)==len(names),"Invalid worker attempt shape")
    result=[]
    for name in names:
        matching=[r for r in rows if isinstance(r,dict) and r.get("name")==name]
        require(len(matching)==1,"Invalid worker attempt identity")
        row=matching[0]
        require(set(row)=={"name","restartCount","observedContainer","lastContainerId"} and
                type(row["restartCount"]) is int and 0<=row["restartCount"]<=1000000 and
                type(row["observedContainer"]) is bool and
                isinstance(row["lastContainerId"],str) and (row["lastContainerId"]=="" or node_hex(row["lastContainerId"])) and
                (row["observedContainer"] or (row["restartCount"]==0 and row["lastContainerId"]=="")),"Invalid worker attempt fields")
        count,actual=legacy(name)
        require(count<=row["restartCount"] and (not actual or
                (row["observedContainer"] and actual=="containerd://"+row["lastContainerId"] and count==row["restartCount"])),
                "Worker attempt floor differs from observed status")
        result.append((name,row["restartCount"],row["observedContainer"],row["lastContainerId"]))
    return result


def validate_terminal_proof(pod):
    a=worker_annotations(pod)
    if TERMINAL_ANNOTATION not in a:return None
    raw=a[TERMINAL_ANNOTATION]
    require(isinstance(raw,str),"Invalid terminal worker proof")
    proof=decode_json(raw)
    require(isinstance(proof,dict) and set(proof)=={"podUID","nodeUID","epoch","meshGeneration","sandboxId","podIP",
            "observedUnixSeconds","sequence","assignmentRV","runtimeSpecDigest","containers","cleanup"} and
            pod.get("kind")=="Pod" and pod.get("apiVersion")=="v1","Invalid terminal worker proof shape")
    meta=pod["metadata"];spec=pod.get("spec") or {};status=pod.get("status") or {}
    require(isinstance(spec,dict) and isinstance(status,dict) and
            isinstance(spec.get("nodeName"),str) and spec["nodeName"]!="bloodk8s" and
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",spec["nodeName"]),
            "Invalid terminal worker binding")
    for key,expected in (("podUID",meta.get("uid")),("nodeUID",a.get(BIND_UID_ANNOTATION))):
        val=proof[key]
        require(isinstance(val,str) and val==expected and val.startswith("bloodk8s-") and
                canonical_counter(val.removeprefix("bloodk8s-")),"Invalid terminal UID")
    require(proof["epoch"]==a.get(BIND_EPOCH_ANNOTATION) and node_hex(proof["epoch"]) and
            node_hex(proof["sandboxId"]) and node_hex(proof["runtimeSpecDigest"]),
            "Invalid terminal identity/digest")
    require(SANDBOX_ANNOTATION not in a or a[SANDBOX_ANNOTATION] is None,"Terminal proof cannot retain live sandbox proof")
    require(canonical_counter(proof["assignmentRV"]) and canonical_counter(meta.get("resourceVersion")) and
            int(proof["assignmentRV"])<int(meta["resourceVersion"]) and
            type(proof["sequence"]) is int and 0<proof["sequence"]<=NODE_MAX_SEQUENCE and
            proof["sequence"]==worker_report_seq(a) and type(proof["meshGeneration"]) is int and
            0<proof["meshGeneration"]<=MAX_REV and type(proof["observedUnixSeconds"]) is int and
            0<proof["observedUnixSeconds"]<=MAX_REV,"Invalid terminal report counters")
    ip=proof["podIP"]
    require(isinstance(ip,str) and re.fullmatch(r"10\.244\.[1-9][0-9]{0,2}\.[1-9][0-9]{0,2}",ip) and
            1<=int(ip.split(".")[2])<=254 and 2<=int(ip.split(".")[3])<=254,"Invalid terminal Pod IP")
    floors=worker_attempt_floors(pod);containers=proof["containers"];statuses=worker_statuses(pod)
    require(isinstance(containers,list) and len(containers)==len(floors)==len(statuses),"Invalid terminal container inventory")
    failed=False
    by_name={}
    for name,count,observed,last in floors:
        matches=[c for c in containers if isinstance(c,dict) and c.get("name")==name]
        actual=[c for c in statuses if c.get("name")==name]
        require(len(matches)==len(actual)==1,"Invalid terminal container identity")
        c=matches[0];s=actual[0]
        require(set(c)=={"name","containerId","attempt","exitCode"} and observed and node_hex(last) and c["containerId"]==last and
                type(c["attempt"]) is int and c["attempt"]==count and type(c["exitCode"]) is int and 0<=c["exitCode"]<=255 and
                s.get("containerID")=="containerd://"+last and type(s.get("restartCount")) is int and s["restartCount"]==count and
                s.get("ready") is False and isinstance(s.get("state"),dict) and isinstance(s["state"].get("terminated"),dict) and
                type(s["state"]["terminated"].get("exitCode")) is int and s["state"]["terminated"]["exitCode"]==c["exitCode"],
                "Terminal descriptor differs from actual observed identity")
        failed=failed or c["exitCode"]!=0;by_name[name]=c
    require((spec.get("restartPolicy")=="Never" or (spec.get("restartPolicy")=="OnFailure" and not failed)) and
            status.get("phase")==("Failed" if failed else "Succeeded"),"Invalid terminal policy/phase")
    cleanup=proof["cleanup"];require(isinstance(cleanup,dict),"Invalid terminal cleanup")
    if cleanup.get("state")=="Pending":
        require(set(cleanup)=={"state"} and status.get("podIP")==ip and status.get("podIPs")==[{"ip":ip}],
                "Invalid pending terminal cleanup")
        return proof
    require(set(cleanup)=={"state","observedUnixSeconds","logs","retentionConfirmed"} and cleanup["state"]=="Complete" and
            type(cleanup["retentionConfirmed"]) is bool and
            type(cleanup["observedUnixSeconds"]) is int and proof["observedUnixSeconds"]<=cleanup["observedUnixSeconds"]<=MAX_REV and
            status.get("podIP") is None and status.get("podIPs") is None,"Invalid completed terminal cleanup")
    logs=cleanup["logs"];require(isinstance(logs,list) and len(logs)==len(containers),"Invalid terminal retained logs")
    for name,c in by_name.items():
        matches=[l for l in logs if isinstance(l,dict) and l.get("name")==name]
        require(len(matches)==1,"Invalid retained log identity")
        l=matches[0]
        require(set(l)=={"name","containerId","attempt","logDigest","logBytes","truncated"} and
                l["containerId"]==c["containerId"] and type(l["attempt"]) is int and l["attempt"]==c["attempt"] and
                node_hex(l["logDigest"]) and type(l["logBytes"]) is int and 0<=l["logBytes"]<=65536 and type(l["truncated"]) is bool and
                (l["logBytes"]>0 or (not l["truncated"] and l["logDigest"]==EMPTY_LOG_DIGEST)),"Invalid retained log descriptor")
    return proof


def validate_worker_pod_record(record,value):
    if record["kind"]!="pods":return
    a=worker_annotations(value)
    if ATTEMPT_ANNOTATION in a:
        spec=value.get("spec") or {};name=spec.get("nodeName")
        require(isinstance(name,str) and name!="bloodk8s" and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",name) and
                isinstance(a.get(BIND_UID_ANNOTATION),str) and bool(a[BIND_UID_ANNOTATION]) and node_hex(a.get(BIND_EPOCH_ANNOTATION)),
                "Invalid worker attempt binding")
        worker_attempt_floors(value)
    validate_terminal_proof(value)


def validate_worker_pod_transition(event,record,previous):
    if record["kind"]!="pods":return
    p=record["value"];b=worker_annotations(p);terminal=validate_terminal_proof(p)
    if event["action"]=="ADDED":
        require(terminal is None and ATTEMPT_ANNOTATION not in b,"New Pod cannot inherit worker proof")
        return
    old=previous["value"];a=worker_annotations(old)
    if ATTEMPT_ANNOTATION in a or ATTEMPT_ANNOTATION in b:
        require(ATTEMPT_ANNOTATION in b and all(a.get(k)==b.get(k) for k in (BIND_UID_ANNOTATION,BIND_EPOCH_ANNOTATION)),
                "Worker attempt binding regressed")
        floors1,floors2=worker_attempt_floors(old),worker_attempt_floors(p)
        require(len(floors1)==len(floors2),"Worker container inventory changed")
        for (an,ac,ao,aid),(bn,bc,bo,bid) in zip(floors1,floors2):
            require(an==bn and bc>=ac and (not ao or bo) and
                    (not aid or (bool(bid) and ((aid==bid and ac==bc) or (aid!=bid and bc>ac)))),"Worker attempt floor regressed")
    prior=validate_terminal_proof(old)
    if prior is None:
        require(terminal is None or (terminal["cleanup"]["state"]=="Pending" and
                terminal["assignmentRV"]==old["metadata"]["resourceVersion"] and
                (old.get("status") or {}).get("phase") not in ("Succeeded","Failed")),"Invalid first terminal transition")
    else:
        require(terminal is not None,"Terminal proof removed")
        if event["action"]=="DELETED":
            require(prior["cleanup"]["state"]=="Complete" and prior["cleanup"]["retentionConfirmed"] is True and terminal==prior,
                    "Unconfirmed terminal cleanup cannot be deleted")
        if prior!=terminal:
            require({k:v for k,v in prior.items() if k!="cleanup"}=={k:v for k,v in terminal.items() if k!="cleanup"} and
                    ((prior["cleanup"]["state"]=="Pending" and terminal["cleanup"]["state"]=="Complete" and
                      terminal["cleanup"]["retentionConfirmed"] is False) or
                     (prior["cleanup"]["state"]==terminal["cleanup"]["state"]=="Complete" and
                      prior["cleanup"]["retentionConfirmed"] is False and terminal["cleanup"]["retentionConfirmed"] is True and
                      {k:v for k,v in prior["cleanup"].items() if k!="retentionConfirmed"}==
                      {k:v for k,v in terminal["cleanup"].items() if k!="retentionConfirmed"})),"Terminal proof changed or regressed")


WORKER_HISTORY_KINDS = {"nodeenrollments", "nodeagents", "nodecapabilities",
                        "meshledgers", "meshacks", "workerattempts"}
WORKER_HISTORY_OBJECTS = {"BloodNodeEnrollment", "BloodNodeSession", "BloodNodeCapability",
                          "BloodMeshLedger", "BloodMeshAck", "BloodWorkerAttempt"}
WORKER_ANNOTATIONS = {"bloodk8s.io/binding-node-epoch", "bloodk8s.io/node-report-sequence",
                      "bloodk8s.io/node-sandbox-proof", "bloodk8s.io/worker-health-probe",
                      "bloodk8s.io/worker-attempt-floor", ATTEMPT_ANNOTATION, TERMINAL_ANNOTATION}


def worker_history(record):
    """Historical remote worker authority cannot be revived by local rewind.
    A built-in standalone bloodk8s Node and its local Pod binding are allowed.
    Check current/retained event/previous records, not merely current objects.
    """
    kind, value = record["kind"], record["value"]
    obj = value.get("kind", "")
    if kind in WORKER_HISTORY_KINDS or kind.startswith(("worker","mesh")) or (kind.startswith("node") and kind!="nodes") or obj in WORKER_HISTORY_OBJECTS or (
            isinstance(obj, str) and obj.startswith(("BloodNode", "BloodMesh", "BloodWorker"))):
        return True
    if kind == "nodes" or obj == "Node":
        return record["name"] != "bloodk8s"
    if kind == "pods" or obj == "Pod":
        spec = value.get("spec")
        annotations = value["metadata"].get("annotations")
        spec = {} if spec is None else spec
        annotations = {} if annotations is None else annotations
        if not isinstance(spec, dict) or not isinstance(annotations, dict):
            return True
        node = spec.get("nodeName")
        node = "" if node is None else node
        if node not in ("", "bloodk8s") or WORKER_ANNOTATIONS.intersection(annotations):
            return True
        if "bloodk8s.io/binding-node-uid" in annotations and node != "bloodk8s":
            return True
    return False


def require_worker_free(record):
    require(not worker_history(record),
            "Local restore refuses retained worker identity/runtime history; coordinated reenrollment and recovery fencing required")


def record_revision(record):
    require(isinstance(record, dict) and all(isinstance(record.get(k), str)
                                             for k in ("kind", "namespace_", "name")) and
            bool(record["kind"]) and bool(record["name"]),
            "Invalid resource record")
    value = record.get("value")
    require(isinstance(value, dict) and isinstance(value.get("metadata"), dict),
            "Invalid resource metadata")
    # This parser is for legacy/plain snapshots only. Match the native store
    # policy even for retained deleted/previous history or disguised kinds.
    require(record["kind"] != "secrets" and value.get("kind") != "Secret",
            "Secret history requires authenticated encrypted storage")
    validate_mesh_ack_record(record, value)
    validate_node_record(record,value)
    validate_worker_pod_record(record,value)
    meta = value["metadata"]
    rev = meta.get("resourceVersion")
    require(not record["namespace_"] or meta.get("namespace") == record["namespace_"],
            "Resource namespace mismatch")
    require(meta.get("name") == record["name"] and isinstance(meta.get("uid"), str)
            and bool(meta["uid"]) and isinstance(rev, str) and re.fullmatch(r"[0-9]{1,20}", rev),
            "Invalid resource identity")
    return int(rev)


def validate_snapshot(raw, marker, restore_scope=False, worker_native_validation=None):
    data = decode_json(raw)
    if isinstance(data, dict) and data.get("format") == SNAPSHOT_FORMAT:
        require(set(data) == {"format", "sha256", "payload"} and
                isinstance(data["sha256"], str) and isinstance(data["payload"], str),
                "Invalid snapshot envelope")
        payload = data["payload"].encode("utf-8")
        require(hashlib.sha256(payload).hexdigest() == data["sha256"],
                "Snapshot checksum mismatch")
        data = decode_json(payload)
    else:
        require(marker == MARKER_V1, "Checksummed snapshot required by initialization marker")
        require(isinstance(data, dict) and set(data) == {"revision", "records", "events"},
                "Invalid legacy snapshot")
    require(isinstance(data, dict) and type(data.get("revision")) is int and
            0 <= data["revision"] <= MAX_REV and isinstance(data.get("records"), list) and
            isinstance(data.get("events"), list), "Invalid snapshot shape")
    rev = data["revision"]
    events = data["events"]
    require(len(events) == min(rev, 2048), "Invalid journal length")
    def key(record):
        return tuple(record[k] for k in ("kind", "namespace_", "name"))
    def uid(record):
        return record["value"]["metadata"]["uid"]

    latest = {}
    for i, event in enumerate(events, rev - len(events) + 1):
        require(isinstance(event, dict) and type(event.get("revision")) is int and
                event["revision"] == i and event.get("action") in ("ADDED", "MODIFIED", "DELETED")
                and record_revision(event.get("record")) == i, "Invalid journal revision")
        record = event["record"]
        previous = event.get("previous")
        if event["action"] == "ADDED":
            require(previous is None, "ADDED event must have no previous record")
        else:
            require(previous is not None and 0 < record_revision(previous) < i and
                    key(previous) == key(record) and uid(previous) == uid(record),
                    "Invalid previous event identity or revision")
        validate_mesh_ack_transition(event, record, previous)
        validate_node_transition(event,record,previous)
        validate_worker_pod_transition(event,record,previous)
        if worker_native_validation is not None:
            for r in (record,previous):
                if r is not None and r["kind"]=="pods" and ({ATTEMPT_ANNOTATION,TERMINAL_ANNOTATION}&set(worker_annotations(r["value"]))):
                    worker_native_validation[0]=True
        if record["kind"] in NODE_OBJECTS and key(record) in latest:
            require(previous==latest[key(record)]["record"],"Retained node identity history is discontinuous")
        if restore_scope:
            require_worker_free(record)
            if previous is not None:
                require_worker_free(previous)
        latest[key(record)] = event
    seen = {}
    uids = set()
    for resource in data["records"]:
        require(0 < record_revision(resource) <= rev, "Invalid snapshot resource revision")
        if restore_scope:
            require_worker_free(resource)
        if worker_native_validation is not None and resource["kind"]=="pods" and ({ATTEMPT_ANNOTATION,TERMINAL_ANNOTATION}&set(worker_annotations(resource["value"]))):
            worker_native_validation[0]=True
        resource_key = key(resource)
        require(resource_key not in seen and uid(resource) not in uids, "Duplicate resource identity or UID")
        seen[resource_key] = resource
        uids.add(uid(resource))
    validate_node_current(data["records"])
    # Retained last journal event must agree with materialized state. Older
    # current records may predate the bounded journal and need no event here.
    for resource_key, event in latest.items():
        if event["action"] == "DELETED":
            require(resource_key not in seen, "Deleted resource still present")
        else:
            require(seen.get(resource_key) == event["record"], "Current resource differs from latest journal event")
    return rev


def quiet_openssl(args, data):
    try:
        return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True, timeout=15).stdout
    except (subprocess.SubprocessError, OSError) as exc:
        raise BackupError("TLS certificate/key validation failed") from exc


def validate_readers(raw, admin):
    require(len(raw) <= MAX_READER_POLICY, "Reader policy exceeds size limit")
    if not raw:
        return
    require(raw.endswith(b"\n"), "Invalid reader policy")
    rows = raw[:-1].split(b"\n")
    require(len(rows) <= 64, "Too many reader credentials")
    names, tokens = set(), {admin.rstrip(b"\n")}
    for row in rows:
        match = READER_ROW.fullmatch(row)
        require(match is not None, "Invalid reader policy")
        name, _namespace, token, expiry = match.groups()
        require(expiry is None or 0 < int(expiry) <= MAX_READER_EXPIRY, "Invalid reader expiry")
        require(name != b"local" and name not in names and token not in tokens,
                "Duplicate or reserved reader credential")
        names.add(name)
        tokens.add(token)


def validate_storage_keyring(raw):
    require(raw.endswith(b"\n") and len(raw) <= 1024, "Invalid storage keyring")
    rows = raw[:-1].split(b"\n")
    require(2 <= len(rows) <= MAX_KEYS + 1 and rows[0].startswith(b"active "), "Invalid storage keyring")
    active = rows[0][7:]
    require(KEY_ID.fullmatch(active), "Invalid active key ID")
    keys = {}
    for row in rows[1:]:
        parts = row.split(b" ")
        require(len(parts) == 2 and KEY_ID.fullmatch(parts[0]) and parts[0] not in keys, "Invalid storage key row")
        key = base64.b64decode(parts[1], validate=True)
        require(len(key) == 32 and base64.b64encode(key) == parts[1], "Invalid storage key encoding")
        keys[parts[0]] = parts[1]
    require(active in keys, "Missing active key")
    return active, keys


def verify_native_encrypted(state, binary, restore_scope=False):
    # Native Blood verifies AEAD, logical snapshot invariants and exact context.
    # Revision is the only stdout field accepted; payload/credentials never
    # enter argv, temp plaintext snapshots or diagnostic output.
    try:
        command = "--verify-encrypted-local-restore" if restore_scope else "--verify-encrypted-snapshot"
        result = subprocess.run([str(binary), command], cwd=state,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=180, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise BackupError("Native encrypted snapshot restore validation failed (worker history requires coordinated recovery)"
                          if restore_scope else "Native encrypted snapshot authentication or validation failed") from exc
    require(re.fullmatch(rb"[0-9]{1,20}\n", result.stdout), "Invalid native snapshot verification response")
    rev = int(result.stdout)
    require(rev <= MAX_REV, "Invalid native snapshot revision")
    return rev


def validate_files(files, protected=False, worker_native_validation=None):
    require(set(FILES) <= set(files), "Missing backup files")
    marker = files["cluster.initialized"]
    encrypted = marker == MARKER_V3
    allowed = set(FILES) | {READERS}
    if encrypted:
        require(protected, "Encrypted local state requires authenticated CMS recipient protection")
        require(set(ENCRYPTION_FILES) <= set(files), "Incomplete encrypted storage identity")
        allowed |= set(ENCRYPTION_FILES)
        require(files[CONTEXT].startswith(CONTEXT_PREFIX) and
                KEY_ID.fullmatch(files[CONTEXT][len(CONTEXT_PREFIX):]), "Invalid encryption context")
        validate_storage_keyring(files[KEYRING])
    else:
        require(marker in (MARKER_V1, MARKER_V2), "Invalid initialization marker")
    require(set(files) <= allowed, "Unexpected backup files")
    require(len(files["cluster.json"]) <= MAX_SNAPSHOT, "Snapshot exceeds backup size limit")
    require(all(len(files[name]) <= MAX_CREDENTIAL for name in IDENTITY), "Credential exceeds backup size limit")
    require(re.fullmatch(rb"[0-9a-f]{64}\n", files["auth.token"]), "Invalid administrator credential")
    if READERS in files:
        validate_readers(files[READERS], files["auth.token"])
    cert = files["api.crt"]
    key = files["api.key"]
    require(quiet_openssl(["x509", "-pubkey", "-noout"], cert) ==
            quiet_openssl(["pkey", "-pubout", "-passin", "pass:"], key),
            "TLS certificate and key do not match")
    # Expiration is an operational recovery issue, not backup damage.
    check = quiet_openssl(["x509", "-noout", "-checkip", "127.0.0.1"], cert)
    require(b"does match certificate" in check, "TLS certificate does not cover loopback")
    return None if encrypted else validate_snapshot(files["cluster.json"], marker,worker_native_validation=worker_native_validation)


def package(files):
    return json.dumps({"format": ENCRYPTED_FORMAT if files["cluster.initialized"] == MARKER_V3 else FORMAT, "files": {
        name: {"sha256": hashlib.sha256(raw).hexdigest(),
               "data": base64.b64encode(raw).decode("ascii")}
        for name, raw in files.items()}}, separators=(",", ":")).encode("utf-8")


def unpack(data, protected=False):
    obj = decode_json(data)
    require(isinstance(obj, dict) and set(obj) == {"format", "files"} and
            obj["format"] in (FORMAT, LEGACY_FORMAT, ENCRYPTED_FORMAT) and isinstance(obj["files"], dict),
            "Unknown or invalid backup format")
    encrypted = obj["format"] == ENCRYPTED_FORMAT
    require(not encrypted or protected, "Encrypted local bundle must arrive through authenticated CMS")
    required = set(FILES) | (set(ENCRYPTION_FILES) if encrypted else set())
    allowed = required | ({READERS} if obj["format"] != LEGACY_FORMAT else set())
    require(required <= set(obj["files"]) <= allowed, "Unexpected or missing backup files")
    files = {}
    for name, entry in obj["files"].items():
        require(isinstance(entry, dict) and set(entry) == {"sha256", "data"} and
                isinstance(entry["data"], str) and isinstance(entry["sha256"], str),
                "Invalid backup entry")
        raw = base64.b64decode(entry["data"], validate=True)
        require(hashlib.sha256(raw).hexdigest() == entry["sha256"], "Backup checksum mismatch")
        files[name] = raw
    require((files["cluster.initialized"] == MARKER_V3) == encrypted, "Bundle format and state marker differ")
    validate_files(files, protected=protected)
    return files


def backup(state, output, encrypt_to=None, binary=NATIVE_BINARY):
    require(state not in output.parents and output != state, "Backup must live outside the state directory")
    separate_credentials(state, output, encrypt_to)
    with directory(output.parent) as target, directory(state, private=True) as source, locks(source):
        require(not exists(source, ".tls-rotation"), "Pending TLS rotation; complete recovery first")
        require(not exists(source, "cluster.backend") and not exists(source, "etcd.config.json"),
                "Remote etcd state requires dedicated etcd backup procedure")
        require(not exists(target, output.name), "Backup destination already exists")
        files = {name: read_file(source, name, MAX_SNAPSHOT if name == "cluster.json" else MAX_CREDENTIAL)
                 for name in FILES}
        if exists(source, READERS):
            files[READERS] = read_file(source, READERS, MAX_CREDENTIAL)
        encrypted = files["cluster.initialized"] == MARKER_V3
        present = [name for name in ENCRYPTION_FILES if exists(source, name)]
        require((encrypted and len(present) == len(ENCRYPTION_FILES)) or (not encrypted and not present),
                "Pending or incomplete encryption activation; backup refused")
        if encrypted:
            require(encrypt_to is not None, "Encrypted local state requires authenticated CMS export")
            files[CONTEXT] = read_file(source, CONTEXT, 128)
            files[KEYRING] = read_file(source, KEYRING, 1024)
        worker_native_validation=[False]
        rev = validate_files(files, protected=encrypt_to is not None,worker_native_validation=worker_native_validation)
        if encrypted:
            rev = verify_native_encrypted(state, binary)
        elif worker_native_validation[0]:
            # Native Blood must verify the exact RuntimeSpec digest and
            # complete admission profile against its own JSON encoding;
            # Python never substitutes a guessed canonicalization. This
            # existing offline native preflight is read-only and additionally
            # applies conservative encrypted-storage capacity bounds.
            try:
                result=subprocess.run([str(binary),"--check-local-encryption-source"],cwd=state,
                                      stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                                      timeout=180,check=True)
            except (OSError,subprocess.SubprocessError) as exc:
                raise BackupError("Native worker terminal/attempt history validation failed") from exc
            require(result.stdout==b"","Unexpected native worker history validation response")
        data = package(files)
        require(len(data) <= MAX_BUNDLE, "Bundle exceeds backup size limit")
        if encrypt_to is not None:
            data = encrypt_bundle(data, encrypt_to, files["api.crt"] if encrypted else None)
        publish_file(target, output.name, data)
    protection = "authenticated encrypted CMS" if encrypt_to is not None else "PLAINTEXT"
    print(f"Offline backup written (revision {rev}, {protection}); contains private credentials.")


def rename_noreplace(parent, old, new):
    # Linux atomic directory publication. Never fall back to an overwriting rename.
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        fn = libc.renameat2
    except AttributeError as exc:
        raise BackupError("Linux renameat2 required for safe restore") from exc
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    if fn(parent, os.fsencode(old), parent, os.fsencode(new), 1) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def restore_new(state, files, binary=NATIVE_BINARY, validate_only=False):
    with directory(state.parent) as parent:
        temp = ".restore-" + secrets.token_hex(16)
        os.mkdir(temp, 0o700, dir_fd=parent)
        fd = os.open(temp, os.O_RDONLY | DIRECTORY | NOFOLLOW | CLOEXEC, dir_fd=parent)
        published = False
        try:
            for name, raw in files.items():
                publish_file(fd, name, raw)
            os.fsync(fd)
            if files["cluster.initialized"] == MARKER_V3:
                verify_native_encrypted(state.parent / temp, binary, restore_scope=True)
            if not validate_only:
                rename_noreplace(parent, temp, state.name)
                published = True
                os.fsync(parent)
        finally:
            if not published:
                for name in os.listdir(fd):
                    os.unlink(name, dir_fd=fd)
                os.rmdir(temp, dir_fd=parent)
            os.close(fd)


def restore(state, input_file, replace, decrypt_cert=None, decrypt_key=None, pass_file=None, binary=NATIVE_BINARY):
    require(state not in input_file.parents and state != input_file,
            "Backup must live outside the state directory")
    require((decrypt_cert is None) == (decrypt_key is None) and
            (pass_file is None or decrypt_key is not None),
            "Provide both recipient certificate and private key for encrypted restore")
    separate_credentials(state, input_file, decrypt_cert, decrypt_key, pass_file)
    with directory(input_file.parent) as source:
        data = read_file(source, input_file.name, MAX_CMS if decrypt_key is not None else MAX_BUNDLE)
        if decrypt_key is not None:
            data = decrypt_bundle(data, decrypt_cert, decrypt_key, pass_file)
        files = unpack(data, protected=decrypt_key is not None)
    encrypted = files["cluster.initialized"] == MARKER_V3
    if not encrypted:
        validate_snapshot(files["cluster.json"], files["cluster.initialized"], restore_scope=True)
    if encrypted:
        with key_file(decrypt_cert, private=False) as fd:
            assert_independent_recipient(fd, files["api.crt"])
    # Never replace a live or partially initialized directory.
    if state.exists():
        with directory(state, private=True) as dest, locks(dest):
            require(not exists(dest, ".tls-rotation"), "Pending TLS rotation; complete recovery first")
            present = [name for name in ENCRYPTION_FILES if exists(dest, name)]
            require((encrypted and len(present) == len(ENCRYPTION_FILES)) or (not encrypted and not present),
                    "Cannot mix encrypted, plaintext or pending storage identity")
            require(not exists(dest, "cluster.backend") and not exists(dest, "etcd.config.json"),
                    "Remote etcd state cannot be replaced by local snapshot")
            require(replace, "Destination exists; --replace is required")
            require(all(read_file(dest, name, MAX_CREDENTIAL) == files[name] for name in IDENTITY),
                    "Existing state identity differs; restore to a new directory instead")
            # Reader revocation/registration is security state, not snapshot
            # history. In-place rollback must never change it (even absence).
            require(exists(dest, READERS) == (READERS in files),
                    "Existing reader policy differs; restore to a new directory instead")
            if READERS in files:
                require(read_file(dest, READERS, MAX_CREDENTIAL) == files[READERS],
                        "Existing reader policy differs; restore to a new directory instead")
            if encrypted:
                require(all(read_file(dest, name, 1024) == files[name] for name in ENCRYPTION_FILES),
                        "Existing encryption context/keyring differs; restore to a new directory instead")
                # A rewind must not erase existing worker authority even
                # when the incoming backup contains no worker history.
                verify_native_encrypted(state, binary, restore_scope=True)
                # Stage only operational private files, including already-encrypted
                # snapshot (never unwrapped CMS or plaintext snapshot). Verify
                # before replacing the sole mutable destination snapshot.
                restore_new(state, files, binary, validate_only=True)
            else:
                if exists(dest,"cluster.json"):
                    validate_snapshot(read_file(dest,"cluster.json",MAX_SNAPSHOT),
                                      read_file(dest,"cluster.initialized",MAX_CREDENTIAL),restore_scope=True)
                else:
                    # Legacy local repair may replace a missing initialized
                    # snapshot only when there is no evidence of any worker
                    # identity/transport/mesh state. lstat/list semantics also
                    # treat broken symlinks as present, never as absence.
                    artifacts=os.listdir(dest)
                    require(not any(name in ("node-ca.crt","node-bridge.token","node-transport.json") or
                                    name.startswith(("worker-","worker.","mesh-","mesh.")) for name in artifacts),
                            "Missing snapshot with worker artifacts requires coordinated recovery")
            publish_file(dest, "cluster.json", files["cluster.json"], replace=True)
    else:
        restore_new(state, files, binary)
    # Restore may intentionally rewind revision history; clients/runtime must be reset as documented.
    print("Offline restore complete. Do not start until the recovery runbook prerequisites are met.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default=os.environ.get("BLOODK8S_STATE_DIR",
                                                             "/var/lib/bloodk8s/control-plane"))
    parser.add_argument("--binary", type=Path, default=NATIVE_BINARY, help="Native Blood control-plane binary for encrypted snapshot verification")
    commands = parser.add_subparsers(dest="command", required=True)
    export = commands.add_parser("backup")
    export.add_argument("--output", required=True)
    export.add_argument("--encrypt-to", help="PEM RSA backup-recipient certificate (encrypt with AES-GCM and RSA-OAEP)")
    recover = commands.add_parser("restore")
    recover.add_argument("--input", required=True)
    recover.add_argument("--replace", action="store_true")
    recover.add_argument("--recipient-cert", help="PEM recipient certificate for CMS decryption")
    recover.add_argument("--decrypt-with", help="PEM recipient private key, 0400/0600")
    recover.add_argument("--key-pass-file", help="Optional private passphrase file for encrypted PEM key")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        state = normalize(args.state_dir)
        if args.command == "backup":
            backup(state, normalize(args.output), normalize(args.encrypt_to) if args.encrypt_to else None, args.binary.resolve())
        else:
            restore(state, normalize(args.input), args.replace,
                    normalize(args.recipient_cert) if args.recipient_cert else None,
                    normalize(args.decrypt_with) if args.decrypt_with else None,
                    normalize(args.key_pass_file) if args.key_pass_file else None, args.binary.resolve())
    except BackupError as exc:
        print(f"State backup/restore refused: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError, binascii.Error):
        # Parser or OS exceptions can include path or data; keep diagnostics generic.
        print("State backup/restore failed: invalid data, unsafe path or I/O error; inspect permissions and recovery prerequisites.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
