import copy
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/state-backup.py"
FILES = ("cluster.json", "cluster.initialized", "auth.token", "api.crt", "api.key")
TOKEN = b"1" * 64 + b"\n"
READER = b"metrics default " + b"2" * 64 + b"\n"


def snapshot(name="original", revision=1):
    record = {"kind": "namespaces", "namespace_": "", "name": name,
              "value": {"metadata": {"name": name, "uid": f"bloodk8s-{revision}",
                                     "resourceVersion": str(revision)}}}
    return json.dumps({"revision": revision, "records": [record],
                       "events": [{"revision": revision, "action": "ADDED",
                                   "record": record}]}).encode()


class StateBackupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", "/CN=backup-test", "-addext",
                        "subjectAltName=IP:127.0.0.1", "-days", "1",
                        "-keyout", str(root / "api.key"), "-out", str(root / "api.crt")],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", "/CN=recovery-recipient", "-days", "1",
                        "-keyout", str(root / "recipient.key"), "-out", str(root / "recipient.crt")],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        cls.recipient = root / "recipient.crt"
        cls.recipient_key = root / "recipient.key"
        cls.recipient_key.chmod(0o600)
        cls.identity = {"cluster.initialized": b"bloodk8s-state-v1", "auth.token": TOKEN,
                        "api.crt": (root / "api.crt").read_bytes(),
                        "api.key": (root / "api.key").read_bytes()}

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.temp_case = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_case.cleanup)
        self.root = Path(self.temp_case.name)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.output = self.root / "bundle.json"
        self.restored = self.root / "restored"
        for name, raw in {**self.identity, "cluster.json": snapshot()}.items():
            self.write(self.state / name, raw)
        self.write(self.state / "service-applied.json", b"derived, not part of backup")

    def write(self, path, raw):
        path.write_bytes(raw)
        path.chmod(0o600)

    def call(self, command, *args, state=None, ok=True):
        result = subprocess.run([sys.executable, str(SCRIPT), "--state-dir",
                                 str(state or self.state), command, *map(str, args)],
                                capture_output=True, timeout=30)
        self.assertEqual(result.returncode == 0, ok,
                         (result.returncode, result.stdout.decode(), result.stderr.decode()))
        for secret in (TOKEN.strip(), READER.split()[-1], b"disposable-test-passphrase", self.identity["api.key"]):
            self.assertNotIn(secret, result.stdout + result.stderr)
        return result

    def export(self):
        self.call("backup", "--output", self.output)

    def test_private_roundtrip_and_excludes_derived_state(self):
        self.export()
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)
        self.call("restore", "--input", self.output, state=self.restored)
        self.assertEqual(stat.S_IMODE(self.restored.stat().st_mode), 0o700)
        self.assertEqual(set(p.name for p in self.restored.iterdir()), set(FILES))
        for name in FILES:
            self.assertEqual((self.restored / name).read_bytes(), (self.state / name).read_bytes())
            self.assertEqual(stat.S_IMODE((self.restored / name).stat().st_mode), 0o600)

    def test_prepared_encryption_refuses_export_and_plaintext_restore(self):
        self.export()
        original = (self.state / "cluster.json").read_bytes()
        for name in ("storage.keys", "cluster.encryption"):
            path = self.state / name
            self.write(path, b"synthetic encryption state")
            blocked = self.root / "blocked.json"
            self.call("backup", "--output", blocked, ok=False)
            self.assertFalse(blocked.exists())
            self.call("restore", "--input", self.output, "--replace", ok=False)
            self.assertEqual((self.state / "cluster.json").read_bytes(), original)
            path.unlink()

    def test_plaintext_secret_history_and_alias_refused(self):
        # A valid legacy snapshot and matching outer checksum are not enough:
        # reject both current Secret records and deleted/previous history.
        self.export()
        bundle = json.loads(self.output.read_bytes())
        first = {"kind":"secrets", "namespace_":"default", "name":"probe", "value":
                 {"apiVersion":"v1", "kind":"Secret", "metadata": {"name":"probe", "namespace":"default", "uid":"bloodk8s-1", "resourceVersion":"1"}, "type":"Opaque", "data":{"x":"YQ=="}}}
        removed = copy.deepcopy(first)
        removed["value"]["metadata"]["resourceVersion"] = "2"
        historical = {"revision":2,"records":[],"events":[{"revision":1,"action":"ADDED","record":first},
                    {"revision":2,"action":"DELETED","record":removed,"previous":first}]}
        alias = copy.deepcopy(first);alias["kind"]="configmaps"
        for snapshot_value in (historical, {"revision":1,"records":[first],"events":[{"revision":1,"action":"ADDED","record":first}]},
                               {"revision":1,"records":[alias],"events":[{"revision":1,"action":"ADDED","record":alias}]}):
            raw=json.dumps(snapshot_value).encode()
            self.write(self.state / "cluster.json",raw)
            requested=self.root/"must-refuse.json"
            self.call("backup","--output",requested,ok=False)
            self.assertFalse(requested.exists())
            outer=copy.deepcopy(bundle)
            outer["files"]["cluster.json"]={"sha256":hashlib.sha256(raw).hexdigest(),"data":base64.b64encode(raw).decode()}
            self.write(self.output,json.dumps(outer).encode())
            self.call("restore","--input",self.output,state=self.restored,ok=False)
            self.assertFalse(self.restored.exists())

    def test_incomplete_encrypted_marker_refuses_even_authenticated_export(self):
        self.write(self.state / "cluster.initialized", b"bloodk8s-state-v3-encrypted")
        self.write(self.state / "cluster.encryption", b"bloodk8s-local-encrypted-v1:" + b"1" * 32)
        self.call("backup", "--output", self.output, "--encrypt-to", self.recipient, ok=False)
        self.assertFalse(self.output.exists())
        self.write(self.state / "storage.keys", b"active " + b"1" * 32 + b"\n" + b"1" * 32 + b" " + base64.b64encode(bytes(32)) + b"\n")
        # Valid identity but invalid/plain snapshot must never be wrapped as encrypted.
        self.call("backup", "--output", self.output, "--encrypt-to", self.recipient, ok=False)
        self.assertFalse(self.output.exists())

    def test_no_backup_overwrite(self):
        self.export()
        old = self.output.read_bytes()
        self.call("backup", "--output", self.output, ok=False)
        self.assertEqual(self.output.read_bytes(), old)

    def test_existing_replace_explicit_and_preserves_identity_lock(self):
        self.export()
        newest = snapshot("new")
        self.write(self.state / "cluster.json", newest)
        self.call("restore", "--input", self.output, ok=False)
        self.assertEqual((self.state / "cluster.json").read_bytes(), newest)
        inode = (self.state / "cluster.lock").stat().st_ino
        self.call("restore", "--input", self.output, "--replace")
        self.assertEqual((self.state / "cluster.json").read_bytes(), snapshot())
        self.assertEqual((self.state / "cluster.lock").stat().st_ino, inode)
        for name, raw in self.identity.items():
            self.assertEqual((self.state / name).read_bytes(), raw)

    def test_different_identity_and_partial_destination_refused(self):
        self.export()
        self.write(self.state / "auth.token", b"2" * 64 + b"\n")
        self.call("restore", "--input", self.output, "--replace", ok=False)
        self.assertEqual((self.state / "auth.token").read_bytes(), b"2" * 64 + b"\n")
        self.restored.mkdir(mode=0o700)
        self.call("restore", "--input", self.output, "--replace", state=self.restored, ok=False)
        self.assertFalse((self.restored / "cluster.json").exists())

    def test_live_lock_blocks_both_operations(self):
        self.export()
        for lock in ("cluster.lock", "tls.lock", "auth-readers.lock"):
            with open(self.state / lock, "r+b") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.call("backup", "--output", self.root / "other.json", ok=False)
                self.call("restore", "--input", self.output, "--replace", ok=False)
        self.assertFalse((self.root / "other.json").exists())

    def test_checksum_and_semantic_validation_before_mutation(self):
        self.export()
        original = self.output.read_bytes()
        bundle = json.loads(original)
        bundle["files"]["cluster.json"]["data"] = base64.b64encode(b"{}").decode()
        self.write(self.output, json.dumps(bundle).encode())
        self.call("restore", "--input", self.output, state=self.restored, ok=False)
        self.assertFalse(self.restored.exists())
        bundle["files"]["cluster.json"]["sha256"] = hashlib.sha256(b"{}").hexdigest()
        self.write(self.output, json.dumps(bundle).encode())
        self.call("restore", "--input", self.output, state=self.restored, ok=False)
        self.assertFalse(self.restored.exists())
        self.assertEqual((self.state / "cluster.json").read_bytes(), snapshot())

    def test_permissions_and_paths(self):
        self.state.chmod(0o755)
        self.call("backup", "--output", self.output, ok=False)
        self.state.chmod(0o700)
        (self.state / "auth.token").chmod(0o644)
        self.call("backup", "--output", self.output, ok=False)
        (self.state / "auth.token").chmod(0o600)
        alias = self.root / "alias"
        alias.symlink_to(self.state, target_is_directory=True)
        self.call("backup", "--output", self.output, state=alias, ok=False)
        os.link(self.state / "auth.token", self.root / "hardlink")
        self.call("backup", "--output", self.output, ok=False)
        (self.root / "hardlink").unlink()
        self.call("backup", "--output", self.state / "inside", ok=False)
        self.export()
        bad = self.root / "link.json"
        bad.symlink_to(self.output)
        self.call("restore", "--input", bad, state=self.restored, ok=False)
        self.call("backup", "--output", bad, ok=False)
        self.output.chmod(0o644)
        self.call("restore", "--input", self.output, state=self.restored, ok=False)

    def test_reader_policy_preserved_and_not_rolled_back(self):
        self.write(self.state / "auth.readers", READER)
        self.export()
        self.call("restore", "--input", self.output, state=self.restored)
        self.assertEqual((self.restored / "auth.readers").read_bytes(), READER)
        self.assertEqual(stat.S_IMODE((self.restored / "auth.readers").stat().st_mode), 0o600)
        self.assertFalse((self.restored / "auth-readers.lock").exists())
        self.call("restore", "--input", self.output, "--replace")
        self.write(self.state / "auth.readers", b"")
        self.call("restore", "--input", self.output, "--replace", ok=False)
        self.assertEqual((self.state / "auth.readers").read_bytes(), b"")
        (self.state / "auth.readers").unlink()
        self.call("restore", "--input", self.output, "--replace", ok=False)

    def test_reader_policy_empty_vs_absent(self):
        self.export()
        self.write(self.state / "auth.readers", b"")
        self.call("restore", "--input", self.output, "--replace", ok=False)
        self.output.unlink()
        self.export()
        self.call("restore", "--input", self.output, state=self.restored)
        self.assertTrue((self.restored / "auth.readers").exists())
        self.assertEqual((self.restored / "auth.readers").read_bytes(), b"")

    def test_legacy_bundle_without_readers(self):
        self.export()
        old = json.loads(self.output.read_bytes())
        old["format"] = "bloodk8s-backup-v1"
        self.write(self.output, json.dumps(old).encode())
        self.call("restore", "--input", self.output, state=self.restored)
        self.assertFalse((self.restored / "auth.readers").exists())
        self.call("restore", "--input", self.output, "--replace")
        self.write(self.state / "auth.readers", READER)
        self.call("restore", "--input", self.output, "--replace", ok=False)
        self.assertEqual((self.state / "auth.readers").read_bytes(), READER)

    def test_malformed_reader_policy_rejected_without_leaking(self):
        variants = [
            READER[:-1],
            READER + READER,
            READER + b"second default " + READER.split()[-1] + b"\n",
            b"local default " + b"2" * 64 + b"\n",
            b"reader default " + TOKEN,
            b"Reader default " + b"2" * 64 + b"\n",
            b"reader default  " + b"2" * 64 + b"\n",
        ]
        for raw in variants:
            with self.subTest():
                self.write(self.state / "auth.readers", raw)
                self.call("backup", "--output", self.output, ok=False)
                self.assertFalse(self.output.exists())
        self.write(self.state / "auth.readers", READER)
        (self.state / "auth.readers").chmod(0o644)
        self.call("backup", "--output", self.output, ok=False)
        (self.state / "auth.readers").chmod(0o600)
        self.export()
        invalid = json.loads(self.output.read_bytes())
        raw = b"local default " + b"2" * 64 + b"\n"
        invalid["files"]["auth.readers"] = {"data": base64.b64encode(raw).decode(),
                                             "sha256": hashlib.sha256(raw).hexdigest()}
        self.write(self.output, json.dumps(invalid).encode())
        self.call("restore", "--input", self.output, state=self.restored, ok=False)
        self.assertFalse(self.restored.exists())

    def encrypted_export(self):
        self.call("backup", "--output", self.output, "--encrypt-to", self.recipient)

    def encrypted_restore(self, *args, ok=True):
        self.call("restore", "--input", self.output, "--recipient-cert", self.recipient,
                  "--decrypt-with", self.recipient_key, *args, state=self.restored, ok=ok)

    def test_encrypted_roundtrip_real_cms(self):
        self.write(self.state / "auth.readers", READER)
        self.encrypted_export()
        ciphertext = self.output.read_bytes()
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)
        self.assertNotIn(b"cluster.json", ciphertext)
        self.assertNotIn(base64.b64encode(TOKEN), ciphertext)
        self.assertNotIn(base64.b64encode(READER), ciphertext)
        self.assertNotIn(b'"format"', ciphertext)
        self.call("restore", "--input", self.output, state=self.restored, ok=False)
        self.assertFalse(self.restored.exists())
        self.encrypted_restore()
        for name in (*FILES, "auth.readers"):
            self.assertEqual((self.restored / name).read_bytes(), (self.state / name).read_bytes())
        # Interoperability with standalone OpenSSL, not a bespoke cipher.
        plain = subprocess.run(
            ["openssl", "cms", "-decrypt", "-binary", "-inform", "DER",
             "-recip", str(self.recipient), "-inkey", str(self.recipient_key), "-passin", "pass:"],
            input=ciphertext, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True
        ).stdout
        self.assertEqual(json.loads(plain)["format"], "bloodk8s-backup-v2")

    def test_encrypted_tamper_and_wrong_key_fail_without_writes(self):
        self.encrypted_export()
        original = self.output.read_bytes()
        damaged = bytearray(original)
        damaged[-1] ^= 1
        self.write(self.output, damaged)
        self.encrypted_restore(ok=False)
        self.assertFalse(self.restored.exists())
        self.write(self.output, original)
        wrong_cert = self.root / "wrong.crt"
        wrong_key = self.root / "wrong.key"
        self.write(wrong_cert, self.identity["api.crt"])
        self.write(wrong_key, self.identity["api.key"])
        self.call("restore", "--input", self.output, "--recipient-cert", wrong_cert,
                  "--decrypt-with", wrong_key, state=self.restored, ok=False)
        self.assertFalse(self.restored.exists())

    def test_unauthenticated_cms_downgrade_refused(self):
        self.export()
        plaintext = self.output.read_bytes()
        # Valid CMS but not AuthEnvelopedData: never accepted for encrypted mode.
        cbc = subprocess.run(
            ["openssl", "cms", "-encrypt", "-binary", "-aes-256-cbc", "-outform", "DER",
             str(self.recipient)], input=plaintext, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, check=True
        ).stdout
        self.write(self.output, cbc)
        self.encrypted_restore(ok=False)
        self.assertFalse(self.restored.exists())
        self.write(self.output, plaintext)
        self.encrypted_restore(ok=False)
        self.assertFalse(self.restored.exists())

    def test_recipient_key_permissions_and_separation(self):
        self.encrypted_export()
        private = self.root / "too-open.key"
        self.write(private, self.recipient_key.read_bytes())
        private.chmod(0o644)
        self.call("restore", "--input", self.output, "--recipient-cert", self.recipient,
                  "--decrypt-with", private, state=self.restored, ok=False)
        self.assertFalse(self.restored.exists())
        symlink = self.root / "alias.key"
        symlink.symlink_to(self.recipient_key)
        self.call("restore", "--input", self.output, "--recipient-cert", self.recipient,
                  "--decrypt-with", symlink, state=self.restored, ok=False)
        self.assertFalse(self.restored.exists())
        self.call("backup", "--output", self.root / "unsafe", "--encrypt-to",
                  self.state / "api.crt", ok=False)
        self.assertFalse((self.root / "unsafe").exists())

    def test_encrypted_private_key_with_passphrase_file(self):
        self.encrypted_export()
        password = self.root / "password"
        self.write(password, b"disposable-test-passphrase\n")
        encrypted_key = self.root / "locked.pem"
        with encrypted_key.open("wb") as dest:
            subprocess.run(["openssl", "pkey", "-in", str(self.recipient_key),
                            "-aes-256-cbc", "-passout", f"file:{password}"],
                           stdout=dest, stderr=subprocess.DEVNULL, check=True)
        encrypted_key.chmod(0o600)
        self.call("restore", "--input", self.output, "--recipient-cert", self.recipient,
                  "--decrypt-with", encrypted_key, state=self.restored, ok=False)
        self.assertFalse(self.restored.exists())
        self.call("restore", "--input", self.output, "--recipient-cert", self.recipient,
                  "--decrypt-with", encrypted_key, "--key-pass-file", password,
                  state=self.restored)
        self.assertEqual((self.restored / "cluster.json").read_bytes(), snapshot())

    def test_rbac_only_reader_marker(self):
        reader = b"rbac-agent - " + b"2" * 64 + b"\n"
        self.write(self.state / "auth.readers", reader)
        self.export()
        self.call("restore", "--input", self.output, state=self.restored)
        self.assertEqual((self.restored / "auth.readers").read_bytes(), reader)

    def test_metrics_only_reader_marker(self):
        reader = b"metrics-agent -- " + b"2" * 64 + b"\n"
        self.write(self.state / "auth.readers", reader)
        self.export()
        self.call("restore", "--input", self.output, state=self.restored)
        self.assertEqual((self.restored / "auth.readers").read_bytes(), reader)

    def test_leader_only_reader_marker(self):
        reader = b"leader-probe --- " + b"2" * 64 + b"\n"
        self.write(self.state / "auth.readers", reader)
        self.export()
        self.call("restore", "--input", self.output, state=self.restored)
        self.assertEqual((self.restored / "auth.readers").read_bytes(), reader)

    def mesh_ack_snapshot(self, mutate=None, action="MODIFIED"):
        spec = dict(clusterID="a"*64, meshGeneration=2, nodeUID="node-uid", enrollmentUid="enroll-uid",
                    enrollmentGeneration=1, epoch="b"*64, receiptDigest="c"*64, sequence=1,
                    observedUnixSeconds=100, leaseUntilUnixSeconds=130)
        first = dict(kind="meshacks", namespace_="", name="worker-a",
                     value=dict(kind="BloodMeshAck", metadata=dict(name="worker-a",uid="ack-uid",resourceVersion="1"),spec=spec))
        second = copy.deepcopy(first)
        second["value"]["metadata"]["resourceVersion"] = "2"
        second["value"]["spec"].update(sequence=2,observedUnixSeconds=101,leaseUntilUnixSeconds=131)
        if mutate: mutate(first, second)
        return json.dumps(dict(revision=2,records=[] if action=="DELETED" else [second],
                               events=[dict(revision=1,action="ADDED",record=first,previous=None),
                                       dict(revision=2,action=action,record=second,previous=first)])).encode()

    def test_mesh_ack_history_export_preserved_restore_fenced(self):
        raw = self.mesh_ack_snapshot()
        self.write(self.state / "cluster.json", raw)
        self.export()
        self.assertEqual(base64.b64decode(json.loads(self.output.read_bytes())["files"]["cluster.json"]["data"]),raw)
        self.call("restore", "--input", self.output, state=self.restored, ok=False)
        self.assertFalse(self.restored.exists())

    def test_mesh_ack_corrupt_history_refused(self):
        mutations = (
            lambda a,b: b["value"]["spec"].update(sequence=1),
            lambda a,b: b["value"]["spec"].update(receiptDigest="d"*64),
            lambda a,b: b["value"]["spec"].update(leaseUntilUnixSeconds=132),
            lambda a,b: b["value"]["spec"].update(epoch="d"*64),
            lambda a,b: b["value"]["spec"].update(sequence=True),
            lambda a,b: (a.update(kind="namespaces"), b.update(kind="namespaces")),
        )
        for mutate in mutations:
            self.write(self.state / "cluster.json", self.mesh_ack_snapshot(mutate))
            self.call("backup", "--output", self.output, ok=False)
            self.assertFalse(self.output.exists())
        self.write(self.state / "cluster.json", self.mesh_ack_snapshot(action="DELETED"))
        self.call("backup", "--output", self.output, ok=False)
        self.assertFalse(self.output.exists())

    def node_history(self):
        def rec(kind,object_kind,rv,uid,spec,status=None,name="worker-a"):
            value=dict(kind=object_kind,metadata=dict(name=name,uid=uid,resourceVersion=str(rv)),spec=spec)
            if status is not None:value["status"]=status
            return dict(kind=kind,namespace_="",name=name,value=value)
        e=rec("nodeenrollments","BloodNodeEnrollment",1,"bloodk8s-1",dict(fingerprint="a"*64,generation=1,active=True,
              transportIPv4="192.168.1.2",transportPublicKey="AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",transportPort=51820))
        initial=rec("nodeagents","BloodNodeSession",2,"bloodk8s-2",dict(epoch="b"*64,enrollmentGeneration=1,
              enrollmentUid="bloodk8s-1",registrationNonce="c"*64,previousEpoch=""),
              dict(sequence=0,lastHeartbeatUnixSeconds=0,observed=None))
        hb=copy.deepcopy(initial);hb["value"]["metadata"]["resourceVersion"]="3"
        hb["value"]["status"]=dict(sequence=1,lastHeartbeatUnixSeconds=100,observed=dict(runtimeReady=False,networkReady=False,cpuMilli=0,memoryBytes=0,pods=0))
        revoked=copy.deepcopy(e);revoked["value"]["metadata"]["resourceVersion"]="4";revoked["value"]["spec"].update(generation=2,active=False)
        return dict(revision=4,records=[revoked,hb],events=[
            dict(revision=1,action="ADDED",record=e,previous=None),
            dict(revision=2,action="ADDED",record=initial,previous=None),
            dict(revision=3,action="MODIFIED",record=hb,previous=initial),
            dict(revision=4,action="MODIFIED",record=revoked,previous=e)])

    def test_worker_identity_history_export_preserved_and_restore_fenced(self):
        raw=json.dumps(self.node_history()).encode()
        self.export() # safe incoming nonworker checkpoint
        self.write(self.state/"cluster.json",raw)
        self.call("restore","--input",self.output,"--replace",ok=False)
        self.assertEqual((self.state/"cluster.json").read_bytes(),raw)
        self.output.unlink();self.export()
        self.assertEqual(base64.b64decode(json.loads(self.output.read_bytes())["files"]["cluster.json"]["data"]),raw)
        self.call("restore","--input",self.output,state=self.restored,ok=False)
        self.assertFalse(self.restored.exists())

    def test_worker_identity_history_regression_refused_on_export(self):
        # Mutate synthetic history in memory; all outer checksums are valid.
        mutations=(
            lambda h:h["records"][0]["value"]["spec"].update(generation=3),
            lambda h:h["records"][0]["value"]["spec"].update(fingerprint="d"*64),
            lambda h:h["records"][1]["value"]["status"].update(sequence=2),
            lambda h:h["records"][1]["value"]["status"].update(lastHeartbeatUnixSeconds=0),
            lambda h:h["events"][1]["record"]["value"]["spec"].update(previousEpoch="b"*64),
            lambda h:h["events"][0]["record"]["value"]["spec"].update(transportIPv4="10.244.2.3"),
            lambda h:h["records"][1]["value"]["spec"].update(enrollmentUid="other"),
            lambda h:h["events"][2].update(action="DELETED"),
        )
        for mutate in mutations:
            h=self.node_history();mutate(h)
            self.write(self.state/"cluster.json",json.dumps(h).encode())
            self.call("backup","--output",self.output,ok=False)
            self.assertFalse(self.output.exists())

    def test_node_current_uniqueness_and_retained_chain_refused(self):
        for same_fingerprint in (True,False):
            e=self.node_history()["events"][0]["record"]
            other=copy.deepcopy(e);other["name"]="worker-b";other["value"]["metadata"].update(name="worker-b",uid="bloodk8s-2",resourceVersion="2")
            if not same_fingerprint:other["value"]["spec"]["fingerprint"]="d"*64
            raw=json.dumps(dict(revision=2,records=[e,other],events=[dict(revision=1,action="ADDED",record=e,previous=None),dict(revision=2,action="ADDED",record=other,previous=None)])).encode()
            self.write(self.state/"cluster.json",raw)
            self.call("backup","--output",self.output,ok=False)
        for generation in (2,3):
            h=self.node_history()
            # All session records remain structurally and transition valid,
            # but current inactive/newer enrollment cannot authorize them.
            h["events"][1]["record"]["value"]["spec"]["enrollmentGeneration"]=generation
            h["records"][1]["value"]["spec"]["enrollmentGeneration"]=generation
            self.write(self.state/"cluster.json",json.dumps(h).encode())
            self.call("backup","--output",self.output,ok=False)
        h=self.node_history()
        false_predecessor=copy.deepcopy(h["events"][2]["previous"])
        false_predecessor["value"]["spec"]["registrationNonce"]="d"*64
        h["events"][2]["previous"]=false_predecessor
        h["records"][1]["value"]["spec"]["registrationNonce"]="d"*64
        self.write(self.state/"cluster.json",json.dumps(h).encode())
        self.call("backup","--output",self.output,ok=False)
        self.assertFalse(self.output.exists())

    def test_compacted_first_node_transition_is_valid_for_export_only(self):
        h=self.node_history()
        # Retain revisions 2..2049, so the predecessor of the first retained
        # enrollment MODIFIED is present only in that event's previous.
        e=h["events"][0]["record"];r=copy.deepcopy(e)
        r["value"]["metadata"]["resourceVersion"]="2";r["value"]["spec"]["generation"]=2
        prior=None;events=[dict(revision=2,action="MODIFIED",record=r,previous=e)]
        for rv in range(3,2050):
            rec=dict(kind="configmaps",namespace_="default",name="other",value={"metadata":{"name":"other","namespace":"default","uid":"bloodk8s-3","resourceVersion":str(rv)}})
            events.append(dict(revision=rv,action="MODIFIED" if prior else "ADDED",record=rec,previous=prior));prior=rec
        raw=json.dumps(dict(revision=2049,records=[r,prior],events=events)).encode()
        self.write(self.state/"cluster.json",raw);self.export()
        self.call("restore","--input",self.output,state=self.restored,ok=False)
        self.assertFalse(self.restored.exists())

    def test_retained_remote_pod_even_when_deleted_blocks_restore(self):
        p=dict(kind="pods",namespace_="default",name="remote",value={
            "kind":"Pod","metadata":{"namespace":"default","name":"remote","uid":"bloodk8s-1","resourceVersion":"1"},
            "spec":{"nodeName":"worker-a"}})
        deleted=copy.deepcopy(p);deleted["value"]["metadata"]["resourceVersion"]="2"
        raw=json.dumps(dict(revision=2,records=[],events=[dict(revision=1,action="ADDED",record=p,previous=None),
          dict(revision=2,action="DELETED",record=deleted,previous=p)])).encode()
        self.write(self.state/"cluster.json",raw);self.export()
        self.call("restore","--input",self.output,state=self.restored,ok=False)
        self.assertFalse(self.restored.exists())

    def test_standalone_local_node_pod_restore_unchanged(self):
        n=dict(kind="nodes",namespace_="",name="bloodk8s",value={"kind":"Node","metadata":{"name":"bloodk8s","uid":"bloodk8s-1","resourceVersion":"1"}})
        p=dict(kind="pods",namespace_="default",name="p",value={"kind":"Pod","metadata":{"name":"p","namespace":"default","uid":"bloodk8s-2","resourceVersion":"2","annotations":{"bloodk8s.io/binding-node-uid":"bloodk8s-1"}},"spec":{"nodeName":"bloodk8s"}})
        raw=json.dumps(dict(revision=2,records=[n,p],events=[dict(revision=1,action="ADDED",record=n,previous=None),dict(revision=2,action="ADDED",record=p,previous=None)])).encode()
        self.write(self.state/"cluster.json",raw);self.export()
        self.call("restore","--input",self.output,state=self.restored)
        self.assertEqual((self.restored/"cluster.json").read_bytes(),raw)

    def test_optional_reader_expiry_roundtrip_and_revocation_not_rolled_back(self):
        # An expired row remains valid security state for backup/recovery;
        # native auth, not the backup parser, enforces expiry.
        reader = b"legacy default " + b"2"*64 + b"\nexpiring - " + b"3"*64 + b" 1\n"
        self.write(self.state / "auth.readers", reader)
        self.export()
        self.call("restore", "--input", self.output, state=self.restored)
        self.assertEqual((self.restored / "auth.readers").read_bytes(), reader)
        self.write(self.state / "auth.readers", reader.replace(b"3"*64, b"4"*64))
        self.call("restore", "--input", self.output, "--replace", ok=False)

    def test_invalid_reader_expiry_refused(self):
        for expiry in (b"0", b"01", b"-1", b"+1", b"4102444801", b"99999999999"):
            with self.subTest(expiry=expiry):
                self.write(self.state / "auth.readers", b"reader default " + b"2"*64 + b" " + expiry + b"\n")
                self.call("backup", "--output", self.output, ok=False)

    def test_snapshot_structural_identity_and_journal_consistency(self):
        first = {"kind": "pods", "namespace_": "default", "name": "example",
                 "value": {"metadata": {"name": "example", "namespace": "default",
                                         "uid": "bloodk8s-1", "resourceVersion": "1"}}}
        second = copy.deepcopy(first)
        second["value"]["metadata"]["resourceVersion"] = "2"
        valid = {"revision": 2, "records": [second], "events": [
            {"revision": 1, "action": "ADDED", "record": first},
            {"revision": 2, "action": "MODIFIED", "record": second, "previous": first}]}
        self.write(self.state / "cluster.json", json.dumps(valid).encode())
        self.export()
        self.output.unlink()
        cases = []
        bad = copy.deepcopy(valid); bad["records"].append(copy.deepcopy(second)); cases.append(bad)
        bad = copy.deepcopy(valid)
        duplicate_uid = copy.deepcopy(second); duplicate_uid["name"] = "other"; duplicate_uid["value"]["metadata"]["name"] = "other"
        bad["records"].append(duplicate_uid); cases.append(bad)
        bad = copy.deepcopy(valid); bad["records"][0]["value"]["metadata"]["namespace"] = "wrong"; cases.append(bad)
        bad = copy.deepcopy(valid); bad["events"][0]["previous"] = copy.deepcopy(first); cases.append(bad)
        bad = copy.deepcopy(valid); del bad["events"][1]["previous"]; cases.append(bad)
        bad = copy.deepcopy(valid); bad["events"][1]["previous"]["value"]["metadata"]["uid"] = "different"; cases.append(bad)
        bad = copy.deepcopy(valid); bad["records"] = [copy.deepcopy(first)]; cases.append(bad)
        bad = copy.deepcopy(valid); bad["events"][1]["action"] = "DELETED"; cases.append(bad)
        bad = copy.deepcopy(valid); bad["records"] = []; cases.append(bad)
        for index, bad in enumerate(cases):
            with self.subTest(index=index):
                self.write(self.state / "cluster.json", json.dumps(bad).encode())
                self.call("backup", "--output", self.output, ok=False)

    def test_v2_snapshot_roundtrip_and_digest_corruption(self):
        raw = snapshot("unicode-☃").decode()
        envelope = {"format": "bloodk8s-snapshot-v2",
                    "sha256": hashlib.sha256(raw.encode()).hexdigest(), "payload": raw}
        expected = json.dumps(envelope).encode()
        self.write(self.state / "cluster.json", expected)
        self.write(self.state / "cluster.initialized", b"bloodk8s-state-v2")
        self.encrypted_export()
        self.encrypted_restore()
        self.assertEqual((self.restored / "cluster.json").read_bytes(), expected)
        self.assertEqual((self.restored / "cluster.initialized").read_bytes(), b"bloodk8s-state-v2")
        self.output.unlink()
        envelope["payload"] = raw.replace("unicode", "altered")
        self.write(self.state / "cluster.json", json.dumps(envelope).encode())
        self.call("backup", "--output", self.output, ok=False)
        self.assertFalse(self.output.exists())
        # Marker forbids a downgrade even if structurally valid legacy JSON.
        self.write(self.state / "cluster.json", snapshot())
        self.call("backup", "--output", self.output, ok=False)
        self.assertFalse(self.output.exists())

    def test_v2_snapshot_legacy_marker_migration_window(self):
        raw = snapshot().decode()
        envelope = {"format": "bloodk8s-snapshot-v2",
                    "sha256": hashlib.sha256(raw.encode()).hexdigest(), "payload": raw}
        self.write(self.state / "cluster.json", json.dumps(envelope).encode())
        self.export()
        self.call("restore", "--input", self.output, state=self.restored)
        self.assertEqual((self.restored / "cluster.initialized").read_bytes(), b"bloodk8s-state-v1")

    def test_remote_backend_refuses_local_backup_restore(self):
        self.export()
        for name in ("cluster.backend", "etcd.config.json"):
            self.write(self.state / name, b"remote")
            self.call("backup", "--output", self.root / "remote.json", ok=False)
            self.call("restore", "--input", self.output, "--replace", ok=False)
            self.assertFalse((self.root / "remote.json").exists())
            (self.state / name).unlink()

    def test_pending_tls_rotation_refused(self):
        self.export()
        pending = self.state / ".tls-rotation"
        pending.mkdir(mode=0o700)
        self.call("backup", "--output", self.root / "pending.json", ok=False)
        self.call("restore", "--input", self.output, "--replace", ok=False)
        self.assertFalse((self.root / "pending.json").exists())
        self.assertEqual((self.state / "cluster.json").read_bytes(), snapshot())

    def test_symlink_lock_and_missing_initialized_snapshot(self):
        self.export()
        (self.state / "cluster.json").unlink()
        self.call("backup", "--output", self.root / "missing.json", ok=False)
        marker=self.state/"node-ca.crt";marker.symlink_to(self.root/"missing-node-ca")
        self.call("restore","--input",self.output,"--replace",ok=False)
        self.assertFalse((self.state/"cluster.json").exists());marker.unlink()
        self.call("restore", "--input", self.output, "--replace")
        self.assertEqual((self.state / "cluster.json").read_bytes(), snapshot())
        (self.state / "cluster.lock").unlink()
        lock_target = self.root / "target"
        self.write(lock_target, b"do not change")
        (self.state / "cluster.lock").symlink_to(lock_target)
        self.call("restore", "--input", self.output, "--replace", ok=False)
        self.assertEqual(lock_target.read_bytes(), b"do not change")


if __name__ == "__main__":
    unittest.main()
