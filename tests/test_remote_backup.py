"""Envelope checks are supplementary to the actual HA DR etcd fixture."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("remote_backup",ROOT/"scripts/remote-backup.py")
remote=importlib.util.module_from_spec(spec)
spec.loader.exec_module(remote)


def envelope(ha):
    payload=json.dumps({"revision":0,"records":[],"events":[]},separators=(",",":"))
    obj={"format":remote.HA_FORMAT if ha else remote.FORMAT,
         "source_cluster":"test","source_cluster_id":"123","source_layout":"records-v1",
         "source_etcd_revision":10,"logical_revision":0,
         "snapshot":json.dumps({"format":remote.private.SNAPSHOT_FORMAT,"sha256":hashlib.sha256(payload.encode()).hexdigest(),"payload":payload})}
    if ha:obj["source_policy_sha256"]="a"*64
    return obj


class RemoteBackupMetadata(unittest.TestCase):
    def validate(self,obj):
        return remote.metadata(json.dumps(obj).encode())

    def test_distinct_authenticated_modes(self):
        for ha in (False,True):
            obj=envelope(ha)
            self.assertEqual(self.validate(obj),obj)

    def test_cross_mode_field_smuggling(self):
        for ha in (False,True):
            obj=envelope(ha)
            obj["format"]=remote.FORMAT if ha else remote.HA_FORMAT
            with self.assertRaises(remote.private.BackupError):self.validate(obj)

    def test_invalid_digest(self):
        for digest in ("A"*64,"a"*63,"g"*64,None,123):
            obj=envelope(True);obj["source_policy_sha256"]=digest
            with self.assertRaises(remote.private.BackupError):self.validate(obj)

    def test_digest_not_required_for_ordinary_legacy(self):
        obj=envelope(False)
        self.assertNotIn("source_policy_sha256",self.validate(obj))
        obj["source_policy_sha256"]="a"*64
        with self.assertRaises(remote.private.BackupError):self.validate(obj)

    def test_tampered_payload_and_expected_revision_refused(self):
        for ha in (False,True):
            obj=envelope(ha);obj["logical_revision"]=1
            with self.assertRaises(remote.private.BackupError):self.validate(obj)
            obj=envelope(ha);obj["snapshot"]=obj["snapshot"].replace('"revision":0','"revision":1')
            # Escaped inner string, direct raw replacement may not change it:
            inner=json.loads(obj["snapshot"]);inner["payload"]+=' '
            obj["snapshot"]=json.dumps(inner)
            with self.assertRaises(remote.private.BackupError):self.validate(obj)

if __name__=="__main__":
    unittest.main()
