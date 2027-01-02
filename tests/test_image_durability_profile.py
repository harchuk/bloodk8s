"""Pure new-runtime profile policy tests; no system containerd or host writes."""
import os
from pathlib import Path
import runpy
import tempfile
import unittest

PROFILE=runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts/image-durability-profile.py"))
choose=PROFILE["choose"]
MARKER=PROFILE["MARKER"]
VALUE=PROFILE["MARKER_BYTES"]
VERSION="containerd github.com/containerd/containerd/v2 v2.4.2 fixture"
DEFAULT=b'''version = 4
[plugins.'io.containerd.cri.v1.images']
image_pull_with_sync_fs = false
'''


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        base=Path(self.tmp.name);self.home=base/"var"/"lib"/"bloodk8s"/"network"
        self.home.mkdir(parents=True,mode=0o700)
        self.root=self.home.parent/"containerd";self.root.mkdir(mode=0o700)
        self.state=base/"state";self.socket=base/"socket"
        self.conf=self.home/"containerd.toml"
        self.profile=self.home/MARKER

    def pick(self,mode="guarded",feature=True):
        return choose(self.home,self.root,self.state,self.socket,mode,feature,owner=os.getuid(),check_chain=lambda *_:None)

    def private(self,path,raw):
        path.write_bytes(raw);path.chmod(0o600)

    def test_pinned_supported_detection(self):
        self.assertTrue(PROFILE["supported"](VERSION,DEFAULT))
        for version,raw in ((VERSION.replace("2.4.2","2.4.3"),DEFAULT),(VERSION,DEFAULT.replace(b"false",b'"false"')),(VERSION,b"version=2")):
            self.assertFalse(PROFILE["supported"](version,raw))

    def test_fresh_guarded_persists_marker_and_keeps_after_boot(self):
        self.assertEqual(self.pick(),"syncfs")
        self.assertEqual(self.profile.read_bytes(),VALUE)
        self.assertEqual(self.profile.stat().st_mode&0o777,0o600)
        self.private(self.conf,b"fixture")
        (self.root/"existing-image").write_text("fixture")
        self.assertEqual(self.pick(),"syncfs")
        for mode,feature in (("legacy",True),("guarded",False)):
            with self.assertRaises(ValueError):self.pick(mode,feature)
        self.assertEqual(self.profile.read_bytes(),VALUE)

    def test_fresh_unsupported_and_legacy_keep_prior_config(self):
        self.assertEqual(self.pick(feature=False),"legacy");self.assertFalse(self.profile.exists())
        self.assertEqual(self.pick(mode="legacy"),"legacy");self.assertFalse(self.profile.exists())
        self.private(self.conf,b"existing\n")
        self.assertEqual(self.pick(),"legacy");self.assertFalse(self.profile.exists());self.assertEqual(self.conf.read_bytes(),b"existing\n")

    def test_existing_cache_config_never_opted_in_or_repaired(self):
        self.private(self.conf,b"previous config\n")
        cached=self.root/"old-cache";cached.write_bytes(b"")
        self.assertEqual(self.pick(),"legacy");self.assertFalse(self.profile.exists());self.assertEqual(cached.read_bytes(),b"")
        self.conf.unlink()
        with self.assertRaises(ValueError):self.pick()
        self.assertEqual(cached.read_bytes(),b"");self.assertFalse(self.profile.exists())

    def test_manually_true_config_without_marker_refused(self):
        raw=b'image_pull_with_sync_fs = true # unmanaged\n';self.private(self.conf,raw)
        with self.assertRaises(ValueError):self.pick()
        self.assertEqual(self.conf.read_bytes(),raw);self.assertFalse(self.profile.exists())

    def test_existing_socket_or_network_state_no_fresh_profile(self):
        self.socket.symlink_to("absent")
        with self.assertRaises(ValueError):self.pick()
        self.socket.unlink()
        for field in ("guard-receipts","ipam"):
            directory=self.home/field;directory.mkdir(mode=0o700);(directory/"old").write_text("fixture")
            with self.assertRaises(ValueError):self.pick()
            (directory/"old").unlink();directory.rmdir()
        self.assertFalse(self.profile.exists())

    def test_invalid_marker_or_config_symlink_refused(self):
        self.profile.symlink_to("absent")
        with self.assertRaises(OSError):self.pick()
        self.profile.unlink();self.private(self.profile,b"invalid")
        with self.assertRaises(ValueError):self.pick()
        self.profile.unlink();self.conf.symlink_to("absent")
        with self.assertRaises(OSError):self.pick()
        self.assertFalse(self.profile.exists())


if __name__=="__main__":unittest.main()
