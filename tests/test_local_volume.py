import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("local_volume",Path(__file__).parents[1]/"scripts/local-volume.py")
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class VolumeTest(unittest.TestCase):
    def test_create_verify_retains_data_never_reuses_identity(self):
        with tempfile.TemporaryDirectory() as path:
            token="a"*64
            data=Path(mod.volume(path,token,"create",4096))
            (data/"marker").write_text("application data")
            self.assertEqual(mod.volume(path,token,"verify"),str(data))
            self.assertEqual((data/"marker").read_text(),"application data")
            with self.assertRaises(FileExistsError):
                mod.volume(path,token,"create",4096)
            other=Path(mod.volume(path,"b"*64,"create",4096))
            self.assertFalse((other/"marker").exists())
            self.assertEqual((data/"marker").read_text(),"application data")

    def test_symlinks_missing_marker_and_improper_root_are_refused(self):
        with tempfile.TemporaryDirectory() as path:
            token="c"*64
            root=Path(path)
            data=Path(mod.volume(path,token,"create",4096))
            data.rmdir()
            data.symlink_to("/tmp",target_is_directory=True)
            with self.assertRaises(OSError):
                mod.volume(path,token,"verify")
            data.unlink()
            data.mkdir()
            (root/token/"identity").unlink()
            with self.assertRaises(FileNotFoundError):
                mod.volume(path,token,"verify")
            alias=root/"alias"
            alias.symlink_to("/tmp",target_is_directory=True)
            with self.assertRaises(OSError):
                mod.volume(str(alias),token,"verify")
            os.chmod(root,0o755)
            with self.assertRaises(ValueError):
                mod.volume(path,token,"verify")

if __name__=="__main__":
    unittest.main()
