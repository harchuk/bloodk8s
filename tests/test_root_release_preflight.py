"""Pure root-release guard shape and fail-closed grammar, no privileged operations."""
import os
from pathlib import Path
import runpy
import stat
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

M=runpy.run_path(str(Path(__file__).resolve().parents[1]/'scripts/root-release-preflight.py'))
D='a'*64


class RootReleasePreflight(unittest.TestCase):
    def test_manifest_exact_and_no_duplicate_escape_or_special_names(self):
        parse=M['manifest_entries'];line=lambda name:f'{D}  {name}\n'.encode()
        self.assertEqual(parse(line('bin/bloodk8s')+line('scripts/run.sh')),
                         {'bin/bloodk8s':D,'scripts/run.sh':D})
        for value in (b'',line('/bin/x'),line('../x'),line('a/../b'),line('a//b'),line('./bin/x'),line('MANIFEST.sha256'),
                      line('a b'),line('a')+line('a'),b'no checksum\n',b'x'*(M['MAX_MANIFEST']+1)):
            with self.assertRaises(ValueError):parse(value)

    def test_trusted_directory_rejects_any_unsafe_ancestor(self):
        verify=M['trusted_directory'];good=SimpleNamespace(st_mode=stat.S_IFDIR|0o755,st_uid=0,st_gid=0)
        with patch.object(Path,'lstat',return_value=good):verify(Path('/a/b'))
        for bad in (SimpleNamespace(st_mode=stat.S_IFDIR|0o775,st_uid=0,st_gid=0),
                    SimpleNamespace(st_mode=stat.S_IFDIR|0o755,st_uid=1000,st_gid=0),
                    SimpleNamespace(st_mode=stat.S_IFLNK|0o777,st_uid=0,st_gid=0)):
            with patch.object(Path,'lstat',side_effect=[good,bad,good]):
                with self.assertRaises(ValueError):verify(Path('/a/b'))

    def test_trusted_file_nofollow_hardlink_and_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);path=root/'real';path.write_text('synthetic')
            path.chmod(0o600);link=root/'link';link.symlink_to(path)
            with self.assertRaises(OSError):M['trusted_reader'](link,512)
            hard=root/'hard';os.link(path,hard)
            with self.assertRaises(ValueError):M['trusted_reader'](path,512)
            hard.unlink()
            if os.geteuid()!=0 or os.getegid()!=0:
                with self.assertRaises(ValueError):M['trusted_reader'](path,512)
            else:
                with M['trusted_reader'](path,512,0o600)[0] as source:self.assertEqual(source.read(),b'synthetic')


if __name__=='__main__':unittest.main()
