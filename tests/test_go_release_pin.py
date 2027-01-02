"""Pure archive/path/marker policy tests; no Go network, compile or fake evidence."""
import io
import os
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest

M=runpy.run_path(str(Path(__file__).resolve().parents[1]/'scripts/install-go-release.py'))


def archive(path,entries):
    with tarfile.open(path,'w:gz') as out:
        for name,kind in entries:
            item=tarfile.TarInfo(name);item.type=kind;item.mode=0o755 if kind==tarfile.DIRTYPE else 0o644
            data=b'fixture' if kind==tarfile.REGTYPE else b'';item.size=len(data)
            if kind==tarfile.SYMTYPE:item.linkname='go/bin/go'
            out.addfile(item,io.BytesIO(data) if data else None)


class GoReleasePin(unittest.TestCase):
    def test_safe_archive_and_reject_traversal_duplicate_link(self):
        regular=[('go',tarfile.DIRTYPE),('go/bin',tarfile.DIRTYPE),('go/bin/go',tarfile.REGTYPE),('go/VERSION',tarfile.REGTYPE)]
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);a=root/'safe.tgz';dest=root/'dest';dest.mkdir();archive(a,regular);M['extract_verified'](a,dest)
            self.assertEqual((dest/'go/bin/go').read_bytes(),b'fixture')
            for n,extra in enumerate(([('../outside',tarfile.REGTYPE)],[('/go/bad',tarfile.REGTYPE)],[('go/bin/go',tarfile.REGTYPE)],[('go/linked',tarfile.SYMTYPE)])):
                a=root/f'bad-{n}.tgz';d=root/f'dest-{n}';d.mkdir();archive(a,regular+extra)
                with self.assertRaises(ValueError):M['extract_verified'](a,d)
                self.assertEqual(list(d.iterdir()),[])

    def test_changed_executable_refused_before_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'bin').mkdir();tool=root/'bin/go';tool.write_text('not an executable');tool.chmod(0o700)
            marker=root/M['MARKER'];marker.write_text(M['GO_ARCHIVE_SHA']+'\n'+'a'*64+'\n');marker.chmod(0o600)
            with self.assertRaisesRegex(ValueError,'installed Go executable differs'):
                M['verified_install'](root,os.environ)

    def test_exact_digest_marker_nofollow_and_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);p=root/M['MARKER'];marker=M['GO_ARCHIVE_SHA']+'\n'+'a'*64+'\n';p.write_text(marker);p.chmod(0o600);self.assertEqual(M['safe_marker'](root),'a'*64)
            p.write_text(marker+'x')
            with self.assertRaises(ValueError):M['safe_marker'](root)
            p.write_text('0'*64+'\n')
            with self.assertRaises(ValueError):M['safe_marker'](root)
            p.write_text(marker);p.chmod(0o644)
            with self.assertRaises(ValueError):M['safe_marker'](root)
            p.chmod(0o600);link=root/'copy';os.link(p,link)
            with self.assertRaises(ValueError):M['safe_marker'](root)
            link.unlink();p.unlink();link.write_text(marker);p.symlink_to(link)
            with self.assertRaises(OSError):M['safe_marker'](root)


if __name__=='__main__':unittest.main()
