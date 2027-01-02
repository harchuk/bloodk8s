import contextlib
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest

M=runpy.run_path(str(Path(__file__).resolve().with_name('release-runner-proof.py')))
C='a'*40;M1='1'*32;M2='2'*32;B1='12345678-1234-1234-1234-123456789abc';B2='87654321-4321-4321-4321-cba987654321'


class RunnerProof(unittest.TestCase):
    def test_distinct_exact_jobs_and_boot_same_run_attempt_only_and_salted(self):
        make=M['make'];a=make(C,'1','1','package',M1,B1);b=make(C,'1','1','reproduce-independent',M2,B2)
        self.assertTrue(M['distinct'](a,b));raw=json.dumps(a);self.assertNotIn(M1,raw);self.assertNotIn(B1,raw)
        # Image-cloned machine-id is informative, not a VM identity test.
        clone=make(C,'1','1','reproduce-independent',M1,B2)
        self.assertTrue(M['distinct'](a,clone));self.assertEqual(a['saltedMachineIdSha256'],clone['saltedMachineIdSha256'])
        self.assertNotEqual(a['saltedMachineIdSha256'],make(C,'2','1','package',M1,B1)['saltedMachineIdSha256'])
        same_boot=make(C,'1','1','reproduce-independent',M2,B1)
        self.assertEqual(a['saltedBootIdSha256'],same_boot['saltedBootIdSha256']) # job is NOT salted into identity
        for bad in (a,same_boot,make(C,'1','1','package',M2,B2),make(C,'1','2','reproduce-independent',M2,B2),
                    make('b'*40,'1','1','reproduce-independent',M2,B2),dict(b,unexpected='x')):
            with self.assertRaises(ValueError):M['distinct'](a,bad)
        with self.assertRaises(ValueError):make(C,'1','1','not-reviewed-job',M2,B2)

    def test_complete_artifacts_strict_count_bytes_no_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);a=root/'a';b=root/'b';a.mkdir();b.mkdir();top='bloodk8s-'+C[:12]+'-linux-amd64'
            names=[top+'.tar.gz',top+'.tar.gz.sha256',top+'.sbom.cdx.json',top+'.build-info.json']
            for name in names:(a/name).write_bytes(name.encode());(b/name).write_bytes(name.encode())
            with contextlib.redirect_stdout(io.StringIO()):M['compare'](a,b,C)
            for name in names:
                (b/name).write_bytes(b'altered')
                with contextlib.redirect_stdout(io.StringIO()),self.assertRaises(ValueError):M['compare'](a,b,C)
                (b/name).write_bytes(name.encode())
            (b/names[0]).unlink();(b/names[0]).symlink_to(a/names[0])
            with contextlib.redirect_stdout(io.StringIO()),self.assertRaises(OSError):M['compare'](a,b,C)
            (b/names[0]).unlink();(b/names[0]).write_bytes(names[0].encode());(b/'extra').write_text('unexpected')
            with contextlib.redirect_stdout(io.StringIO()),self.assertRaises(ValueError):M['compare'](a,b,C)


if __name__=='__main__':unittest.main()
