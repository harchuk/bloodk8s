"""Pure validation boundaries; no systemd service or actual privilege changes."""
import json
import os
from pathlib import Path
import runpy
import stat
from types import SimpleNamespace
import tempfile
import unittest
from unittest import mock

M=runpy.run_path(str(Path(__file__).resolve().parents[1]/'scripts/ha-service-preflight.py'))


def status(uid=1001,gid=1002,groups='1002',nnp='1',cap='0000000000000000'):
    return f'Uid:\t{uid} {uid} {uid} {uid}\nGid:\t{gid} {gid} {gid} {gid}\nGroups:\t{groups}\nNoNewPrivs:\t{nnp}\nCapInh:\t{cap}\nCapEff:\t{cap}\nCapPrm:\t{cap}\nCapBnd:\t{cap}\nCapAmb:\t{cap}\n'


class PreflightTest(unittest.TestCase):
    def test_exact_nonroot_zero_caps_nnp_and_groups(self):
        M['process_status'](status(),1001,1002)
        M['process_status'](status(groups=''),1001,1002)
        for value,uid,gid in ((status(uid=0),0,1002),(status(gid=0),1001,0),
                              (status(groups='1002 0'),1001,1002),(status(nnp='0'),1001,1002),
                              (status(cap='0000000000000001'),1001,1002),
                              (status()+'Uid:\t1001 1001 1001 1001\n',1001,1002),
                              (status().replace('CapBnd:\t0000000000000000\n',''),1001,1002),
                              (status().replace('Uid:\t1001 1001 1001 1001','Uid:\t1001 0 1001 1001'),1001,1002)):
            with self.assertRaises(ValueError):M['process_status'](value,uid,gid)

    def test_private_paths_and_exact_gateway(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);state=root/'state';state.mkdir(mode=0o700);release=root/'release';(release/'adapter/etcd').mkdir(parents=True)
            gateway=release/'adapter/etcd/gateway.py';gateway.write_text('# synthetic pure path fixture\n')
            cfg={'control_plane_mode':'ha-runtime-bound','storage_encryption':'aead-v1','gateway':str(gateway)}
            for name in ('ca','certificate','private_key','auth_file'):
                f=state/name;f.write_text('synthetic\n');f.chmod(0o600);cfg[name]=str(f)
            config=state/'etcd.config.json'
            def write(value):config.write_text(json.dumps(value));config.chmod(0o600)
            write(cfg);M['config_paths'](state,release,os.geteuid())
            outside=root/'outside';outside.write_text('synthetic');outside.chmod(0o600)
            (state/'symlink').symlink_to(outside)
            os.link(state/'ca',state/'hardlink')
            with self.assertRaises(ValueError): M['config_paths'](state,release,os.geteuid())
            (state/'hardlink').unlink()
            for replacement in ({'ca':str(outside)},{'ca':str(state/'symlink')},{'gateway':str(outside)},
                                {'storage_encryption':'none'},{'control_plane_mode':'single'},
                                {'certificate':cfg['ca']}):
                write(dict(cfg,**replacement))
                with self.assertRaises(ValueError):M['config_paths'](state,release,os.geteuid())
            write(cfg);(state/'ca').chmod(0o644)
            with self.assertRaises(ValueError):M['config_paths'](state,release,os.geteuid())
            (state/'ca').chmod(0o600)
            config.write_text(json.dumps(cfg)[:-1]+',"ca":"duplicate"}')
            with self.assertRaises(ValueError):M['config_paths'](state,release,os.geteuid())

    def test_visible_runtime_sentinel_refused(self):
        with mock.patch.object(os,'stat',side_effect=PermissionError):M['verify_runtime_paths_hidden']()
        with mock.patch.object(os,'stat',side_effect=FileNotFoundError):M['verify_runtime_paths_hidden']()
        with mock.patch.object(os,'stat',return_value=object()):
            with self.assertRaises(ValueError):M['verify_runtime_paths_hidden']()


    def test_exact_systemd_socket_mask_identity_and_readonly_mount(self):
        def info(**changes):
            base=dict(st_mode=stat.S_IFSOCK,st_uid=0,st_gid=0,st_nlink=1,st_dev=os.makedev(0,24),st_ino=19)
            return SimpleNamespace(**dict(base,**changes))
        self.assertTrue(M['socket_mask_identity'](info(),info()))
        for bad in (info(st_mode=stat.S_IFSOCK|0o600),info(st_mode=stat.S_IFLNK),info(st_uid=1000),info(st_gid=1000),info(st_nlink=2),info(st_dev=os.makedev(0,23)),info(st_ino=20)):
            self.assertFalse(M['socket_mask_identity'](info(),bad))
            self.assertFalse(M['socket_mask_identity'](bad,info()))
        mount='32 21 0:24 /systemd/inaccessible/sock /run/docker.sock ro,nosuid,nodev,noexec - tmpfs tmpfs rw\n'
        proof=M['socket_mask_mount'];path='/run/docker.sock';dev=os.makedev(0,24)
        self.assertTrue(proof(mount,path,dev))
        self.assertTrue(proof(mount.replace('/systemd/inaccessible/','/run/systemd/inaccessible/'),path,dev))
        for bad in (mount.replace('ro,','rw,'),mount.replace(',noexec',''),mount.replace('0:24','0:23'),mount.replace('/systemd/inaccessible/sock','/ordinary/sock'),mount.replace('/run/docker.sock','/run/other.sock'),mount+mount):
            self.assertFalse(proof(bad,path,dev))


if __name__=='__main__':unittest.main()
