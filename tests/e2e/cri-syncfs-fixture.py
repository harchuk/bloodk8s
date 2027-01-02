#!/usr/bin/env python3
"""One fixture-owned containerd setting for the isolated image durability gate.

Pinned v2.4.2 CRI image_pull_with_sync_fs triggers local pull fallback in
internal/cri/config/config.go and WithSyncFs on unpack in image_pull.go.
Never use this on a real node; no production/default config is changed.
"""
import copy
import json
import os
from pathlib import Path
import runpy
import select
import stat
import subprocess
import sys
import tempfile
import tomllib

ROOT=Path(__file__).resolve().parents[2]
COMMON=runpy.run_path(str(ROOT/"tests/e2e/containerd-sigkill.py"))
GUEST=runpy.run_path(str(ROOT/"tests/e2e/host-power-loss-guest.py"))
require,run,private_file=(COMMON[k] for k in ("require","run","private_file"))
CONFIG=COMMON["CONFIG"]
SOCKET=COMMON["SOCKET"]
MARKER=Path("/var/lib/bloodk8s/cri-only-power-loss-fixture")
SYNC_MARKER=Path("/var/lib/bloodk8s/cri-only-syncfs-fixture")
UNIT="bloodk8s-containerd.service"
IMAGE_PLUGIN="io.containerd.cri.v1.images"
PINNED=b'[plugins."io.containerd.cri.v1.images".pinned_images]\n'
SETTING=b'[plugins."io.containerd.cri.v1.images"]\n  image_pull_with_sync_fs = true\n'
FALLBACK="Found 'ImagePullWithSyncFs' in CRI config which is incompatible with transfer service (not supported with transfer service). Falling back to local image pull mode."


def scope():
    require(os.geteuid()==0 and os.uname().sysname=="Linux" and os.uname().machine=="x86_64"
            and ROOT.is_relative_to(Path("/opt/bloodk8s/releases")) and not (ROOT/"bin").exists()
            and Path("/proc/1/comm").read_text().strip()=="systemd","not dedicated Linux fixture")
    require(private_file(MARKER)==b"bloodk8s-cri-only-power-loss-v1\n"
            and private_file(SYNC_MARKER)==b"bloodk8s-cri-only-image-syncfs-v1\n","missing explicit fixture markers")
    require(CONFIG.resolve()==CONFIG and CONFIG.parent.stat().st_uid==0
            and stat.S_IMODE(CONFIG.parent.stat().st_mode)==0o700,"not private dedicated configuration parent")


def parse_config(raw):
    doc=tomllib.loads(raw.decode("utf-8"))
    require(doc.get("version") in (3,4) and doc.get("root")=="/var/lib/bloodk8s/containerd"
            and doc.get("state")=="/run/bloodk8s/containerd-state" and doc.get("imports")==[],"not exact dedicated containerd config")
    grpc=doc.get("grpc") if doc["version"]==3 else doc.get("plugins",{}).get("io.containerd.server.v1.grpc")
    require(isinstance(grpc,dict) and grpc.get("address")=="/run/bloodk8s/containerd.sock","not exact dedicated CRI socket")
    image=doc.get("plugins",{}).get(IMAGE_PLUGIN)
    require(isinstance(image,dict) and image.get("pinned_images",{}).get("sandbox")=="registry.k8s.io/pause:3.10",
            "unexpected dedicated image plugin")
    return doc,image


def exact_add_setting(raw):
    doc,image=parse_config(raw)
    require("image_pull_with_sync_fs" not in image and "use_local_image_pull" not in image
            and raw.count(PINNED)==1 and SETTING not in raw,"unexpected preexisting image pull configuration")
    expected=copy.deepcopy(doc)
    expected["plugins"][IMAGE_PLUGIN]["image_pull_with_sync_fs"]=True
    result=raw.replace(PINNED,SETTING+PINNED,1)
    actual,_=parse_config(result)
    require(actual==expected,"setting changed other runtime configuration")
    return result


def require_daemon_not_started():
    output=run("systemctl","show",UNIT,"-p","MainPID","-p","ActiveState",timeout=5).decode().splitlines()
    require(sorted(output)==["ActiveState=inactive","MainPID=0"],"dedicated daemon already starting or active")
    try:SOCKET.lstat()
    except FileNotFoundError:return
    raise AssertionError("dedicated CRI socket path already present")


def prepare():
    scope()
    require_daemon_not_started()
    st=CONFIG.lstat()
    raw=private_file(CONFIG)
    amended=exact_add_setting(raw)
    # The fixture network service generates a fresh config at each boot.
    # Atomic replacement of this one private file before containerd starts;
    # no fsync on the runtime disk, no image/content/metadata alterations.
    tmp=None
    try:
        with tempfile.NamedTemporaryFile(dir=CONFIG.parent,prefix="syncfs-fixture-",delete=False) as stream:
            tmp=Path(stream.name);os.fchmod(stream.fileno(),0o600);stream.write(amended)
        require(os.path.samestat(st,CONFIG.lstat()) and private_file(CONFIG)==raw,"configuration changed during fixture edit")
        require_daemon_not_started()
        os.replace(tmp,CONFIG);tmp=None
        require(private_file(CONFIG)==amended,"dedicated setting update failed")
    finally:
        if tmp is not None:tmp.unlink(missing_ok=True)


def observed_fallback(raw,pid):
    results=[]
    for line in raw.splitlines():
        if not line.strip():continue
        row=json.loads(line)
        if row.get("_PID")==str(pid) and isinstance(row.get("MESSAGE"),str) and FALLBACK in row["MESSAGE"]:
            results.append(True)
    return bool(results)


def actual_syncfs_proof():
    scope()
    _,image=parse_config(private_file(CONFIG))
    require(image.get("image_pull_with_sync_fs") is True and "use_local_image_pull" not in image,"exact sync setting absent")
    # Parse the setting with the exact pinned containerd binary too; then
    # verify actual current daemon's own fallback log, not merely config text.
    dumped=run("/usr/local/bin/containerd","--config",str(CONFIG),"config","dump",timeout=10)
    require(len(dumped)<=1024*1024,"unexpected config dump")
    effective=tomllib.loads(dumped.decode("utf-8"))["plugins"][IMAGE_PLUGIN]
    require(effective.get("image_pull_with_sync_fs") is True,"pinned parser did not retain sync setting")
    fd=GUEST["owned_systemd_containerd"]()
    try:
        pid=int(run("systemctl","show",UNIT,"-p","MainPID","--value",timeout=5))
        require(pid>1 and not select.select([fd],[],[],0)[0],"actual dedicated daemon changed")
        journal=run("journalctl","-b","--no-pager","-u",UNIT,"-o","json","--output-fields=MESSAGE,_PID","-n","500",timeout=15)
        require(len(journal)<=4*1024*1024 and observed_fallback(journal,pid),"actual current daemon local image-pull fallback not observed")
        require(not select.select([fd],[],[],0)[0],"actual dedicated daemon changed")
        require(run("bash",str(ROOT/"scripts/setup-runtime.sh"),"cri-check",timeout=15)==b"","real CRI not ready")
        require(int(run("systemctl","show",UNIT,"-p","MainPID","--value",timeout=5))==pid
                and not select.select([fd],[],[],0)[0],"actual dedicated daemon changed after CRI readiness")
        return {"imagePullWithSyncFsConfigured":True,"pinnedContainerdConfigDumpRetainsSetting":True,
                "actualCurrentDaemonLocalPullFallbackObserved":True,"actualDedicatedCriReady":True}
    finally:os.close(fd)


if __name__=="__main__":
    require(sys.argv[1:]==["prepare"],"fixture only supports preparation")
    prepare()
