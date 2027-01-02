#!/usr/bin/env python3
"""Separate real CRI-only diagnostic, not the Bloodk8s host-recovery acceptance."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import signal
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
BASE=runpy.run_path(str(ROOT/"tests/e2e/host-power-loss.py"))
Guest=BASE["Guest"]
require,run,git,sha,download=(BASE[k] for k in ("require","run","git","sha","download"))
PINS=BASE["PINS"]
CID=re.compile(r"^[a-f0-9]{64}$")
TARGET="bloodk8s-cri-only-test.target"
RUNTIME_UNITS=("bloodk8s-network.service","bloodk8s-containerd.service")


class CriGuest(Guest):
    def provision(self,artifact,containerd,runc,kubectl,commit,image_syncfs=False):
        require(self.generation==1,"never reinstall after actual power loss")
        files=((artifact,"guest.tar.gz"),(containerd,"containerd.tar.gz"),(runc,"runc"),(kubectl,"kubectl"))
        for local,remote in files:self.upload(local,"/tmp/"+remote)
        self.ssh("sha256sum -c -",data="".join(f"{sha(local)}  /tmp/{remote}\n" for local,remote in files).encode())
        rel="/opt/bloodk8s/releases/"+commit
        sync_fixture="""
printf 'bloodk8s-cri-only-image-syncfs-v1\\n' >/var/lib/bloodk8s/cri-only-syncfs-fixture
test ! -e /etc/systemd/system/bloodk8s-network.service.d && test ! -L /etc/systemd/system/bloodk8s-network.service.d
install -d -m 0755 /etc/systemd/system/bloodk8s-network.service.d
cat >/etc/systemd/system/bloodk8s-network.service.d/90-cri-syncfs-fixture.conf <<'SYNCFS_EOF'
[Service]
ExecStartPost=/usr/bin/python3 /opt/bloodk8s/current/tests/e2e/cri-syncfs-fixture.py prepare
SYNCFS_EOF
chmod 0644 /etc/systemd/system/bloodk8s-network.service.d/90-cri-syncfs-fixture.conf
""" if image_syncfs else ""
        command=f"""set -eu
for path in /opt/bloodk8s /var/lib/bloodk8s /run/bloodk8s /usr/local/lib/bloodk8s /var/log/bloodk8s; do test ! -e "$path" && test ! -L "$path"; done
for unit in {' '.join(RUNTIME_UNITS)} {TARGET} bloodk8s-api.service bloodk8s-dns.service bloodk8s.target; do
  test ! -e /etc/systemd/system/"$unit" && test ! -L /etc/systemd/system/"$unit"
done
install -d -m 0755 {rel} /usr/local/bin
tar --no-same-owner -xzf /tmp/guest.tar.gz -C {rel}
cd {rel}
sha256sum -c VM-SHA256SUMS
test ! -e bin && test ! -e packaging/systemd/bloodk8s-api.service && test ! -e packaging/systemd/bloodk8s-dns.service
tar --no-same-owner -xzf /tmp/containerd.tar.gz -C /usr/local bin/containerd bin/containerd-shim-runc-v2 bin/ctr
install -o root -g root -m 0755 /tmp/runc /usr/local/bin/runc
install -o root -g root -m 0755 /tmp/kubectl /usr/local/bin/kubectl
/usr/local/bin/containerd --version | grep -F v2.4.2
/usr/local/bin/ctr --version | grep -F v2.4.2
/usr/local/bin/runc --version | grep -F 'runc version 1.3.4'
/usr/local/bin/kubectl version --client -o json | grep -F v1.30.0
ln -s {rel} /opt/bloodk8s/current
BLOODK8S_GUARDED_RUNTIME=1 bash scripts/guarded-mode.sh enable
bash scripts/setup-runtime.sh install
umask 077
printf 'bloodk8s-cri-only-power-loss-v1\\n' >/var/lib/bloodk8s/cri-only-power-loss-fixture
for unit in {' '.join(RUNTIME_UNITS)}; do install -m 0644 packaging/systemd/"$unit" /etc/systemd/system/"$unit"; done
{sync_fixture}
cat >/etc/systemd/system/{TARGET} <<'TARGET_EOF'
[Unit]
Description=Disposable CRI-only KVM power-loss diagnostic
Requires=bloodk8s-network.service bloodk8s-containerd.service
After=bloodk8s-network.service bloodk8s-containerd.service
[Install]
WantedBy=multi-user.target
TARGET_EOF
chmod 0644 /etc/systemd/system/{TARGET}
systemd-analyze verify --man=no {' '.join('/etc/systemd/system/'+u for u in RUNTIME_UNITS)} /etc/systemd/system/{TARGET}
systemctl daemon-reload
systemctl enable --now {TARGET}
# Commit only initial fixture installation. No sync after real RunPodSandbox
# or before the actual abrupt QEMU kill.
sync
"""
        self.ssh("sudo bash -se",data=command.encode(),timeout=600)

    def direct_phase(self,phase,body=None):
        require(phase in ("before-cut","before-empty","before-image","before-integrity","after-create","after-empty-create","after-image-create","after-integrity-create","after-observe","restart-runtime","after-restart-create"),"invalid direct phase")
        command="sudo env BLOODK8S_CRI_ONLY_POWER_LOSS_GUEST=1 python3 /opt/bloodk8s/current/tests/e2e/cri-only-power-loss-guest.py "+phase
        result=subprocess.run(["ssh","-p",str(self.port),*[str(x) for x in self.ssh_args()],
                               "ubuntu@127.0.0.1",command],input=None if body is None else json.dumps(body).encode(),
                               stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=240)
        stderr=result.stderr.decode(errors="replace")
        stages=("scope","runtime","old-inventory","pull-pause-image","image-integrity","initial-observe","direct-runp","observe","restart-dedicated-daemon")
        reached=[stage for stage in stages if "CRI-ONLY STAGE: "+stage in stderr.splitlines()]
        if result.returncode:
            classes=("AssertionError","AttributeError","CalledProcessError","FileNotFoundError","IndexError",
                     "JSONDecodeError","KeyError","NameError","OSError","PermissionError","ProcessLookupError",
                     "TimeoutExpired","TypeError","ValueError","AddressValueError","OverflowError")
            info={"directPhase":phase,"exitCode":result.returncode,"observedStages":reached,
                  "exceptionClasses":[cls for cls in classes if re.search(r"(?m)(?:^|[.])"+cls+r":",stderr)]}
            self.last_phase_failure=info
            print(json.dumps(info,sort_keys=True),flush=True)
            raise AssertionError("direct CRI diagnostic phase failed: "+phase)
        return json.loads(result.stdout)

    def direct_evidence(self,sid=None):
        result={}
        try:
            raw=self.ssh("sudo journalctl --no-pager -b -n 3000 -o json "
                         "--output-fields=MESSAGE,__MONOTONIC_TIMESTAMP -u bloodk8s-containerd.service",timeout=45).decode(errors="replace")
            result["allSandboxExitSequence"]=BASE["sandbox_exit_sequence"](raw)
            if sid is not None:
                require(CID.fullmatch(sid),"invalid private diagnostic sandbox identity")
                result["newSandboxExitSequence"]=BASE["sandbox_exit_sequence"](raw,only_id=sid)
            # No raw line/ID/path is retained. These exact source-related
            # messages distinguish a failed Wait vs shim disconnect.
            phrases=("failed to get task exit status","failed to get sandbox status",
                "cleaning up after shim disconnected","shim disconnected","failed to clean up after shim disconnected",
                "ttrpc: closed","rpc error: code = unavailable","rpc error: code = notfound",
                "rpc error: code = canceled","transport is closing","connection reset by peer",
                "context canceled","context deadline exceeded","failed to wait sandbox",
                "failed to load task","failed to handle sandbox","failed to load shim",
                "failed to cleanup bundle","failed to delete bundle","failed to create shim task",
                "failed to create containerd task","failed to create sandbox","failed to start sandbox",
                "failed to setup network","failed to destroy network","returns sandbox id",
                "received sandbox exit event","received sandbox container exit event",
                "panic:","fatal error","level=fatal","shim exited","shim process exited","failed to start shim",
                "failed to connect","failed to receive","failed to publish","failed to read pid","pid file",
                "failed to reap","failed to delete task","failed to cleanup task","failed to wait",
                "runc did not terminate successfully","starting signal loop","signal loop stopped")
            lines=raw.lower().splitlines()
            result["runtimeFixedCounts"]={p:sum(p in line for line in lines) for p in phrases}
            if sid:
                filtered=[line for line in lines if sid in line]
                result["newSandboxFixedCounts"]={p:sum(p in line for line in filtered) for p in phrases}
        except (OSError,subprocess.SubprocessError) as exc:
            result["containerdJournalUnavailable"]=type(exc).__name__
        try:
            kernel=self.ssh("sudo journalctl --no-pager -b -k -n 1000 -o cat",timeout=30).decode(errors="replace").lower()
            flags=("out of memory","oom-kill","oom_reaper","killed process","segfault at",
                   "trap invalid opcode","general protection fault","i/o error","ext4-fs error")
            result["kernelFixedFailureCounts"]={flag:kernel.count(flag) for flag in flags}
        except (OSError,subprocess.SubprocessError) as exc:
            result["kernelDiagnosticUnavailable"]=type(exc).__name__
        return result


def classify_direct(observed,sequence):
    # Only explicit, complete evidence for the newly created private sandbox.
    # A prior explicit Stop/Remove excludes the reproduction class.
    ordering=sequence.get("monotonicEventOrderCounts",{})
    no_prior_stop=sum(ordering.get(k,0) for k in (
        "exitAfterObservedRunReturnNoPriorStopObserved","exitAtObservedRunReturnNoPriorStopObserved",
        "exitBeforeObservedRunReturnNoPriorStopObserved"))
    if (observed["allObservationsReady"] is False and observed["actualNotReadyOrAbsentSamples"]>0
            and observed["actualGuardIpamSuccessfulSamples"]>0
            and sequence.get("uniqueSandboxExitCodes")=={"255":1}
            and sequence.get("pairedSandboxExitEventTypes")==1 and no_prior_stop==1
            and ordering.get("stopOrRemoveObservedBeforeOrAtFirstExit",0)==0):
        return "direct-cri-reproduces-new-sandbox-exit255"
    if (observed["allObservationsReady"] is True and observed["finalReady"] is True
            and observed["actualFinalProcess"] is True and observed["actualExactGuardIpam"] is True
            and observed["samples"]>=8 and sequence.get("uniqueSandboxExitCodes")=={}
            and sequence.get("runReturnWithoutObservedExit")==1):
        return "direct-cri-new-sandbox-remains-ready-30s"
    return "inconclusive"


def exact_post_cut_empty_inventory(after):
    counts=after.get("actualPostCutEmptyInventoryBeforeRun")
    require(after.get("actualOldSandboxCountBeforeRun")==0 and isinstance(counts,dict)
            and set(counts)=={"sandboxCount","receiptCount","vethCount","ipamOwnerCount"}
            and all(type(value) is int and value==0 for value in counts.values()),
            "postcut empty inventory before direct Run not exact")
    return counts


def exact_same_cached_image(initial,after):
    image=initial.get("actualCachedPauseImage")
    require(isinstance(image,dict) and set(image)=={"imageId","repoDigest","imageBytes"}
            and re.fullmatch(r"sha256:[a-f0-9]{64}",image.get("imageId", ""))
            and re.fullmatch(r"registry\.k8s\.io/pause@sha256:[a-f0-9]{64}",image.get("repoDigest", ""))
            and type(image.get("imageBytes")) is int and image["imageBytes"]>0
            and image==after.get("actualCachedPauseImageBeforeRun"),
            "exact prior cached pause image identity changed before Run")
    return image


def exact_syncfs_config_proof(proof):
    return proof=={"imagePullWithSyncFsConfigured":True,"pinnedContainerdConfigDumpRetainsSetting":True,
                   "actualCurrentDaemonLocalPullFallbackObserved":True,"actualDedicatedCriReady":True}


def main():
    require(os.geteuid()==0 and os.uname().sysname=="Linux" and os.uname().machine=="x86_64"
            and os.environ.get("BLOODK8S_CRI_ONLY_POWER_LOSS_DISPOSABLE")=="1"
            and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted",
            "requires explicit fresh rootful GitHub-hosted Linux amd64 runner")
    require(Path("/dev/kvm").is_char_device() and os.access("/dev/kvm",os.R_OK|os.W_OK)
            and hasattr(os,"pidfd_open") and hasattr(signal,"pidfd_send_signal") and len(PINS)==6,
            "actual KVM and pinned dependencies required")
    commit=git("rev-parse","HEAD").decode().strip()
    require(re.fullmatch(r"[a-f0-9]{40}",commit),"invalid exact source commit")
    artifacts=Path(os.environ["BLOODK8S_CRI_ONLY_POWER_LOSS_EVIDENCE"]).resolve()
    require(artifacts.is_dir() and not any(artifacts.iterdir()),"fresh evidence directory required")
    variant=os.environ.get("BLOODK8S_CRI_ONLY_VARIANT","reproduce")
    require(variant in ("reproduce","empty-before-cut","image-only-before-cut","image-integrity-before-cut","image-integrity-syncfs","restart-after-confirmed-exit"),"unknown fixed diagnostic variant")
    report={"schema":"bloodk8s-cri-only-kvm-pause-reboot-diagnostic-v1","sourceCommit":commit,"variant":variant,
            "classification":"inconclusive","wholeBloodk8sRecoveryVerified":False,
            "physicalHostPowerLossVerified":False,"multiHostRuntimeHaVerified":False,
            "stage":"initial-downloads"}
    guest=None
    after_id=None
    with tempfile.TemporaryDirectory(prefix="bloodk8s-cri-only-cut-") as tmp:
        work=Path(tmp)
        try:
            image,containerd,runc=(work/n for n in ("ubuntu.qcow2","containerd.tgz","runc"))
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                pending=[pool.submit(download,PINS[prefix+"_URL"],PINS[prefix+"_SHA"],path)
                         for prefix,path in (("IMAGE",image),("CONTAINERD",containerd),("RUNC",runc))]
                for job in pending:job.result()
            require(json.loads(run("qemu-img","info","--output=json",image))["format"]=="qcow2","unexpected pinned image format")
            kubectl=Path("/usr/local/bin/kubectl")
            require(sha(kubectl)==BASE["KUBECTL_SHA"],"unexpected pinned kubectl")
            archive=BASE["exact_artifact"](work,runtime_only=True)
            guest=CriGuest(work,image)
            report["stage"]="initial-cri-only-boot"
            guest.start()
            boot1=guest.await_boot()
            guest.provision(archive,containerd,runc,kubectl,commit,image_syncfs=variant=="image-integrity-syncfs")
            initial=guest.direct_phase({"empty-before-cut":"before-empty","image-only-before-cut":"before-image","image-integrity-before-cut":"before-integrity","image-integrity-syncfs":"before-integrity"}.get(variant,"before-cut"))
            require(initial["boot"]["bootID"]==boot1 and initial["nativeApiNeverInstalledAndAbsent"] is True,
                    "initial exact runtime boot identity not established")
            if variant in ("empty-before-cut","image-only-before-cut","image-integrity-before-cut","image-integrity-syncfs"):
                counts=initial["actualInitialEmptyInventory"]
                require(set(counts)=={"sandboxCount","receiptCount","vethCount","ipamOwnerCount"}
                        and all(value==0 for value in counts.values()),"empty-runtime baseline not exact")
                report["actualInitialEmptyInventory"]=counts
            else:
                require(initial["observed"]["allObservationsReady"] is True and initial["observed"]["samples"]>=5
                        and initial["observed"]["actualExactGuardIpam"] is True,"initial stable real direct sandbox not verified")
                report["initialDirectSandbox"]=initial["observed"]
            if variant in ("image-integrity-before-cut","image-integrity-syncfs"):
                proof=initial["actualPreCutImageIntegrity"]
                report["actualPreCutImageIntegrity"]=proof
                require(proof.get("verified") is True,"initial OCI/overlay proof unavailable")
            if variant=="image-integrity-syncfs":
                report["actualPreCutSyncfsConfigProof"]=initial["actualSyncfsConfigProof"]
                require(exact_syncfs_config_proof(report["actualPreCutSyncfsConfigProof"]),"pre-cut effective syncfs proof missing")
            report["initialNativeApiAbsent"]=True
            report["initialRuntimeContext"]=initial["runtimeContext"]
            report["stage"]="actual-cri-only-guest-sigkill"
            guest.power_cut()
            report["actualCut"]={"actualKvm":True,"exactQemuPidfdSigkill":True,"samePersistentQcow2Inode":True,"freshKernelBoot":False}
            guest.start()
            boot2=guest.await_boot()
            require(boot2!=boot1,"actual guest kernel did not reboot")
            report["actualCut"]["freshKernelBoot"]=True
            report["stage"]="direct-new-sandbox-after-cut"
            phase={"empty-before-cut":"after-empty-create","image-only-before-cut":"after-image-create","image-integrity-before-cut":"after-integrity-create","image-integrity-syncfs":"after-integrity-create"}.get(variant,"after-create")
            body=None
            if variant=="image-only-before-cut":body=initial["actualCachedPauseImage"]
            elif variant in ("image-integrity-before-cut","image-integrity-syncfs"):body={"image":initial["actualCachedPauseImage"],"preCutIntegrity":initial["actualPreCutImageIntegrity"]}
            after=guest.direct_phase(phase,body)
            require(after["boot"]["bootID"]==boot2 and after["nativeApiNeverInstalledAndAbsent"] is True
                    and after["boot"]["rootFilesystemUUID"]==initial["boot"]["rootFilesystemUUID"]
                    and after["boot"]["machineIdDigest"]==initial["boot"]["machineIdDigest"]
                    and after["dedicatedRuntimeConfigSha256"]==initial["dedicatedRuntimeConfigSha256"],
                    "same-disk/new direct sandbox/runtime identity not established")
            report["actualOldSandboxCountBeforeNewRun"]=after["actualOldSandboxCountBeforeRun"]
            if variant in ("empty-before-cut","image-only-before-cut","image-integrity-before-cut","image-integrity-syncfs"):
                report["actualPostCutEmptyInventoryBeforeRun"]=exact_post_cut_empty_inventory(after)
            if variant in ("image-only-before-cut","image-integrity-before-cut","image-integrity-syncfs"):
                report["actualSameCachedPauseImageBeforeAfterCut"]=exact_same_cached_image(initial,after)
            report["postCutRuntimeContext"]=after["runtimeContext"]
            report["initialAndPostCutFixedEnvironmentEqual"]=initial["runtimeContext"]["fixedEnvironmentDigest"]==after["runtimeContext"]["fixedEnvironmentDigest"]
            report["nativeApiAbsentAfterReboot"]=True
            report["sameRuntimeConfigurationAndFilesystem"]=True
            if variant=="image-integrity-syncfs":
                report["actualPostCutSyncfsConfigProof"]=after["actualSyncfsConfigProof"]
                require(exact_syncfs_config_proof(report["actualPostCutSyncfsConfigProof"]),"post-cut effective syncfs proof missing")
            if variant in ("image-integrity-before-cut","image-integrity-syncfs"):
                post=after["actualPostCutImageIntegrity"]
                report["actualPostCutImageIntegrity"]=post
                if post.get("verified") is not True:
                    require(after.get("directRunWithheldForIntegrity") is True and "sandboxId" not in after,
                            "corrupted or unverified image must not execute")
                    report["directRunWithheldForIntegrity"]=True
                    require(post.get("failureClass") in ("observed-digest-size-mismatch","observed-executable-metadata-mismatch"),
                            "OCI/overlay integrity unavailable, no mismatch classified")
                    report.update(stage="classified",classification="cached-pause-observed-integrity-mismatch-before-run")
                    print("DIAGNOSTIC RESULT:",variant,report["classification"],flush=True)
                    require(variant!="image-integrity-syncfs","syncfs mitigation did not preserve actual image integrity")
                    return
                require(post==report["actualPreCutImageIntegrity"],"verified pre/post image proof differs")
            after_id=after["sandboxId"]
            require(after_id!=initial.get("sandboxId") and CID.fullmatch(after_id)
                    and after["uid"]=="bloodk8s-cri-only-after-cut-20270102","exact new direct sandbox identity unavailable")
            report["actualNewDirectRunpReturnedPrivateExactId"]=True
            print("DIAGNOSTIC: actual new direct RunPodSandbox ID received",flush=True)
            report["stage"]="observe-new-direct-sandbox"
            observed=guest.direct_phase("after-observe",{"sandboxId":after_id,"uid":after["uid"]})
            require(observed["boot"]==after["boot"] and observed["sandboxId"]==after_id
                    and observed["dedicatedRuntimeConfigSha256"]==after["dedicatedRuntimeConfigSha256"]
                    and observed["nativeApiNeverInstalledAndAbsent"] is True,
                    "direct observation identity changed")
            if variant=="image-integrity-syncfs":
                require(exact_syncfs_config_proof(observed.get("actualSyncfsConfigProof")),"post-observation effective syncfs proof missing")
                report["actualAfterObservationSyncfsConfigProof"]=observed["actualSyncfsConfigProof"]
            report["newSandboxAfterCut"]=observed["observed"]
            evidence=guest.direct_evidence(after_id)
            report["postCutRuntimeEvidence"]=evidence
            classification=classify_direct(observed["observed"],evidence.get("newSandboxExitSequence",{}))
            if classification=="inconclusive":
                raise AssertionError("direct CRI result inconclusive; no whole-recovery claim")
            report["unassistedPostCutClassification"]=classification
            if variant=="restart-after-confirmed-exit":
                # Restart only after repeating exact new-ID paired exit255
                # and real NotReady+guard observations. A different result
                # cannot authorize the intervention or silently pass.
                require(classification=="direct-cri-reproduces-new-sandbox-exit255",
                        "no exact reproduced exit255; dedicated restart withheld")
                report["stage"]="restart-dedicated-containerd-after-confirmed-exit"
                restarted=guest.direct_phase("restart-runtime",{"sandboxId":after_id,"uid":after["uid"]})
                require(restarted["boot"]==after["boot"]
                        and restarted["dedicatedRuntimeConfigSha256"]==after["dedicatedRuntimeConfigSha256"]
                        and restarted["restart"]["actualNewDedicatedDaemonSameBootConfig"] is True,
                        "actual exact daemon restart not proven")
                report["actualRestart"]=restarted["restart"]
                report["stage"]="new-direct-sandbox-after-dedicated-restart"
                second=guest.direct_phase("after-restart-create")
                second_id=second["sandboxId"]
                require(CID.fullmatch(second_id) and second_id not in (after_id,initial["sandboxId"])
                        and second["uid"]=="bloodk8s-cri-only-after-restart-20270102"
                        and second["boot"]==after["boot"]
                        and second["dedicatedRuntimeConfigSha256"]==after["dedicatedRuntimeConfigSha256"]
                        and second["nativeApiNeverInstalledAndAbsent"] is True,
                        "new direct post-restart identity/config changed")
                after_id=second_id # finally diagnostics use exact current probe ID
                report["actualNewDirectRunpAfterRestartReturnedPrivateExactId"]=True
                report["oldSandboxCountBeforePostRestartRun"]=second["actualOldSandboxCountBeforeRun"]
                report["runtimeContextAfterRestart"]=second["runtimeContext"]
                report["stage"]="observe-new-direct-sandbox-after-restart"
                second_observed=guest.direct_phase("after-observe",{"sandboxId":second_id,"uid":second["uid"]})
                require(second_observed["boot"]==second["boot"] and second_observed["sandboxId"]==second_id
                        and second_observed["dedicatedRuntimeConfigSha256"]==second["dedicatedRuntimeConfigSha256"]
                        and second_observed["nativeApiNeverInstalledAndAbsent"] is True,
                        "post-restart observation identity changed")
                report["newSandboxAfterRestart"]=second_observed["observed"]
                new_evidence=guest.direct_evidence(second_id)
                report["postRestartRuntimeEvidence"]=new_evidence
                outcome=classify_direct(second_observed["observed"],new_evidence.get("newSandboxExitSequence",{}))
                require(outcome!="inconclusive","direct CRI post-restart comparison inconclusive")
                classification="dedicated-restart-"+outcome
            report.update(stage="classified",classification=classification)
            print("DIAGNOSTIC RESULT:",variant,classification,flush=True)
            if variant=="image-integrity-syncfs":
                require(classification=="direct-cri-new-sandbox-remains-ready-30s","syncfs mitigation failed actual direct runtime readiness")
                report["actualSyncfsFreshImageDurabilityGatePassed"]=True
        finally:
            try:
                if guest is not None:
                    try:
                        if getattr(guest,"last_phase_failure",None):
                            report["directPhaseFailure"]=guest.last_phase_failure
                        missing="postCutRuntimeEvidence" not in report or (report.get("stage")!="classified" and
                            variant=="restart-after-confirmed-exit" and "postRestartRuntimeEvidence" not in report)
                        if guest.proc is not None and guest.proc.poll() is None and guest.known_ready and missing:
                            report["lastAvailableRuntimeEvidence"]=guest.direct_evidence(after_id)
                    finally:
                        guest.close()
            finally:
                (artifacts/"cri-only-power-loss-result.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")


if __name__=="__main__":
    main()
