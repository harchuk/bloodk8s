# Separate Linux worker VM acceptance

The manually dispatched **Separate Linux VM worker HA acceptance** CI uses
two separately booted Ubuntu 24.04 amd64 guests, each with a distinct kernel
boot ID, private disk, dedicated containerd, guarded dynamic CNI/WireGuard
and CoreDNS. It requires real rootful QEMU networking on a **disposable**
Linux CI runner. It does not reuse or change the host containerd, existing
network interfaces, host firewall or default route. The workflow requests
KVM only if the existing device is usable and an actual paused QEMU QMP
probe confirms KVM present and enabled; otherwise it explicitly falls
back to TCG (2 vCPU and 2 GiB per guest). Neither proves distinct physical hosts.

Pinned artifacts:
- Ubuntu cloud image release 20261017, the official
  [SHA256SUMS](https://cloud-images.ubuntu.com/releases/noble/release-20261017/SHA256SUMS),
  exact amd64 QCOW2 digest `04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94`.
- [containerd v2.4.2](https://github.com/containerd/containerd/releases/tag/v2.4.2)
  verified Linux amd64 release archive and
  [runc v1.3.4](https://github.com/opencontainers/runc/releases/tag/v1.3.4)
  verified Linux amd64 binary. Guest verifies actual installed versions.
- Existing pinned CNI plugins, CoreDNS, etcd, HAProxy and Blood compiler.
- Actual tested worker binaries copied from the exact source build; their
  SHA-256 checks run independently in both guests.
- The BusyBox Linux amd64 OCI manifest is
  `sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f`
  (Docker Hub Registry v2, library/busybox:1.36.1).

The control-plane fixture starts three real mutually authenticated encrypted
etcd members and two actual native HA API replicas with distinct pinned TLS
certificates and a shared client policy. The existing active-only HAProxy
passthrough mechanism receives connections on the isolated private bridge.
Both guest workers use real mTLS enrollment, real automatic Node/mesh
allocation, actual health/runtime capability proof and the native scheduler.
No Node or Pod state is seeded in this suite.

Acceptance requires:
1. Both separately booted worker VMs become genuinely Ready and schedulable.
2. Standard kubectl creates a two-replica Deployment and Service. The
   scheduler assigns the two actual workload Pods to different guests.
3. Real containerd IDs/status and cross-VM Pod HTTP, ClusterIP HTTP and
   in-Pod Service DNS work in both directions.
4. Kill the real active control-plane process, observe a different real
   etcd writer, reconnect both workers through the stable TLS LB, preserve
   acknowledged Pod UIDs and restore actual Service traffic.
5. Kill one entire guest VM; its Node becomes unschedulable and its already
   assigned Pod must not be silently moved or duplicated on the survivor
   without explicit fencing authorization.

This is deliberately a separate, bounded integration fixture. It requires
the remote health, capability and actual scheduler activation gates to be
implemented and verified before it can pass. A successful run demonstrates
separate Linux kernels/worker runtime states on the same CI physical host,
not an independent physical-host, availability-zone, storage-network or
long-duration HA certification. Do not claim success until the actual
workflow passes, and do not publish private fixture credentials or state.

## Latest actual qualification: pre-ACK transport failure

[Exact workflow run 53279326896](https://github.com/harchuk/bloodk8s/actions/runs/53279326896)
at `121c9eb9241aad121d19811e4beb76572b84d36d` failed the initial
two-worker Ready gate (303 s), despite actual QMP-enabled KVM and two
independently booted Linux guests. SSH boot gates passed in 19/18 s, pinned
runtime setup passed, and the initial actual active-only LB gate passed.
Both worker registrations materialized distinct Node CIDRs with actual
runtime/network observations true. No worker became genuinely Ready;
the workload-placement, cross-VM Service/DNS and actual owner-failover
steps were not reached.

[Sanitized actual stage measurements](benchmarks/two-linux-vm-pre-ack-121c9eb-20270102.json)
retain the explicit failure: three actual mesh-plan HTTP200 replies;
all three actual host apply operations completed (359–484 ms), followed
by successful clock begin and ACK-start. The three mesh ACK operations
returned transport failure or HTTP503; **zero HTTP200 ACKs, zero server
TTL, zero clock confirmation, zero watcher start, and zero lease-expired
diagnostic** were observed. Prior-active renewal was not reached.

The actual stable LB recorded 22 health-down transitions at approximately
5 s and 23 health-up transitions. Direct Node list requests through the
stable TLS endpoint included 13 HTTP200, 13 HTTP503, twelve remote
disconnects and one timeout. Native worker heartbeat-recovery requests
returned HTTP503 eleven times. These are measured transport/queue
failures, not a reason to extend worker lease deadlines or claim a
renewal fix. The bounded native log showed an active role, not continuous
attestation of etcd ownership at every transition. Runtime HA remains
unqualified; the next gate is actual timely authenticated control-plane
requests and mesh ACKs under the same real bound-policy setup.
