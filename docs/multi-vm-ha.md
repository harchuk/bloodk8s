# Separate Linux worker VM acceptance

The manually dispatched **Separate Linux VM worker HA acceptance** CI uses
two separately booted Ubuntu 24.04 amd64 guests, each with a distinct kernel
boot ID, private disk, dedicated containerd, guarded dynamic CNI/WireGuard
and CoreDNS. It requires real rootful QEMU networking on a **disposable**
Linux CI runner. It does not reuse or change the host containerd, existing
network interfaces, host firewall or default route. QEMU uses TCG by default
(2 vCPU and 2 GiB per guest); KVM is opt-in when available.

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
