# Retained local filesystem volumes

The built-in read-only StorageClass `bloodk8s-local` provisions private, node-local directories on the dedicated runtime host. This is a single-node Filesystem/ReadWriteOnce path, not distributed storage, CSI or a block device service.

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: application
spec:
  storageClassName: bloodk8s-local
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 100Mi
---
apiVersion: v1
kind: Pod
metadata:
  name: application
spec:
  containers:
    - name: app
      image: busybox:1.36.1
      command: ["sh", "-c", "echo hello >/data/greeting; sleep 3600"]
      volumeMounts:
        - name: disk
          mountPath: /data
  volumes:
    - name: disk
      persistentVolumeClaim:
        claimName: application
```

The normal runtime setup creates `/var/lib/bloodk8s/volumes` mode 0700; the guarded launcher authorizes filesystem creation and verification. An operator may set `BLOODK8S_LOCAL_VOLUME_ROOT` to an existing private, owned, trusted absolute directory. Each binding uses a fresh cryptographically random directory identity, fsync'd on creation; neither a reused claim name nor a reset cluster UID reuses an old volume. Kubernetes metadata is committed only after the real directory exists and verification succeeds. An unbound claim reports Pending, prevents scheduler assignment, and cannot fabricate a CRI mount. A missing or substituted directory causes Failed/Lost instead of recreation with empty contents. Verify identity immediately before every new CRI container's mount. No arbitrary hostPath or symlink-following volume sources.

ReadWriteOnce means readable/writable by Pods on the same **single** node. The mount can be read-only on the source or on the individual container; either restriction wins. Pod and claim namespace identities must match. Root and private volume parents are not accessible to unrelated host users; the inner data directory is initially writable by arbitrary container UIDs. Control access by claim namespace and trusted Pod creation permissions. A user with permission to create Pods in a namespace can access that namespace's claims. Ownership within the application filesystem is the application's responsibility.

## Retain, backup and limitations

- API rejects deletion of a PVC referenced by an existing Pod (HTTP 409); delete referencing Pods first and confirm CRI cleanup.
- Removing a claim releases its PV metadata without deleting data. PVs and StorageClasses are controller-owned/read-only; the operator must manage retired data offline. There is no automatically destructive reclaim policy. Failed allocations and crashes between fsync and the metadata commit can retain orphan directories; do not assume any directory is safe to delete without confirming it is not referenced by state or a live runtime mount.
- A requested capacity is checked against currently observed filesystem free space at allocation; it is not a disk quota, reservation, expansion promise or isolation guarantee. Monitor free disk independently.
- Control-plane metadata backup/restore does **not** back up application data. Back up this dedicated volume root separately and maintain its exact path with its associated cluster metadata. Restore to the same trusted path while the runtime is stopped.
- No StorageClass customization, Delete reclaim, PVC resize, hostPath, block mode, arbitrary access modes, static PV provisioning, Secret/ConfigMap volumes, subPath, mount propagation, fsGroup, snapshots or multi-node failover. StatefulSets support up to four immutable local per-ordinal volume claim templates with Retain policy; see [StatefulSets](statefulsets.md). An explicit PVC shared by multiple Pod replicas remains the same single-node directory.
- API-only mode proves discovery, strict CRUD, true Pending and rejection of unsafe mounts. Filesystem tests exercise exclusive identity, retained data and hostile symlink paths. Privileged runtime E2E checks actual containerd write/read-only mounts, Pod replacement and retention; see CI for results.
