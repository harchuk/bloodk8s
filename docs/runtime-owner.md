# Dedicated host runtime ownership

The supported control-plane entry point is `scripts/run.sh` (also used by
the systemd API service). It exclusively locks the **fixed host inode**
`/run/bloodk8s/runtime-owner.lock` before acquiring the per-state-directory
`cluster.lock`. Changing the state directory cannot evade this host lock.
The supervisor and children retain the lock through shutdown and guarded
etcd lease release; kernel close releases it after the last holder exits.
Do not delete, rename or replace the runtime lock file while the host is in
use. Reboot removes the volatile runtime directory, not persistent API state.

The guard verifies the root-owned mode-0700 runtime directory, regular
mode-0600 lock inode without symlinks or hardlinks, and the root-owned
mode-0600 Unix socket. The actual socket peer must be the dedicated
`containerd` executable with
`--config /var/lib/bloodk8s/network/containerd.toml`. A foreign listener or
symlink is not accepted. The wrapper records its PID and lock descriptor;
before each new CRI mutation or service dataplane helper, the native
control plane verifies a live ancestor still holds the exact kernel flock.
Unconfigured/direct API-only launches do not gain runtime mutation access.
The normal operator setup must finish before launching the control plane.

For etcd-backed state, Blood additionally renews the actual etcd lease and
performs a linearizable transaction comparing the writer epoch and lease
association immediately before each new mutating CRI or network operation.
A rejected/missing owner, uncertain storage commit, expired lease, transport
failure or failed compare prevents that operation. Read-only runtime status
and logging are not guarded mutations.

**Limits:** root is trusted; this is not a sandbox against root manually
running `crictl`, editing files or manipulating network rules. Run manual
runtime setup/stop or host maintenance only with the API stopped. This
serializes cooperating control planes on a single host, not multiple hosts.
A CRI/CNI operation already in flight may finish after an etcd lease expires;
there is no atomic commit joining containerd, iptables and etcd. This is not
a cross-host fencing token accepted by containerd. Automatic runtime
failover remains disabled. Before any explicit transfer to another host,
the previous host must be positively fenced and workload/network identity
must be validated. Each mutation has additional process/etcd round-trip cost.

Tests use actual Linux flock and process ancestry with disposable paths,
including competing state directories, symlink/hardlink/mode and foreign
Unix listener rejection. Privileged E2E checks a second real launcher cannot
claim an already-owned dedicated CRI while normal workload reconciliation
continues. The unprivileged lock fixture is not a substitute for that E2E.
