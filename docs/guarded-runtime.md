# Guarded runtime admission path

The native guarded runtime path connects the previously independent lifecycle
planner to real CRI observation and dataplane publication. It does not advertise
the NetworkPolicy API. Ordinary configured runtime behavior remains unchanged
until the dedicated CNI guard is activated; guarded API-to-containerd E2E is
mandatory before activation on any existing workload.

* The CNI-chain mechanism writes a new root-owned mode-0600 receipt under an
  explicit mode-0700 root-owned directory, using an atomic non-overwriting
  file installation. The receipt binds the CNI container ID to the assigned
  IPv4, CNI config and observed veth/netns identity. No secret is stored.
  Verification re-inspects the kernel links, exact namespace inode, tc
  filters and IPv6 disable state; it never trusts the file alone. CNI DEL
  withdraws authorization while leaving the actual filter until veth deletion.
* In a launcher explicitly configured with
  `BLOODK8S_CNI_GUARD_VERIFY=/absolute/path/to/bloodk8s-guard` and
  `BLOODK8S_CNI_GUARD_STATE=/absolute/path/to/receipts`, kubelet reserves
  all assigned sandboxes before starting workloads. Runtime-observed managed
  sandboxes are freshly listed and inspected; each must have a live verified
  receipt. The complete plan binds the storage revision, process-local attempt
  identity, actual sandbox IDs, UIDs, IPs and ingress tuples.
* The existing guarded service adapter is invoked with the complete plan and a
  forced real publication, not a cached success. The native gate permits
  workload creation or start only after successful publication of that exact
  plan, unchanged storage revision, matching current sandbox and live CNI
  guard. Rechecks occur after slow image pulls and immediately before CRI start.
* Failed or incomplete observations invalidate the in-memory plan and publish
  a quarantine-only snapshot. Services reconciliation consumes the same plan
  or a closed snapshot rather than silently dropping the identity fence. A
  successfully closed dataplane is **not** readiness success. Durable desired
  or applied identity state without verifier configuration also blocks
  downgrade to the legacy unguarded runtime.
* Guarded mode's initial service publication starts closed, so no previous API
  status or persisted ACK authorizes a new workload. The setup/launcher must
  likewise never replay an old managed-binding snapshot before the native
  process has reconciled fresh observations. Stop or rebuild existing legacy
  sandboxes before enabling the new CNI chain; a partially migrated workload
  with no guard receipt is not eligible for admission.

The runtime gate is deliberately dependent on the actual configured
root-owned CNI verifier and existing runtime owner/etcd lease guard; API-only
integration tests do not create synthetic runtime success. Activation requires
a real privileged runtime test including CNI receipt disappearance, failed
publication, no new CRI starts, readiness 503, recovery, address reuse, DNS,
ClusterIP and legitimate same-bridge HTTP.
