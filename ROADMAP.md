# Roadmap

This is an experimental project. A checkbox records verified evidence,
not simply the presence of code.

## Initial single-node release gate

- [x] Pin and install the Blood v0.0.29 native compiler with SHA-256 validation.
- [x] Verify native compilation and execution, file/process capabilities,
  JSON, narrow FFI, real TCP sockets.
- [x] Build the native control plane and CRI transport; pass the local unit/protocol suite.
- [x] Exercise real kubectl JSON CRUD/discovery, scaling and Service allocation with a NotReady node; verify live HTTP watch.
- [ ] Repeat the unprivileged integration suite in CI.
- [ ] Standard kubectl v1.30 client discovery, Node/Namespace listing, real
  Deployment create, Pods and logs, scale, Service create/list, delete.
- [ ] Confirm containers really execute in containerd and Pods become Running
  from CRI-observed state.
- [ ] Verify deleted Pods are replaced, crashed containers restart correctly,
  CPU/RAM admission and replica scaling change actual runtime objects.
- [ ] Verify Pod-to-Pod traffic, ClusterIP forwarding and Service DNS.
- [ ] Restart the control plane, verify durable state and runtime identity,
  and reconcile without orphan or duplicate workloads.
- [ ] Verify Deployment deletion frees owned sandboxes, containers and
  Service endpoints, with no unrelated workload removal.
- [ ] Repeat the full suite in a clean disposable Linux amd64 VM; publish
  the successful CI evidence.

Do not call the MVP complete until every applicable gate above passes
against real infrastructure. A unit test, a mock CRI server, or an API
object alone is not a substitute for an executing container.

## Subsequent milestones

1. **Correctness:** improve list/watch semantics, cancellation, backpressure,
   validation, resourceVersion conflicts, retry/adoption guarantees, and
   restart recovery. Add additional finite-state verification of lifecycle and
   resource-accounting invariants.
2. **Workload fidelity:** improve multi-container support, rollout strategies,
   probes, image policy, resource quantities, Service types and endpoints.
3. **Operations:** metrics, structured logs, health checks, deterministic
   diagnostics, repeatable failure-injection tests and state migrations.
4. **Security before exposure:** authenticated TLS, authorization, admission,
   secret handling, service isolation and threat-model review.
5. **Future:** evaluate multi-node operation and interoperability using
   published compatibility matrices; no commitment to full conformance.

Maintain the pinned compiler version until a deliberate and tested upgrade.
