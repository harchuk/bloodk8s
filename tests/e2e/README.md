# End-to-end tests

These tests are deliberately **not mocks**. They require a disposable Linux amd64 machine with root, cgroups, CNI privileges, a dedicated containerd daemon, working DNS, and network access to the container registry. Never run them against a production Kubernetes cluster or a shared runtime.

Follow the repository Quick Start to install the pinned compiler and build, then:

```sh
sudo bash scripts/setup-runtime.sh
sudo env BLOODK8S_E2E_DISPOSABLE=1 bash tests/e2e/run.sh
sudo bash scripts/setup-runtime.sh stop
```

The runner starts and stops the control-plane executable itself, creates temporary state, and checks that the kubeconfig targets loopback and the CRI socket lives under `/run/bloodk8s/`. Use a fresh dedicated runtime: the harness refuses to start when pre-existing sandboxes are detected. Running without root, dependencies, or CRI network access is a hard failure, not a skipped pass.

The test verifies discovery and Node/Namespace status, scheduler admission for oversized CPU/RAM requests, actual kernel-enforced container CPU/memory limits, two actual nginx containers and real sandbox IPs, logs, watch events, recreation after Pod deletion, container crash and restart, scaling, bounded rolling image update, absent-image failure/backoff, Pod-to-Pod traffic, ClusterIP, DNS, durable object identities across process restart, scale-down endpoint removal, DNS deletion, and cleanup through the ordinary kubectl API. The crash check verifies the container process's cgroup ownership before signaling it. A real BusyBox container probes networking; this does not depend on an unimplemented Kubernetes exec subresource.

Diagnostics default to `tests/e2e/artifacts`. The generated kubeconfig is removed and excluded from CI artifacts.

The independent Linux CI `guarded-daemon-sigkill` job uses the exact tested
native build artifact, pinned containerd 2.4.2 and runc 1.3.4 by SHA-256,
guarded CNI, and a disposable Linux runner. It signals only the privately
verified daemon through a pidfd, not shims, workloads or system containerd.
It verifies actual fail-closed network withdrawal on abrupt daemon death,
including ClusterIP and headless DNS, live API with NotReady/Unknown and
HTTPS503 readiness, deletion of desired state while the old real task lives,
same-state daemon restart, survivor UID/attempt accounting, replacement,
actual orphan/guard/veth/IPAM cleanup and HTTP, control-plane restart, and
refusal of closure by a sibling or stale owner. No host power-loss claim.
The exact isolated source passed before integration; the standard main job
is the continuing release gate. See [sanitized evidence](../../docs/benchmarks/guarded-containerd-sigkill-20270102.json).
