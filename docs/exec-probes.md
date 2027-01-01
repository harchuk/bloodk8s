# Native exec readiness and liveness probes

Blood evaluates supported exec probes using the dedicated CRI adapter
and the exact observed Running container ID. The adapter invokes CRI
ExecSync with an argv vector, not a host shell, and returns only a
success/failure classification. Probe stdout/stderr are discarded;
transport failures are unknown observations and do not trigger a
liveness restart. A successful runtime call with nonzero exit status,
or a runtime-confirmed command timeout, is a failed probe.

Supported container fields:

```yaml
readinessProbe:
  exec:
    command: ["sh", "-c", "test -f /tmp/ready"]
  initialDelaySeconds: 0
  periodSeconds: 2
  timeoutSeconds: 1
  successThreshold: 2
  failureThreshold: 2
livenessProbe:
  exec:
    command: ["sh", "-c", "test -f /tmp/live"]
  initialDelaySeconds: 2
  periodSeconds: 2
  timeoutSeconds: 1
  failureThreshold: 2
```

Limits: 1–32 argv entries, at most 4096 bytes per entry and 8192 in
total; no NUL, nonempty executable. Initial delay 0–600 seconds (default
0), period 1–60 (10), timeout 1–3 (1), readiness success/failure thresholds
1–10 (1/3), liveness successThreshold must be 1. Unsupported HTTP, TCP,
gRPC and startup probes, caller-selected probe termination grace and
other unknown fields are rejected at admission.

Readiness starts false for each actual container ID until required
consecutive successes, and becomes false after the failure threshold.
An unknown observation fails readiness closed. Running is independent
of readiness; the Pod's observed Ready and ContainersReady and Service
Endpoints/EndpointSlices follow this status. A failing liveness probe
latches the failure for the exact container ID. Always and OnFailure
reconcile replacement with bounded backoff and actual restart accounting;
Never requests a stop and retains the actual terminal exit status.
Neither readiness failure nor unknown liveness observation kills a
container. Existing containers without probes retain the Running-based
readiness default.

The dedicated containerd configuration detects and verifies the
`drain_exec_sync_io_timeout = "1s"` runtime setting (supported by pinned
2.4.2) to bound post-exit IO drain. The adapter's transport deadline
allows the command timeout, drain allowance and overhead; interrupted
or unconfirmed observations remain Unknown. See the pinned containerd
[runtime configuration](https://github.com/containerd/containerd/blob/v2.4.2/internal/cri/config/config.go)
and [ExecSync implementation](https://github.com/containerd/containerd/blob/v2.4.2/internal/cri/server/container_execsync.go).
Older installations without the setting still use the bounded client
deadline, but cannot claim a bounded runtime-side pipe drain.

Current implementation is serial and bounded to two actual probe RPCs
per reconciliation, with rotating Pod/container traversal. Periods and
delays are minimum intervals, best effort rather than guaranteed precise
scheduling under load; delay begins at first observation of a container
ID. Counters are intentionally process-local and reset on new IDs or
control-plane/runtime-observation recovery (no stale readiness asserted
after recovery). A crash between liveness-induced stop and removal is
not yet a durable cross-restart restart-intent transaction; runtime
observed exit status and restart policy govern recovery. The runtime
ownership fence applies to all probe executions as ExecSync may change
container state.

See `tests/probes-api.sh`, native probe state tests, the actual ExecSync
gRPC wire tests and `tests/e2e/exec-probes.sh`. The latter manipulates
marker files only inside the actual disposable test container and asserts
real container replacement and derived endpoint addresses.
