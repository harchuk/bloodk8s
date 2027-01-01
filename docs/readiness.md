# Native health and readiness

Bloodk8s distinguishes process liveness from cluster readiness.

- `GET /livez` and `GET /healthz` return `200 ok` while the API process
  handles requests. They do not read state or probe runtime/network
  dependencies; a hung reactor may still fail to answer.
- `GET /readyz` requires the existing API authorization. Administrative
  access can query it; namespace-reader and metrics-only identities are
  not implicitly granted it. Keep the pinned local TLS transport.
- A ready response is `200 ok`; `GET /readyz?verbose=true` returns fixed
  component status lines even when healthy. Failure returns HTTP 503
  with the component summary. Neither raw errors, object identifiers,
  credentials, data values nor private paths appear in the response.
  Readiness responses are not cacheable.

```sh
kubectl get --raw /livez
kubectl get --raw '/readyz?verbose=true'
sudo bash scripts/systemd-health.sh ready
```

## Checks

| Component | Required observation |
| --- | --- |
| store | Validated durable snapshot read from the configured local or etcd backend; missing/corrupt state is not healthy. |
| cycle | Reconciliation completed in this process within 30 seconds of monotonic time. Completed errors are reported separately. |
| node | The actual runtime-managed node has exactly one Ready=True condition in the snapshot, and its latest reconcile succeeded within 30 seconds. |
| controller | Latest controller pass completed successfully within 30 seconds. |
| kubelet | Latest pass completed within 30 seconds without a typed storage/IO failure. StageFailed is shown as completed-with-errors rather than assumed success. |
| dataplane | Latest Service-sync pass succeeded within 30 seconds, a real forced sync succeeded within 45 seconds (15-second periodic repair), and the private desired/applied files are bounded, non-empty, equal and contain a services array. |
| dns | Dedicated 10.244.0.1:53/UDP actually returns matching ns.cluster.local A 10.244.0.1 answer. |

The fixed status vocabulary is `ok`, `unavailable`, `not-observed`,
`not-ready`, `unknown`, `stale`, `failed`, `completed-with-errors`,
`stale-sync`, `not-synchronized`, and `skipped`. Startup is not ready
until the relevant components have been observed in this process. Future
or missing monotonic timestamps fail closed.

The native DNS probe runs only after all other checks pass. It uses a
local host ownership of 10.244.0.1, a random transaction ID, a fixed
question, validates the response source,
question, transaction and expected A record, caps datagram size at 512
bytes, and uses 25 nonblocking receives with 10ms sleeps and a 250ms
monotonic deadline. It never probes an arbitrary name/address provided
by a client, and API-only startup never sends a query to an unrelated
network. This verifies the known local DNS health record, not DNSSEC or
all Pod/Service resolution paths.

The backend read has its own IO latency/timeout. A synchronous long
reconciliation may delay the API reactor entirely; operators must use
bounded client timeouts. Readiness checks do not mutate cluster state.

## Readiness is not workload convergence

A newly created Deployment, Pending unschedulable Pod, isolated container
image error or endpoint still converging does not by itself make the
whole API NotReady. Its actual status and reconciliation error metrics
describe that problem. Kubelet/cycle completed-with-errors is accepted
only when the store, actual node, controller, required dataplane and DNS
checks pass. The existing kubelet result groups per-workload and some
runtime observation failures; finer-grained global inventory failure
classification remains separate work.

Desired/applied equality describes the last real Service synchronization.
It does not assert that every newly created Service reached every desired
endpoint. The 45-second bound requires periodic actual dataplane repairs
rather than relying indefinitely on old matching files. Actual Pod-to-Pod
and ClusterIP traffic and service transitions are tested separately.

## Tests

- Native unit tests cover absent/stale/future observations, store failure,
  node readiness, dataplane mismatch, typed kubelet errors, workload
  errors and malformed/truncated DNS responses.
- Actual no-runtime HTTPS API integration checks 503 for NotReady node with
  DNS skipped, then moves only its initialized private test snapshot to
  exercise store-unavailable readiness while liveness remains HTTP 200.
- The disposable privileged E2E suite waits for actual readiness, pauses
  only the dedicated CoreDNS PID with fenced resume in an EXIT trap,
  requires HTTP 503 identifying actual DNS outage while liveness remains
  200, then requires real DNS recovery to 200. It also checks that an
  unavailable image does not invalidate readiness while healthy Pods run.
- The native DNS query was smoke-tested against the actual checksum-pinned
  CoreDNS 1.12.4 on an unprivileged loopback port, including failure when
  no listener is present. This is not full privileged cluster acceptance.

Never perform runtime fault injection on a non-disposable host.
