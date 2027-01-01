# Control plane metrics

The native Blood API exposes Prometheus text exposition at `GET /metrics`.
It renders a single durable store snapshot and a process-local reconciliation
statistics snapshot. Scrapes do not launch CRI
subprocesses, mutate state, or manufacture readiness. A failed store read
returns an HTTP error instead of a misleading empty scrape.

Access uses native bearer authentication. For scraping, provision a dedicated
metrics-only identity with `scripts/auth-readers.sh add-metrics NAME` and
export its token privately with `metrics-token NAME` as described in the
[monitoring guide](https://github.com/harchuk/bloodk8s/blob/main/monitoring/README.md). It cannot read workloads, discover
APIs, watch resources, mutate state, or access readiness. Do not supply the
bootstrap administrator credential to Prometheus.
For local debugging after configuring kubeconfig:

```sh
kubectl get --raw /metrics
kubectl get --raw /metrics | python3 tests/metrics-check.py
```

Keep the API on an isolated local connection. Do not expose an HTTP bearer
token or an unencrypted privileged API on an untrusted network. Prometheus
can read the credential from a restricted file; for remote scraping use
trusted authenticated TLS transport. No additional anonymous monitoring
endpoint is intended.

## Metric families

The cluster-state families below are **gauges** describing current API state; replica totals
and restart counts can decrease when objects are deleted. These are not
kube-state-metrics or metrics-server compatibility claims.

| Family | Labels | Meaning |
| --- | --- | --- |
| `bloodk8s_store_revision` | none | Durable cluster resource version |
| `bloodk8s_store_watch_events` | none | Entries retained in the watch journal |
| `bloodk8s_objects` | resource | Object counts by supported resource kind |
| `bloodk8s_nodes` | ready | Nodes by last observed Ready condition |
| `bloodk8s_pods` | phase | Pods by API phase; absent/unrecognized phases are Unreported |
| `bloodk8s_deployment_replicas` | state | Aggregate desired, observed and ready replicas |
| `bloodk8s_pods_assigned` | none | Persisted Pods with a scheduler assignment |
| `bloodk8s_containers_declared` | none | Containers in current Pod specifications |
| `bloodk8s_container_statuses` | none | Last observed container status entries |
| `bloodk8s_container_restarts` | none | Sum of restart counts on current Pod statuses |

Resource, state and condition labels come from a fixed vocabulary. Object
names, namespaces, image names, arbitrary user labels, and raw errors are
not emitted; empty series report zero. Node/Pod status reflects the latest
committed reconciliation, which can be stale if reconciliation stops.

## Reconciliation telemetry

These metrics are updated on actual completed reconciliation calls (not on
scrape or a synthetic timer). The component labels are `cycle`, `node`,
`controller`, `kubelet`, and `services`.

| Family | Type | Meaning |
| --- | --- | --- |
| `bloodk8s_reconcile_runs_total` | counter | Completed passes since API process start |
| `bloodk8s_reconcile_successes_total` | counter | Passes that completed without a reported failure |
| `bloodk8s_reconcile_errors_total` | counter | Failed passes, with bounded `reason` label |
| `bloodk8s_reconcile_last_completion_age_seconds` | gauge | Whole monotonic seconds since last completed pass |
| `bloodk8s_reconcile_last_success_age_seconds` | gauge | Whole monotonic seconds since last successful pass |
| `bloodk8s_reconcile_last_duration_milliseconds` | gauge | Elapsed duration of most recently completed pass |

Reasons are `io`, `malformed`, `json`, `node_not_ready`,
`service_sync`, and `stage_failed`. The node outcome reflects the real
CRI runtime/network readiness and node capacity result; failed service synchronization is
counted explicitly even if its function returned normally. A typed error
short-circuits the original reconciliation sequence, so later stages
retain older observation times. A degraded node does not prevent retries
or controller progress. The full cycle fails if any attempted stage
reports failure. A structured stderr error event accompanies each failure
with only component and reason, never raw errors or user input.

Controller success means its loop returned without a typed failure.
Kubelet reports a failed pass on observed CRI list, observation, creation,
restart or cleanup errors. Runtime observation loss clears stale container
readiness while retaining identity and restart accounting. Pass success
still does **not** assert workload convergence: monitor real Node and Pod
status alongside these counters. CRI observation requests have five-second deadlines and creation retries
use a bounded 2–30 second per-Pod/container backoff. Per-operation CRI
failure and retry metrics remain future work.

The Blood clock's monotonic nanoseconds measure durations and elapsed
ages, so wall-clock/NTP changes do not affect them; subtraction is checked
to avoid unsigned wrap. Ages and duration are omitted until the relevant
event actually occurred, and counters reset on process restart. Startup
bootstrap work before the ticker is excluded. The telemetry uses a
single short mutex for a coherent metrics snapshot; it does not create
watch journal events or write storage. While a long synchronous
reconciliation blocks the reactor, scrapes may be delayed; Prometheus
`up` and scrape timeouts remain necessary independent liveness indicators.

Request latency, individual CRI operation error counters, live CRI
resource consumption, and audit events remain separate production
requirements.

## Monitoring and alerts

See the [local monitoring guide](https://github.com/harchuk/bloodk8s/blob/main/monitoring/README.md) for a secure
scrape example, initial alert rules with PromQL unit tests, dashboard
queries, and action-oriented troubleshooting.


The service dataplane cache is not treated as permanent evidence: a
15-second forced synchronization repairs externally removed owned
iptables rules even if the API desired objects have not changed.
Actual firewall-drift recovery is asserted in the privileged suite.
