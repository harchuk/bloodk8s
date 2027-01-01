# Control plane metrics

The native Blood API exposes Prometheus text exposition at `GET /metrics`.
It renders a single durable store snapshot and a process-local reconciliation
statistics snapshot and a native handler latency snapshot. The TLS proxy
appends its transport histogram only after a successful authorized native
GET /metrics response. Scrapes do not launch CRI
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
| `bloodk8s_reconcile_last_duration_seconds` | gauge | Elapsed duration of most recently completed pass |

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

### Pre-stable duration gauge migration

The old `bloodk8s_reconcile_last_duration_milliseconds` gauge has been
replaced by `bloodk8s_reconcile_last_duration_seconds` to follow
Prometheus base-unit conventions, retaining the same component labels
and absent-before-observation semantics. Replace a query of the old
metric divided by 1000 with the new metric directly; do not divide by
1000 again. No deprecated duplicate milliseconds series is exported.

## Observed latency histograms

Three classic Prometheus histograms use cumulative fixed boundaries in
seconds, a `+Inf` bucket, monotonic count and exact cumulative duration sum:

| Family | Labels | Measured interval |
| --- | --- | --- |
| `bloodk8s_api_request_duration_seconds` | verb, status_class | TLS HTTP handler entry through completion of response writes, including native reactor wait and bounded body parsing/translation; WATCH measures full stream lifetime. |
| `bloodk8s_api_handler_duration_seconds` | verb, status_class | Native Blood dispatch entry through response decision, including auth, admission, store and audit; WATCH measures setup only. |
| `bloodk8s_reconcile_duration_seconds` | component, outcome | Actual completed stage or complete cycle monotonic duration, split into successful and failed passes. Complete-cycle wall time includes bounded inter-stage API breathing intervals; cycle freshness advances only when all stages finish or a typed error aborts the cycle. |

API verbs are GET, WATCH, POST, PUT, PATCH, DELETE, OTHER; classes are
2xx, 3xx, 4xx, 5xx, none and other. Paths, object identifiers, credentials,
and arbitrary labels are never exported. Both API histograms exclude
`/metrics` so scraping cannot distort observed request traffic. HTTP
errors produced before the respective handler (e.g. TLS handshakes or
HTTP parser refusal) are outside these families. The TLS family is absent
on direct native HTTP scrapes; normal operations should use authenticated
HTTPS. Native request samples are emitted only after actual observations;
the fixed reconciliation rows are present with zero counts until observed.

Watch setup and full stream duration are deliberately separate from
ordinary request alerts. An HTTP 200 stream head does not guarantee
successful completion of its watch events. Reconciliation failure
durations are measured stage attempts, not an individual CRI error RPC
latency or workload convergence. Comparing proxy and native averages for
the same requests can reveal time spent outside native execution; the
difference includes transport, scheduler wait and response writes. It
is **not** a measured queue or a direct per-request subtraction. No
queue-depth series, live CRI resource-consumption claim or per-RPC
latency exists yet.

## Monitoring and alerts

See the [local monitoring guide](https://github.com/harchuk/bloodk8s/blob/main/monitoring/README.md) for a secure
scrape example, initial alert rules with PromQL unit tests, dashboard
queries, and action-oriented troubleshooting.


The service dataplane cache is not treated as permanent evidence: a
15-second forced synchronization repairs externally removed owned
iptables rules even if the API desired objects have not changed.
Actual firewall-drift recovery is asserted in the privileged suite.

## Local HA replica telemetry

Scrape each replica directly over its own verified TLS connection at
`/metrics/ha`, with the least-privilege monitoring bearer generated by
`auth-readers.sh add-metrics` and `metrics-token`. The shared HA client
authorization policy must already contain the scraper identity (provision
or rotate it offline with the documented HA policy workflow). Do not
scrape through the active-only API load balancer when you need standby
or fenced observations. The dedicated leader-probe bearer is forbidden.

Unlike cluster-wide `/metrics`, the local endpoint is available to
authorized monitors on standby/fenced processes and does not read
datastore resources or assert authority:

- `bloodk8s_ha_local_role{role}`: one-hot effective local operational role
  (standalone, standby, active, fenced), including fail-closed local
  configuration and pending-state checks. An active marker is **not**
  current remote leadership proof; use authenticated `/leaderz` for that.
- `bloodk8s_ha_leader_proofs_total{outcome}`: completed remote authority
  comparison attempts, success or failure. A local refusal on standby,
  fenced, invalid configuration or missing owner does not create a fake
  remote failure. Network failure of an attempted comparison does.
- `bloodk8s_ha_promotions_total`, `bloodk8s_ha_fences_total`: successful
  durable active-role publications and new fence publications in the
  current process (never repeated for an already published fence).

Counters reset on process restart. A scrape cannot increment any of
these observations; there are no dynamic object, key, epoch or identity
labels. A healthy scrape is not an availability or runtime readiness
test. Alert on scrape failure and observed fence transitions separately;
never route traffic using these counters or local active-role markers.


The disposable three-member encrypted-etcd HA acceptance verifies actual
authorized active/standby/fenced scrapes, exact scope denial, real compare
success and a deliberately lost response to an actually successful
backend comparison (failure counted and recovery verified), durable
promotion/fence counters and process restart reset. Live Prometheus
3.5.0 parsing passed. The standalone stock-kubectl monitoring-scope
regression and full standalone API/reconciliation/persistence suite also
passed (exit 0, no runtime). See the
[sanitized actual evidence](benchmarks/ha-local-metrics-20270101.json).
This is local operational telemetry, not runtime HA.
