# Control plane metrics

The native Blood API exposes Prometheus text exposition at `GET /metrics`.
It renders a single durable store snapshot. Scrapes do not launch CRI
subprocesses, mutate state, or manufacture readiness. A failed store read
returns an HTTP error instead of a misleading empty scrape.

Access uses the same authentication boundary as other cluster API requests.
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

All samples are **gauges** describing the current API state; replica totals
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
Request latency, error counters, reconciliation freshness, live CRI resource
consumption, and audit events remain separate production requirements.
