# Local monitoring setup

Bloodk8s exposes actual aggregate API state and reconciliation telemetry on
authenticated HTTPS `/metrics`. The metric semantics, including limitations,
are documented in [control-plane metrics](../docs/metrics.md).

## Configure

- Use a trusted local Prometheus instance running on the cluster host. Do not
  expose the local API or Prometheus listener on an untrusted network.
- The provided `prometheus.yml.example` verifies the pinned API certificate,
  uses a protected bearer credential file, refuses redirects and scrapes the
  loopback TLS endpoint (TCP 6443). Copy the configuration and `alerts.yml`
  into your Prometheus configuration directory. Keep `job_name: bloodk8s` or
  adjust all rule selectors consistently.
- The current API requires administrative authorization for aggregate metrics.
  Namespace-reader credentials cannot read this endpoint. The monitoring
  process must therefore be trusted at the same level as the control-plane
  administrator until a dedicated scrape-only identity is implemented.
  **Do not hand the administrator token to a shared/remote Prometheus, sidecar,
  or third-party monitoring service.** Provision the local credential file
  privately with mode 0600, owned by the trusted Prometheus process user.
  Copy only the public `api.crt`, never `api.key`; keep certificate verification
  enabled. Update these files privately if credentials or certificates rotate.
- Validate before reloading. These checks do not start a server or require
  a running cluster. `promtool check config --syntax-only` checks the example
  without needing the private credential files. A full configuration check on
  the host will additionally require actual file paths.

```sh
promtool check rules monitoring/alerts.yml
promtool test rules monitoring/alerts.test.yml
promtool check config --syntax-only monitoring/prometheus.yml.example
```

The rule tests use controlled time-series fixtures to check PromQL behavior;
they are not container-runtime E2E tests. The separately tested
`kubectl get --raw /metrics` API path verifies real exported metrics.

## Alert handling

| Alert | First check and action |
| --- | --- |
| ScrapeUnavailable | `kubectl get --raw /healthz` with the generated kubeconfig; verify API and TLS proxy processes, certificate and token. Long synchronous CRI calls can block the reactor; inspect server logs. Do not disable certificate verification. |
| TelemetryMissing | `kubectl get --raw /metrics`; confirm image/binary release and that no relabeling rule dropped the cycle family. |
| ReconciliationStalled | Inspect component and preceding stage errors in the control-plane logs. For storage errors, stop writes and follow the [recovery procedure](../docs/state-recovery.md). Do not replace a corrupt snapshot with empty state. |
| ReconciliationRepeatedErrors | Use component and reason labels to locate `event=reconciliation_error` lines. Check filesystem, CRI and network sync diagnostics as appropriate; resolve the underlying failure rather than resetting counters. |
| ReconciliationNoSuccess | Check the last successful stage and reason counters. Investigate CRI, service dataplane or typed errors; controller/kubelet pass success alone does not prove workloads converged. |
| NodeNotReady | `kubectl get nodes -o wide`, `kubectl get nodes -o json`; check the dedicated CRI socket, CNI configuration, and procfs node capacity. Never override Ready manually. |
| DeploymentReplicasUnavailable | `kubectl get deployments -A`, `kubectl get pods -A`, inspect individual Pod status and logs. A rolling scale-up or cold image pull may temporarily trigger the condition. |
| PodsUnknown | `kubectl get pods -A`; inspect the affected Pod JSON and runtime connectivity, then watch reconciliation recover. |

These are initial single-node operational thresholds. Tune for actual workload
and image-pull latency but keep a bounded scrape timeout. Most component
alerts depend on successful scraping; a scrape failure is reported separately.
An entire monitoring server outage or removed target is not observable from
its own rules; use an independent monitoring heartbeat. Configure Alertmanager
separately to receive alerts. This repository does not deploy it.

## Dashboard queries

Use the following PromQL expressions as an initial Grafana/Prometheus dashboard,
with a 15-second scrape interval and a selected instance. All queries use
actual exported metric families. CPU usage, RAM usage, CRI request latency,
disk pressure and queue depth are not yet exported; use the host's own
monitoring for those metrics rather than inventing values.

| Panel | PromQL |
| --- | --- |
| API reachable | `up{job="bloodk8s"}` |
| Node condition | `bloodk8s_nodes{job="bloodk8s"}` |
| Pods by phase | `bloodk8s_pods{job="bloodk8s"}` |
| Deployment desired/observed/ready | `bloodk8s_deployment_replicas{job="bloodk8s"}` |
| Reconciliation completion age (seconds) | `bloodk8s_reconcile_last_completion_age_seconds{job="bloodk8s"}` |
| Reconciliation success age (seconds) | `bloodk8s_reconcile_last_success_age_seconds{job="bloodk8s"}` |
| Last pass duration (seconds) | `bloodk8s_reconcile_last_duration_milliseconds{job="bloodk8s"} / 1000` |
| Reconciliation failures (5m delta, grouped by component/reason) | `increase(bloodk8s_reconcile_errors_total{job="bloodk8s",component!="cycle"}[5m])` |
| Durable state revision | `bloodk8s_store_revision{job="bloodk8s"}` |
| Current-container restarts (gauge) | `bloodk8s_container_restarts{job="bloodk8s"}` |

The duration and age series are absent until the relevant event occurs.
Counters reset on process restart; use `increase()` rather than subtracting
cumulative values. The container restart sum is a gauge (deletion can reduce
its value), not a monotonic counter.

Prometheus upstream references:
[configuration](https://prometheus.io/docs/prometheus/latest/configuration/configuration/),
[alert rules](https://prometheus.io/docs/prometheus/latest/configuration/alerting_rules/),
and [rule unit testing](https://prometheus.io/docs/prometheus/latest/configuration/unit_testing_rules/).
The monitoring GitHub Actions workflow uses checksum-pinned promtool v3.5.0
to enforce the same validations.
