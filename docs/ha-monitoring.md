# API-only HA monitoring

Use the separate HA profile for a two-replica active/passive control plane
with three etcd members. Do **not** apply the standalone local-runtime
reconciliation alerts to standby or API-only replicas.

## Signals and installation

| Actual source | What it establishes |
|---|---|
| Direct replica HTTPS `/metrics/ha` | Effective local role, completed real leader-proof outcomes, successful durable promotion and fence publications. Local active is not writer authority. |
| Direct authenticated HTTPS `/leaderz` probes | Observed current writer proof (exact 200, body `ok`, no-store); standby/fenced 503 is expected. Scrape failure means unknown. |
| Stable client endpoint's authenticated `/leaderz` probe | Active-only load-balancer route and writer proof from the client path, not full API/runtime readiness. |
| Each real etcd member's `/metrics` | Leader observations and monitoring reachability; absence alone cannot establish quorum loss. |

The templates are in the release's `monitoring/` directory:

- `prometheus-ha.yml.example` and `ha-alerts.yml`
- `blackbox-ha.yml.example` (standard Prometheus Blackbox Exporter)

Replace all example hosts/cluster labels with a consistent inventory.
Each API hostname must match that replica's certificate; the stable
address must be present in the active-only endpoint trust bundle.
Scrape replicas **directly**, not only through the load balancer. Use
the separate real etcd member addresses, never a round-robin service.
The three-member majority rule is explicitly for that topology;
review it if changing the supported layout.

Provision distinct least-privilege credentials in the shared HA client
policy: `auth-readers.sh add-metrics NAME` and `add-leader NAME`;
retrieve them via `metrics-token NAME` and `leader-token NAME`.
Follow the [HA shared policy procedure](control-plane-ha.md) for
initial provisioning or coordinated offline rotation; do not edit a
frozen policy independently on an active replica. Install only the
scope-specific tokens in owner-readable files on the monitoring host,
plus the public API trust bundle. Never copy the admin token, API private
keys, datastore writer credentials or storage keyring.

Use a trusted local Prometheus and Blackbox Exporter on an isolated
operator host. Blackbox has a credential-bearing target probe: bind
its HTTP listener to **127.0.0.1**, never publish or proxy `/probe` to
untrusted callers, and restrict its network egress to the fixed replica
and load-balancer addresses. Use a dedicated API CA/trust bundle, do
not follow redirects, and keep the leader token separate from scrape
credentials. Do not enable arbitrary targets or debugging access for
untrusted users. The exporter is an operator-managed dependency, not an
embedded component; choose a supported patched release. The configuration
was validated against the checksum-pinned Linux amd64
[Blackbox Exporter v0.30.0](https://github.com/prometheus/blackbox_exporter/releases/tag/v0.30.0).

etcd metrics must be reachable only through an approved private,
authenticated monitoring transport. The template illustrates verified
TLS with a dedicated monitoring client certificate on each member's
HTTPS metrics-capable endpoint. Do not reuse any writer or admin
certificate; confirm the monitoring identity has no KV read/write
permission for application data, and enforce network ACLs. If using a
separate private metrics listener, adapt the transport and port with the
same access restrictions; never expose public plaintext metrics.
The rule uses the documented genuine
[`etcd_server_has_leader`](https://etcd.io/docs/v3.6/metrics/) gauge.

Before starting, copy the templates to your configuration directory,
substitute the actual protected credentials/targets, and validate:

```sh
promtool check rules monitoring/ha-alerts.yml
promtool test rules monitoring/ha-alerts.test.yml
promtool check config --syntax-only monitoring/prometheus-ha.yml.example
# On the secured operator host with real provisioned files:
blackbox_exporter --config.file=/etc/bloodk8s-monitoring/blackbox.yml --config.check
blackbox_exporter --config.file=/etc/bloodk8s-monitoring/blackbox.yml \
  --web.listen-address=127.0.0.1:9115
promtool check config /etc/bloodk8s-monitoring/prometheus.yml
```

The checked configuration must reference `ha-alerts.yml` at its actual
relative path. Configure system supervision/Alertmanager according to
your operator platform; alert delivery is not part of the fixtures.
Protect the Prometheus listener and credential files. For multiple HA
clusters, use isolated probe modules/trust files and unique `cluster`
labels; ensure each probe module can reach only its intended targets.

## Alert response

Normal lease takeover may briefly leave **no** confirmed writer. The
two-minute critical windows allow that transition without paging; a
single failed proof, normal standby 503, fenced marker, promotion, or
counter reset alone is not an alert. A replica unreachable for five
minutes warns about reduced observability/redundancy, not split brain.
Tune these windows only after measuring your deployment and lease
configuration; they are not an SLA.

| Alert | First action |
|---|---|
| NoConfirmedWriter | Check actual direct authenticated probes, process liveness, datastore lease/leader/quorum and recent fencing logs. Do not force promotion. Distinguish absent probe evidence from a native 503. |
| OverlappingWriterEvidence | Verify each target is a distinct direct replica and rule labels are correct. Check actual etcd authority/lease and fencing, not just local markers. Probe samples may be skewed; sustained overlapping observations are not proof of concurrent commits. |
| ClientEndpointUnconfirmed | If a direct writer proof succeeds, inspect the active-only load balancer health/backend TLS, routing and common client trust. Otherwise investigate NoConfirmedWriter first. Optionally inhibit the client-path alert when NoConfirmedWriter fires for the same cluster. |
| RepeatedLeaderProofFailures | Examine actual datastore RPC timeouts, auth, disk/peer latency; inspect counter resets and role transitions. Do not renew or replace lease manually. |
| RequiredScrapeJobMissing / ReplicaInventoryInsufficient | Restore the expected scrape jobs/target inventory. Prometheus cannot detect a deliberately removed entire cluster from all targets; monitor expected inventory externally. |
| ReplicaTelemetryDown / LocalMetricsInvalid / ProbeEvidenceMissing | Check actual scrape target and scope-specific credential/TLS; validate the proper endpoint uses the expected metric family. Missing metrics must not be relabeled as zero or substituted for native authority. |
| EtcdScrapeDown / EtcdLeaderMetricMissing / EtcdObservationInsufficient | Restore private member monitoring and check actual quorum using the authorized datastore operations runbook. Missing scrapes/metrics are degraded observability, not proof of a dead etcd member or lost quorum. |
| EtcdNoObservedLeader | At least two observed members explicitly report no leader for two minutes. Investigate their peer connectivity, disk, election and actual quorum. Do not start a replacement cluster or remove members blindly. |

Use the local role/proof counter history only to correlate events;
`/leaderz` is the live authenticated authority proof. Alertmanager
inhibition can suppress redundant client-path alerts during a known
writer outage while leaving monitoring-blind alerts visible. Preserve
state, credentials, and fencing markers; follow the documented HA
recovery procedure rather than clearing them to silence an alert.

Useful PromQL:

```promql
bloodk8s_ha_local_role{job="bloodk8s-ha-local"} == 1
increase(bloodk8s_ha_promotions_total{job="bloodk8s-ha-local"}[15m])
increase(bloodk8s_ha_fences_total{job="bloodk8s-ha-local"}[15m])
sum by (cluster, outcome) (rate(bloodk8s_ha_leader_proofs_total{job="bloodk8s-ha-local"}[5m]))
probe_success{job=~"bloodk8s-ha-(authority|client)"}
etcd_server_has_leader{job="bloodk8s-ha-etcd"}
```

## Verification

Promtool 3.5.0 validated the configuration and 13 rules against 16
controlled PromQL scenarios, including ordinary standby, short expected
takeover, missing/stale telemetry, client-path failure and actual
leader metric behavior. Controlled series test the rule logic, not
measured runtime behavior.

The real Blackbox Exporter 0.30.0 loopback TLS contract test verifies
authenticated exact success, standby 503, malformed body/cacheability,
redirect denial, authorization rejection and untrusted certificates.
Its responses are controlled TLS fixtures, not a real HA cluster.
The separately tested native HA endpoint and failover evidence verify
actual authority. No live operator deployment, runtime HA, or
availability SLA is implied by the example configuration.
