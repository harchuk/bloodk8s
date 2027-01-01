#!/usr/bin/env python3
"""Check Prometheus exposition returned by kubectl get --raw /metrics.

Example: kubectl get --raw /metrics | python3 tests/metrics-check.py \
    --pods 3 --pending 3 --replicas 3 --ready-nodes 0
"""
import argparse
import re
import sys

p = argparse.ArgumentParser(description=__doc__)
for field in ("pods", "pending", "running", "replicas", "ready-nodes",
              "services", "deployments", "ready-replicas"):
    p.add_argument("--" + field, type=int)
p.add_argument("--reconcile-degraded", action="store_true",
               help="Require real observed missing-runtime and missing-network errors")
args = p.parse_args()

# This endpoint intentionally emits only integer samples and bounded labels.
sample = re.compile(r'(bloodk8s_[a-z_]+(?:\{[a-z_]+="[A-Za-z_]+"(?:,[a-z_]+="[A-Za-z_]+")*\})?) ([0-9]+)')
family = re.compile(r"(bloodk8s_[a-z_]+)")
metadata = {}
samples = {}
for line in sys.stdin.read().splitlines():
    if line.startswith("# HELP "):
        _, _, name, help_text = line.split(" ", 3)
        assert help_text
        entry = metadata.setdefault(name, set())
        assert "HELP" not in entry, name
        entry.add("HELP")
    elif line.startswith("# TYPE "):
        _, _, name, kind = line.split(" ", 3)
        assert kind == ("counter" if name.endswith("_total") else "gauge"), (name, kind)
        entry = metadata.setdefault(name, set())
        assert "TYPE" not in entry, name
        entry.add("TYPE")
    elif line:
        m = sample.fullmatch(line)
        assert m, f"Malformed metric: {line!r}"
        key, value = m.groups()
        assert key not in samples, f"Duplicate series: {key}"
        samples[key] = int(value)
        name = family.match(key).group(1)
        assert metadata.get(name) == {"TYPE", "HELP"}, f"Missing metadata: {name}"

required = {
    "bloodk8s_store_revision",
    "bloodk8s_store_watch_events",
    "bloodk8s_pods_assigned",
    "bloodk8s_containers_declared",
    "bloodk8s_container_statuses",
    "bloodk8s_container_restarts",
    *(f'bloodk8s_nodes{{ready="{s}"}}' for s in ("True", "False", "Unknown")),
    *(f'bloodk8s_objects{{resource="{s}"}}' for s in
      ("nodes", "namespaces", "pods", "deployments", "replicasets", "services")),
    *(f'bloodk8s_pods{{phase="{s}"}}' for s in
      ("Pending", "Running", "Succeeded", "Failed", "Unknown", "Unreported")),
    *(f'bloodk8s_deployment_replicas{{state="{s}"}}' for s in
      ("desired", "observed", "ready")),
}
components = ("cycle", "node", "controller", "kubelet", "services")
reasons = ("io", "malformed", "json", "node_not_ready", "service_sync", "stage_failed")
required.update(f'bloodk8s_reconcile_runs_total{{component="{c}"}}' for c in components)
required.update(f'bloodk8s_reconcile_successes_total{{component="{c}"}}' for c in components)
required.update(f'bloodk8s_reconcile_errors_total{{component="{c}",reason="{r}"}}'
                for c in components for r in reasons)
assert set(samples) >= required, "Missing samples: " + repr(required - set(samples))
for c in components:
    suffix = f'{{component="{c}"}}'
    runs = samples["bloodk8s_reconcile_runs_total" + suffix]
    successes = samples["bloodk8s_reconcile_successes_total" + suffix]
    errors = sum(samples[f'bloodk8s_reconcile_errors_total{{component="{c}",reason="{r}"}}']
                 for r in reasons)
    assert runs == successes + errors, (c, runs, successes, errors)
    assert ("bloodk8s_reconcile_last_completion_age_seconds" + suffix in samples) == (runs > 0)
    assert ("bloodk8s_reconcile_last_duration_milliseconds" + suffix in samples) == (runs > 0)
    assert ("bloodk8s_reconcile_last_success_age_seconds" + suffix in samples) == (successes > 0)
if args.reconcile_degraded:
    assert samples['bloodk8s_reconcile_errors_total{component="node",reason="node_not_ready"}'] > 0
    assert samples['bloodk8s_reconcile_errors_total{component="services",reason="service_sync"}'] > 0
    assert samples['bloodk8s_reconcile_errors_total{component="kubelet",reason="stage_failed"}'] > 0
    assert samples['bloodk8s_reconcile_errors_total{component="cycle",reason="stage_failed"}'] > 0
    assert samples['bloodk8s_reconcile_successes_total{component="cycle"}'] == 0

assert sum(samples[n] for n in required if n.startswith("bloodk8s_pods{")) == samples['bloodk8s_objects{resource="pods"}']
assert sum(samples[n] for n in required if n.startswith("bloodk8s_nodes{")) == samples['bloodk8s_objects{resource="nodes"}']
for supplied, name in (
    (args.pods, 'bloodk8s_objects{resource="pods"}'),
    (args.pending, 'bloodk8s_pods{phase="Pending"}'),
    (args.running, 'bloodk8s_pods{phase="Running"}'),
    (args.replicas, 'bloodk8s_deployment_replicas{state="desired"}'),
    (args.ready_replicas, 'bloodk8s_deployment_replicas{state="ready"}'),
    (args.ready_nodes, 'bloodk8s_nodes{ready="True"}'),
    (args.services, 'bloodk8s_objects{resource="services"}'),
    (args.deployments, 'bloodk8s_objects{resource="deployments"}'),
):
    if supplied is not None:
        assert samples[name] == supplied, f"{name}: expected {supplied}, got {samples[name]}"
print("PASS: native /metrics aggregate state and Prometheus format")
