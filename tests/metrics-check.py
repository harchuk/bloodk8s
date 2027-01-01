#!/usr/bin/env python3
"""Check Prometheus exposition returned by kubectl get --raw /metrics.

Example: kubectl get --raw /metrics | python3 tests/metrics-check.py \
    --pods 3 --pending 3 --replicas 3 --ready-nodes 0
"""
import argparse
from decimal import Decimal
import re
import sys

p = argparse.ArgumentParser(description=__doc__)
for field in ("pods", "pending", "running", "replicas", "ready-nodes",
              "services", "deployments", "ready-replicas"):
    p.add_argument("--" + field, type=int)
p.add_argument("--reconcile-degraded", action="store_true",
               help="Require real observed missing-runtime and missing-network errors")
p.add_argument("--native-only", action="store_true", help="Check direct native metrics without TLS proxy family")
p.add_argument("--require-api-latency", action="store_true", help="Require actual successful read observations")
args = p.parse_args()

# All labels and numeric exposition are bounded and deterministic. Histogram
# sums are exact decimal seconds; counts/buckets and ordinary gauges are ints.
sample = re.compile(r'(bloodk8s_[a-z_]+)(?:\{([a-z_]+="[A-Za-z0-9_.+]+"(?:,[a-z_]+="[A-Za-z0-9_.+]+")*)\})? ([0-9]+(?:\.[0-9]+)?)')
label_re = re.compile(r'([a-z_]+)="([A-Za-z0-9_.+]+)"')
histograms = {"bloodk8s_reconcile_duration_seconds", "bloodk8s_api_handler_duration_seconds"}
if not args.native_only:
    histograms.add("bloodk8s_api_request_duration_seconds")
metadata = {}
kinds = {}
samples = {}
hist_rows = {}
for line in sys.stdin.read().splitlines():
    if line.startswith("# HELP "):
        _, _, name, help_text = line.split(" ", 3)
        assert help_text
        entry = metadata.setdefault(name, set())
        assert "HELP" not in entry, name
        entry.add("HELP")
    elif line.startswith("# TYPE "):
        _, _, name, kind = line.split(" ", 3)
        assert kind == ("histogram" if name in histograms else "counter" if name.endswith("_total") else "gauge"), (name, kind)
        entry = metadata.setdefault(name, set())
        assert "TYPE" not in entry, name
        entry.add("TYPE")
        kinds[name] = kind
    elif line:
        m = sample.fullmatch(line)
        assert m, f"Malformed metric: {line!r}"
        name, labels, raw = m.groups()
        key = name + ("{" + labels + "}" if labels else "")
        assert key not in samples, f"Duplicate series: {key}"
        if name.endswith(("_bucket","_sum","_count")) and name.rsplit("_",1)[0] in histograms:
            family, suffix = name.rsplit("_",1)
            assert metadata.get(family) == {"TYPE","HELP"}, family
            parsed = dict(label_re.findall(labels or ""))
            assert len(parsed) == len(label_re.findall(labels or "")), key
            boundary = parsed.pop("le", None)
            assert (boundary is not None) == (suffix == "bucket"), key
            row = hist_rows.setdefault((family, tuple(sorted(parsed.items()))),{})
            role = boundary if boundary is not None else suffix
            assert role not in row, key
            if suffix == "sum":
                row[role] = Decimal(raw)
            else:
                assert "." not in raw, key
                row[role] = int(raw)
            samples[key] = row[role]
        else:
            if name == "bloodk8s_reconcile_last_duration_seconds":
                samples[key] = Decimal(raw)
                assert samples[key] >= 0
            else:
                assert "." not in raw, key
                samples[key] = int(raw)
            assert metadata.get(name) == {"TYPE", "HELP"}, f"Missing metadata: {name}"

bounds = ("0.001","0.005","0.01","0.025","0.05","0.1","0.25","0.5",
          "1","2.5","5","10","30","60","120","300","600","+Inf")
components = ("cycle", "node", "controller", "kubelet", "services")
for (family, labels), row in hist_rows.items():
    assert set(row) == set(bounds) | {"count","sum"}, (family, labels)
    buckets = [row[b] for b in bounds]
    assert buckets == sorted(buckets) and buckets[-1] == row["count"], (family, labels)
    assert row["sum"] >= 0 and (row["count"] != 0 or row["sum"] == 0)
    labels = dict(labels)
    if family == "bloodk8s_reconcile_duration_seconds":
        assert set(labels) == {"component","outcome"}
        assert labels["component"] in components and labels["outcome"] in {"success","failure"}
    else:
        assert set(labels) == {"verb","status_class"}
        assert labels["verb"] in {"GET","WATCH","POST","PUT","PATCH","DELETE","OTHER"}
        assert labels["status_class"] in {"2xx","3xx","4xx","5xx","none","other"}
for family in histograms:
    assert metadata.get(family) == {"TYPE","HELP"}, f"missing histogram family {family}"
    if args.require_api_latency and family != "bloodk8s_reconcile_duration_seconds":
        assert hist_rows.get((family,(("status_class","2xx"),("verb","GET"))),{}).get("count",0)>0, "no observed successful reads"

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
    for outcome,count in (("success",successes),("failure",errors)):
        row=hist_rows[("bloodk8s_reconcile_duration_seconds",(("component",c),("outcome",outcome)))]
        assert row["count"] == count, (c,outcome,row["count"],count)
    assert ("bloodk8s_reconcile_last_completion_age_seconds" + suffix in samples) == (runs > 0)
    assert ("bloodk8s_reconcile_last_duration_seconds" + suffix in samples) == (runs > 0)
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
