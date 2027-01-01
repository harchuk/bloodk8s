#!/usr/bin/env python3
"""Validate importable dashboard metadata and each PromQL expression syntax."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

dashboard = json.loads(Path(__file__).with_name("grafana-dashboard.json").read_text())
assert dashboard["uid"] == "bloodk8s-control-plane"
assert dashboard["schemaVersion"] >= 39
assert dashboard["__inputs"][0]["pluginId"] == "prometheus"
cells = set()
ids = set()
rules = []
for panel in dashboard["panels"]:
    assert panel["id"] not in ids and panel["datasource"]["uid"] == "${DS_PROMETHEUS}"
    ids.add(panel["id"])
    grid = panel["gridPos"]
    assert grid["x"] >= 0 and grid["y"] >= 0 and grid["w"] > 0 and grid["h"] > 0
    assert grid["x"] + grid["w"] <= 24
    for x in range(grid["x"], grid["x"] + grid["w"]):
        for y in range(grid["y"], grid["y"] + grid["h"]):
            assert (x,y) not in cells, "overlapping dashboard panels"
            cells.add((x,y))
    for target in panel["targets"]:
        assert target["datasource"]["uid"] == "${DS_PROMETHEUS}"
        expression = target["expr"].replace("${instance:regex}", ".*")
        assert "$" not in expression and 'job="bloodk8s"' in expression
        name = f"bloodk8s_dashboard_validation_{len(rules)}"
        rules.append({"record":name,"expr":expression})
assert len(ids) >= 8 and len(rules) >= 10
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / "rules.yml"
    path.write_text(json.dumps({"groups":[{"name":"dashboard-syntax","rules":rules}]}))
    subprocess.run([sys.argv[1] if len(sys.argv)>1 else "promtool","check","rules",str(path)], check=True)
print(f"PASS: Grafana dashboard {len(ids)} panels and {len(rules)} PromQL expressions")
