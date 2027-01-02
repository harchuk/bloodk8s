#!/usr/bin/env python3
"""Actual private TLS API and stock kubectl server dry-run/diff. No CRI claim."""
import copy
import http.client
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
STATE = Path(sys.argv[1]).resolve()
assert Path(os.environ["BLOODK8S_STATE_DIR"]).resolve() == STATE
assert Path(os.environ["KUBECONFIG"]).resolve() == STATE / "kubeconfig"
NS = "dry-run-probe"
CA = ssl.create_default_context(cafile=str(STATE / "api.crt"))
TOKEN = (STATE / "auth.token").read_text().strip()
K = os.environ.get("KUBECTL", "kubectl")
SNAP = STATE / "cluster.json"
MARKER = STATE / "cluster.initialized"
PREFIX = {
    "ConfigMap": f"/api/v1/namespaces/{NS}/configmaps",
    "Deployment": f"/apis/apps/v1/namespaces/{NS}/deployments",
    "Service": f"/api/v1/namespaces/{NS}/services",
}


def kc(*args, expected=0, output=True):
    proc = subprocess.run([K, "--request-timeout=10s", "--cache-dir",
                           str(STATE / "dry-run-cache"), *args],
                          capture_output=True, text=True, timeout=25)
    if proc.returncode != expected:
        raise AssertionError((args, proc.returncode, proc.stderr[-500:]))
    return proc.stdout if output else ""


def req(method, path, body=None, code=200, content="application/json", token=TOKEN):
    connection = http.client.HTTPSConnection("127.0.0.1", 6443, context=CA, timeout=10)
    headers = {"Authorization": "Bearer " + token, "Content-Type": content}
    payload = None if body is None else json.dumps(body).encode()
    try:
        connection.request(method, path, body=payload, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        assert response.status == code, (method, path, response.status, raw[:350])
        if code < 300 and "dryRun=All" in path:
            assert response.getheader("Cache-Control") == "no-store"
        return json.loads(raw)
    finally:
        connection.close()


def saved():
    return SNAP.read_bytes(), MARKER.read_bytes()


def settled():
    # The actual control loop is paced at ~1 second. Wait for two complete
    # quiet cycles after each deliberate real mutation, not just one poll.
    deadline = time.monotonic() + 30
    last = saved()
    while time.monotonic() < deadline:
        time.sleep(2.2)
        now = saved()
        if now == last:
            return now
        last = now
    raise AssertionError("local controller state never settled")


def file(obj, suffix=""):
    path = STATE / ("dry-run-" + obj["kind"].lower() + "-" + obj["metadata"]["name"] + suffix + ".json")
    path.write_text(json.dumps(obj))
    return str(path)


def item(obj):
    return PREFIX[obj["kind"]] + "/" + obj["metadata"]["name"]


def desired(obj):
    # Generated metadata may differ between a preview and later actual
    # operation. Check effective admitted fields and ownership, not a
    # hypothetical version as a durable resource identity.
    m = obj["metadata"]
    return (obj.get("data"), obj.get("spec"), obj.get("immutable"),
            m.get("labels", {}), m.get("annotations", {}),
            m.get("managedFields", []), m.get("generation"))


def compare(preview, actual, same_uid=False):
    assert desired(preview) == desired(actual), (preview["kind"], "admitted projection differs")
    if same_uid:
        assert preview["metadata"]["uid"] == actual["metadata"]["uid"]


def expect_unchanged(before):
    assert saved() == before, "dry-run changed durable snapshot or format marker"


def main():
    kc("create", "namespace", NS)
    objects = [
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "preview-cm", "namespace": NS},
         "data": {"key": "initial"}},
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "preview-dep", "namespace": NS},
         "spec": {"replicas": 0, "selector": {"matchLabels": {"app": "preview-dep"}},
                  "template": {"metadata": {"labels": {"app": "preview-dep"}},
                               "spec": {"containers": [{"name": "app", "image": "busybox:1.36.1"}]}}}},
        {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "preview-svc", "namespace": NS},
         "spec": {"selector": {"app": "preview-dep"}, "ports": [{"port": 80, "targetPort": 8080}]}},
    ]
    baseline = settled()
    previews = {}
    for obj in objects:
        path = file(obj)
        create_preview = json.loads(kc("create", "-f", path, "--field-manager=owner-a",
                                       "--dry-run=server", "--show-managed-fields", "-o", "json"))
        previews[obj["kind"]] = create_preview
        assert create_preview["metadata"]["uid"]
        assert create_preview["metadata"]["resourceVersion"]
        apply_preview = json.loads(kc("apply", "--server-side", "--dry-run=server",
                                      "--field-manager=owner-a", "--show-managed-fields", "-f", path, "-o", "json"))
        assert apply_preview["metadata"]["name"] == obj["metadata"]["name"]
        assert apply_preview["metadata"]["managedFields"]
        assert kc("diff", "--server-side", "--field-manager=owner-a", "-f", path, expected=1)
        req("GET", item(obj), code=404)
        expect_unchanged(baseline)

    prospective = copy.deepcopy(objects[1])
    prospective["metadata"]["name"] = "preview-only-workload"
    prospective["spec"]["replicas"] = 2
    req("POST", PREFIX["Deployment"] + "?dryRun=All", prospective, code=201)
    # No child Pods/ReplicaSets/Endpoints are created even after real loops.
    time.sleep(2.2)
    expect_unchanged(baseline)
    for resource in ("pods", "replicasets", "services", "endpoints", "endpointslices"):
        listed = json.loads(kc("get", resource, "-n", NS, "-o", "json"))
        assert not listed.get("items"), resource

    # Reject malformed, duplicate or empty dryRun options *without* falling
    # through to ordinary mutations. Unrelated routes remain unsupported.
    cm = objects[0]
    for suffix in ("?dryRun=", "?dryRun=all", "?dryRun=Invalid",
                   "?dryRun=&dryRun=All", "?dryRun=All&dryRun=All",
                   "?dryRun=&%64ryRun=All", "?dryRun=All&%64ryRun=All"):
        req("POST", PREFIX["ConfigMap"] + suffix, cm, code=400)
    req("POST", f"/api/v1/namespaces/{NS}/pods?dryRun=All",
        {"apiVersion":"v1","kind":"Pod","metadata":{"name":"never"},
         "spec":{"containers":[{"name":"app","image":"busybox"}]}}, code=400)
    req("POST", "/api/v1/namespaces?dryRun=&dryRun=All",
        {"apiVersion":"v1","kind":"Namespace","metadata":{"name":"never"}}, code=400)
    # Native operator-only mutation routes must never interpret dry-run as
    # an actual enrollment/revocation, regardless of their body contract.
    req("POST","/internal/v1/node-enrollments/dry-no-node?dryRun=All",{},code=400)
    req("DELETE","/internal/v1/node-enrollments/dry-no-node?dryRun=All",code=400)
    expect_unchanged(baseline)

    # No resource revision was consumed by previews: with unchanged local
    # state the first subsequent actual creation receives the prospective ID.
    actual_cm = json.loads(kc("create", "-f", file(cm), "--field-manager=owner-a",
                              "--show-managed-fields", "-o", "json"))
    compare(previews["ConfigMap"], actual_cm, same_uid=True)
    assert actual_cm["metadata"]["resourceVersion"] == previews["ConfigMap"]["metadata"]["resourceVersion"]
    actual_dep = json.loads(kc("create", "-f", file(objects[1]), "--field-manager=owner-a",
                               "--show-managed-fields", "-o", "json"))
    compare(previews["Deployment"], actual_dep)

    # A different real Service can obtain the speculative VIP: nothing was
    # reserved by preview. The original subsequent preview selects a new VIP.
    svc = objects[2]
    blocker = copy.deepcopy(svc)
    blocker["metadata"]["name"] = "preview-blocker"
    blocked = req("POST", PREFIX["Service"] + "?fieldManager=owner-a", blocker, code=201)
    assert blocked["spec"]["clusterIP"] == previews["Service"]["spec"]["clusterIP"]
    baseline = settled()
    other = req("POST", PREFIX["Service"] + "?fieldManager=owner-a&dryRun=All", svc, code=201)
    assert other["spec"]["clusterIP"] != blocked["spec"]["clusterIP"]
    expect_unchanged(baseline)
    actual_svc = req("POST", PREFIX["Service"] + "?fieldManager=owner-a", svc, code=201)
    compare(other, actual_svc)
    vip = actual_svc["spec"]["clusterIP"]

    for original in objects:
        baseline = settled()
        route = item(original)
        live = req("GET", route)
        uid = live["metadata"]["uid"]
        edit = copy.deepcopy(live)
        edit["metadata"].setdefault("annotations", {})["dry-put"] = "yes"
        put = req("PUT", route + "?fieldManager=operator&dryRun=All", edit)
        expect_unchanged(baseline)
        compare(put, req("PUT", route + "?fieldManager=operator", edit), same_uid=True)
        for media, patch in (
            ("application/merge-patch+json", {"metadata":{"labels":{"dry-merge":"yes"}}}),
            ("application/strategic-merge-patch+json", {"metadata":{"annotations":{"dry-strategic":"yes"}}}),
        ):
            baseline = settled()
            projected = req("PATCH", route + "?fieldManager=operator&dryRun=All", patch, content=media)
            expect_unchanged(baseline)
            compare(projected, req("PATCH", route + "?fieldManager=operator", patch, content=media), same_uid=True)
        baseline = settled()
        stale = req("GET", route)
        stale["metadata"]["resourceVersion"] = "1"
        req("PUT", route + "?dryRun=All", stale, code=409)
        req("PUT", route, stale, code=409)
        req("DELETE", route + "?dryRun=All", code=422)
        req("DELETE", route, {"dryRun":["All"]}, code=422)
        expect_unchanged(baseline)
        change = copy.deepcopy(original)
        if original["kind"] == "ConfigMap":
            change["data"]["key"] = "changed"
        elif original["kind"] == "Deployment":
            change["spec"]["template"]["spec"]["containers"][0]["image"] = "busybox:latest"
        else:
            change["spec"]["selector"]["app"] = "other"
        # Exactly the same conflict and force-ownership path as a real Apply.
        media = "application/apply-patch+yaml"
        req("PATCH", route + "?fieldManager=owner-b&dryRun=All", change, code=409, content=media)
        req("PATCH", route + "?fieldManager=owner-b", change, code=409, content=media)
        forced = req("PATCH", route + "?fieldManager=owner-b&force=true&dryRun=All", change, content=media)
        assert forced["metadata"]["uid"] == uid
        assert any(m["manager"] == "owner-b" for m in forced["metadata"]["managedFields"])
        output = kc("diff", "--server-side", "--field-manager=owner-b", "--force-conflicts",
                    "-f", file(change, "-change"), expected=1)
        assert output
        expect_unchanged(baseline)
        actual = req("PATCH", route + "?fieldManager=owner-b&force=true", change, content=media)
        compare(forced, actual, same_uid=True)
        if original["kind"] == "Service":
            assert actual["spec"]["clusterIP"] == vip

    baseline = settled()
    dep_path = item(objects[1])
    req("PATCH", dep_path + "/scale?dryRun=All", {"spec":{"replicas":2}}, code=400,
        content="application/merge-patch+json")
    req("PATCH", dep_path + "?dryRun=All", {"spec":{"selector":{"matchLabels":{"app":"changed"}}}}, code=422,
        content="application/merge-patch+json")
    req("PATCH", item(svc) + "?dryRun=All", {"spec":{"clusterIP":"10.96.0.250"}}, code=422,
        content="application/merge-patch+json")
    scaled = req("PATCH", dep_path + "?dryRun=All", {"spec":{"replicas":2}},
                 content="application/merge-patch+json")
    assert scaled["spec"]["replicas"] == 2
    time.sleep(2.2)
    assert not json.loads(kc("get","pods","-n",NS,"-o","json")).get("items")
    expect_unchanged(baseline)

    # Patch-only grants cannot create through preview Apply.
    subprocess.run(["bash",str(ROOT/"scripts/auth-readers.sh"),"add-rbac","dry-patcher"],check=True,timeout=10)
    scope, token = subprocess.check_output(["bash",str(ROOT/"scripts/auth-readers.sh"),"read","dry-patcher"],text=True,timeout=10).split()
    assert scope == "-" and len(token) == 64
    kc("create","role","dry-patcher","-n",NS,"--verb=patch","--resource=configmaps,services,deployments.apps")
    kc("create","rolebinding","dry-patcher","-n",NS,"--role=dry-patcher","--user=dry-patcher")
    baseline = settled()
    for original in objects:
        absent = copy.deepcopy(original)
        absent["metadata"]["name"] += "-absent"
        for query in ("?fieldManager=limited&dryRun=All","?fieldManager=limited"):
            req("PATCH",item(absent)+query,absent,code=403,content="application/apply-patch+yaml",token=token)
        req("GET",item(absent),code=404)
    expect_unchanged(baseline)
    subprocess.run(["bash",str(ROOT/"scripts/auth-readers.sh"),"remove","dry-patcher"],check=True,timeout=10)
    kc("delete","rolebinding","dry-patcher","-n",NS)
    kc("delete","role","dry-patcher","-n",NS)
    # Actual immutable ConfigMap denial remains identical during dry run.
    req("PATCH", item(cm), {"immutable":True},content="application/merge-patch+json")
    baseline = settled()
    for query in ("?dryRun=All",""):
        req("PATCH",item(cm)+query,{"data":{"key":"cannot"}},code=422,content="application/merge-patch+json")
    expect_unchanged(baseline)

    # Apply-on-absence follows the exact prospective create path and normal
    # subsequent Apply for every supported kind, not an invented response.
    for original in objects:
        absent = copy.deepcopy(original)
        absent["metadata"]["name"] += "-ssa"
        baseline = settled()
        route = item(absent)
        media = "application/apply-patch+yaml"
        preview = req("PATCH",route+"?fieldManager=ssa-create&dryRun=All",absent,code=201,content=media)
        req("GET",route,code=404)
        expect_unchanged(baseline)
        real = req("PATCH",route+"?fieldManager=ssa-create",absent,code=201,content=media)
        compare(preview,real)
        # No ordinary object is implicitly adopted by the preview.
        req("DELETE",route,code=200)

    kc("delete","configmap","preview-cm","-n",NS)
    kc("delete","deployment","preview-dep","-n",NS)
    kc("delete","service","preview-svc","preview-blocker","-n",NS)
    deadline = time.monotonic() + 30
    for resource in ("pods","replicasets","endpoints","endpointslices"):
        while json.loads(kc("get",resource,"-n",NS,"-o","json")).get("items"):
            assert time.monotonic()<deadline,resource
            time.sleep(.25)
    kc("delete","namespace",NS)
    print("PASS: actual kubectl create/apply/diff --server-side; local dryRun All POST/PUT/merge/strategic/SSA conflict/force parity, exact state/RV/UID and no child/VIP reservation, RBAC/immutable/unsupported refusal")


if __name__ == "__main__":
    main()
