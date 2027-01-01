#!/usr/bin/env python3
"""Bounded API-only benchmark of the actual native Blood server via pinned HTTPS."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import copy
from decimal import Decimal
import hashlib
import http.client
import io
import json
import math
import os
from pathlib import Path
import platform
import re
import signal
import socket
import ssl
import subprocess
import tarfile
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
COLLECTION = "/api/v1/namespaces"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def command(*args, cwd=ROOT, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True).strip()


def port_check(*ports):
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", port))


def patch_port(path, old, new):
    text = path.read_text()
    require(text.count(old) == 1, "API listener source changed; review benchmark port-only patch")
    path.write_text(text.replace(old, new))


def build(stage, commit, args):
    # No uncommitted source, existing binaries or production configuration.
    archive = subprocess.check_output(["git", "archive", "--format=tar", commit], cwd=ROOT)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tf:
        require(all(x.isfile() or x.isdir() for x in tf.getmembers()), "unexpected source archive link")
        tf.extractall(stage, filter="data")
    patch_port(stage / "src/main.blood", "http.serve_exchange(8080,", f"http.serve_exchange({args.api_port},")
    patch_port(stage / "src/main.blood", "127.0.0.1:8080", f"127.0.0.1:{args.api_port}")
    proxy = stage / "adapter/cri/cmd/tls-proxy/main.go"
    patch_port(proxy, 'const listenAddr = "127.0.0.1:6443"', f'const listenAddr = "127.0.0.1:{args.tls_port}"')
    patch_port(proxy, 'const backendURL = "http://127.0.0.1:8080"', f'const backendURL = "http://127.0.0.1:{args.api_port}"')
    env = dict(os.environ, BLOOD_TOOLCHAIN="local", GOFLAGS="-mod=readonly", GOTOOLCHAIN="local", GOWORK="off")
    tools = ROOT / ".deps/blood/bin"
    if (tools / "blood").is_file():
        env["PATH"] = str(tools) + os.pathsep + env["PATH"]
    subprocess.run(["git", "init", "--quiet", "--template="], cwd=stage, env=env, check=True)
    start = time.monotonic()
    subprocess.run(["bash", "scripts/build.sh"], cwd=stage, env=env, check=True, timeout=600)
    return {
        "build_seconds": round(time.monotonic() - start, 3),
        "blood": command("blood", "--version", cwd=stage, env=env),
        "go": command("go", "version", cwd=stage, env=env),
        "binary_sha256": {name: sha((stage / "bin" / name).read_bytes()) for name in ("bloodk8s", "blood-cri", "blood-tls")},
    }


class Client:
    def __init__(self, port, context, token, timeout):
        self.conn = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=timeout)
        self.headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}

    def close(self):
        self.conn.close()

    def request(self, method, path, body=None, expected=200):
        headers = dict(self.headers)
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body, separators=(",", ":")).encode()
        t = time.perf_counter_ns()
        self.conn.request(method, path, body=payload, headers=headers)
        response = self.conn.getresponse()
        data = response.read(16 * 1024 * 1024 + 1)
        elapsed = time.perf_counter_ns() - t
        require(response.status == expected, f"{method} {path.split('?')[0]} expected HTTP {expected}; got {response.status}")
        require(len(data) <= 16 * 1024 * 1024, "oversized benchmark response")
        return (json.loads(data) if data and data[:1] in (b"{", b"[") else data), elapsed


def latency(values):
    values = sorted(values)
    require(bool(values), "missing measured latency samples")
    def q(p):
        return round(values[math.ceil(len(values) * p) - 1] / 1e6, 3)
    return {"count": len(values), "min_ms": round(values[0] / 1e6, 3), "p50_ms": q(.5),
            "p95_ms": q(.95), "p99_ms": q(.99), "max_ms": q(1)}


def phase(values, seconds):
    return {**latency(values), "wall_seconds": round(seconds, 3),
            "operations_per_second": round(len(values) / seconds, 2)}


def listed(client, expected):
    body, elapsed = client.request("GET", COLLECTION)
    names = {x["metadata"]["name"] for x in body["items"]}
    require(names == expected and len(body["items"]) == len(expected), "LIST returned missing/duplicate/unexpected namespaces")
    return int(body["metadata"]["resourceVersion"]), elapsed


def snapshot(state):
    raw = (state / "cluster.json").read_bytes()
    obj = json.loads(raw)
    if obj.get("format") == "bloodk8s-snapshot-v2":
        payload = obj["payload"].encode()
        require(sha(payload) == obj["sha256"], "durable snapshot digest mismatch")
        obj = json.loads(payload)
    return {
        "revision": obj["revision"], "records": len(obj["records"]), "journal_events": len(obj["events"]),
        "snapshot_bytes": len(raw),
        "audit_bytes": sum((state / name).stat().st_size for name in ("audit.jsonl", "audit.previous.jsonl") if (state / name).is_file()),
    }


def process_memory(pid):
    fields = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        key, _, rest = line.partition(":")
        if key in ("VmRSS", "VmHWM"):
            fields[key] = int(rest.split()[0]) * 1024
    require(set(fields) == {"VmRSS", "VmHWM"}, "missing Linux RSS accounting")
    return fields["VmRSS"], fields["VmHWM"]


class Sampler:
    def __init__(self, state, processes):
        self.state, self.processes = state, processes
        self.stop = threading.Event()
        self.data = {name: {"first_rss_bytes": None, "peak_sampled_rss_bytes": 0, "peak_kernel_hwm_bytes": 0, "last_rss_bytes": None} for name in processes}
        self.samples = 0
        self.max_snapshot = 0
        self.error = None

    def run(self):
        try:
            while not self.stop.is_set():
                for name, p in self.processes.items():
                    rss, hwm = process_memory(p.pid)
                    d = self.data[name]
                    if d["first_rss_bytes"] is None:
                        d["first_rss_bytes"] = rss
                    d["last_rss_bytes"] = rss
                    d["peak_sampled_rss_bytes"] = max(d["peak_sampled_rss_bytes"], rss)
                    d["peak_kernel_hwm_bytes"] = max(d["peak_kernel_hwm_bytes"], hwm)
                self.max_snapshot = max(self.max_snapshot, (self.state / "cluster.json").stat().st_size)
                self.samples += 1
                self.stop.wait(.2)
        except Exception as exc:
            self.error = type(exc).__name__

    def result(self):
        require(self.samples > 0 and self.error is None, f"RSS sampling failed: {self.error}")
        return {"interval_seconds": .2, "samples": self.samples, "processes": self.data,
                "max_sampled_snapshot_bytes": self.max_snapshot}


def host_info():
    # No hostname, machine identifiers, paths or credentials.
    out = {"machine": platform.machine(), "kernel": platform.release(), "python": platform.python_version(),
           "logical_cpus": os.cpu_count()}
    if hasattr(os, "sched_getaffinity"):
        out["affinity_cpus"] = len(os.sched_getaffinity(0))
    for name in ("cpu.max", "memory.max"):
        with contextlib.suppress(OSError):
            out["cgroup_" + name.replace(".", "_")] = Path("/sys/fs/cgroup", name).read_text().strip()
    return out


def watch_reader(client, rv, count, sent, headers_seen):
    try:
        path = f"{COLLECTION}?watch=true&resourceVersion={rv}&timeoutSeconds=120"
        client.conn.request("GET", path, headers=client.headers)
        sent.set()
        response = client.conn.getresponse()
        require(response.status == 200, f"watch expected 200; got {response.status}")
        headers_seen.set()
        events = []
        for _ in range(count):
            line = response.readline(1024 * 1024)
            arrived = time.perf_counter_ns()
            require(line and line.endswith(b"\n"), "watch stream closed or oversized line before expected events")
            event = json.loads(line)
            require(event.get("type") in ("ADDED", "DELETED"), "unexpected watch event")
            meta = event["object"]["metadata"]
            events.append((event["type"], meta["name"], int(meta["resourceVersion"]), arrived))
        return events
    finally:
        client.close()


def watch_write_phase(make_client, writer, names, rv, kind, args, check_deadline):
    started = {}
    latencies = []
    ready = [threading.Event() for _ in range(args.watchers)]
    headers = [threading.Event() for _ in range(args.watchers)]
    clients = [make_client(timeout=30) for _ in range(args.watchers)]
    pool = ThreadPoolExecutor(max_workers=args.watchers)
    try:
        futures = [pool.submit(watch_reader, cli, rv, len(names), ready[i], headers[i]) for i, cli in enumerate(clients)]
        for event, future in zip(ready, futures):
            require(event.wait(10) or future.done(), "watch request did not start")
            if future.done():
                future.result()
        # Some servers defer stream headers until the first data event. Record
        # whether headers arrived before writes; resourceVersion replay covers
        # this race, so no events may be lost either way.
        until = time.monotonic() + .25
        while time.monotonic() < until and not all(e.is_set() for e in headers):
            time.sleep(.01)
        initial_headers = sum(e.is_set() for e in headers)
        t0 = time.monotonic()
        for name in names:
            check_deadline()
            started[name] = time.perf_counter_ns()
            if kind == "ADDED":
                body, duration = writer.request("POST", COLLECTION, {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name}}, 201)
                require(body["metadata"]["name"] == name and body["metadata"].get("uid"), "CREATE returned wrong object")
            else:
                _, duration = writer.request("DELETE", COLLECTION + "/" + name)
            latencies.append(duration)
        write_seconds = time.monotonic() - t0
        delay = []
        received = []
        for future in futures:
            events = future.result(timeout=30)
            require([(t, n) for t, n, _, _ in events] == [(kind, name) for name in names],
                    "watch did not deliver exactly one ordered event per mutation")
            revisions = [event[2] for event in events]
            require(rv < revisions[0] and all(a < b for a, b in zip(revisions, revisions[1:])),
                    "watch revision order invalid")
            received.append(revisions)
            delay.extend(arrived - started[name] for _, name, _, arrived in events)
        check_deadline()
        require(all(seq == received[0] for seq in received), "watch clients disagreed on revisions")
        require(all(ns >= 0 for ns in delay), "watch event preceded its write")
        return {"mutations": phase(latencies, write_seconds), "watch_delivery": {
            **latency(delay), "streams": args.watchers, "headers_before_writes": initial_headers,
            "expected_events": args.watchers * len(names), "actual_events": len(delay),
        }}
    finally:
        # Shutdown the sockets (not just file handles) to release blocked
        # stream readers before waiting out their bounded read deadlines.
        for client in clients:
            sock = client.conn.sock
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)
            client.close()
        pool.shutdown(wait=True, cancel_futures=True)


def concurrent_read_phase(make_client, expected, names, args, check_deadline, soak=False):
    started = time.monotonic()
    until = started + args.soak_seconds if soak else None
    cap = 10000 if soak else args.reads_per_worker
    barrier = threading.Barrier(args.workers)
    def worker(index):
        client = make_client()
        results = {"list": [], "get": []}
        try:
            barrier.wait(timeout=10)
            for i in range(cap):
                if soak and i >= 2 and time.monotonic() >= until:
                    break
                check_deadline()
                if i % 2 == 0:
                    _, elapsed = listed(client, expected)
                    results["list"].append(elapsed)
                else:
                    name = names[(index + i) % len(names)]
                    body, elapsed = client.request("GET", COLLECTION + "/" + name)
                    require(body["metadata"]["name"] == name, "GET returned wrong namespace")
                    results["get"].append(elapsed)
            return results
        finally:
            client.close()
    times = {"list": [], "get": []}
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(worker, i) for i in range(args.workers)]
        for f in futures:
            result = f.result()
            for k in times:
                times[k].extend(result[k])
    elapsed = time.monotonic() - started
    check_deadline()
    result = {"workers": args.workers, "combined": phase(times["list"] + times["get"], elapsed),
              "list": latency(times["list"]), "get": latency(times["get"])}
    if soak:
        result.update({"target_seconds": args.soak_seconds, "operation_cap_per_worker": cap,
                       "target_duration_reached": elapsed >= args.soak_seconds})
    return result


def duration_snapshot(client):
    raw, _ = client.request("GET", "/metrics")
    require(isinstance(raw,bytes), "expected actual text metric exposition")
    pattern = re.compile(r'(bloodk8s_(?:api_(?:request|handler)|reconcile)_duration_seconds)_(sum|count)\{([^}]+)\} ([0-9]+(?:\.[0-9]+)?)')
    values = {}
    for line in raw.decode().splitlines():
        m = pattern.fullmatch(line)
        if not m:
            continue
        family, sample, labels, value = m.groups()
        parsed = dict(re.findall(r'([a-z_]+)="([A-Za-z0-9_]+)"', labels))
        if "verb" in parsed:
            if parsed != {"verb":"GET","status_class":"2xx"}:
                continue
            key = "tls_read" if family == "bloodk8s_api_request_duration_seconds" else "native_read"
        else:
            key = parsed["component"] + "_" + parsed["outcome"]
        row = values.setdefault(key, {})
        require(sample not in row, "duplicate latency histogram")
        row[sample] = Decimal(value)
    require("tls_read" in values and "native_read" in values and "cycle_failure" in values,
            "latency histograms missing from actual TLS scrape")
    require(all(set(v)=={"sum","count"} for v in values.values()), "incomplete latency histogram")
    return values, raw


def duration_delta(before, after):
    result = {}
    for key, current in after.items():
        previous = before.get(key, {"sum":Decimal(0),"count":Decimal(0)})
        count = int(current["count"] - previous["count"])
        seconds = current["sum"] - previous["sum"]
        require(count >= 0 and seconds >= 0, "latency counter reset or decreased during sweep")
        result[key] = {"observations":count,
                       "mean_ms":round(float(seconds*1000/count),3) if count else None}
    return result


def sweep_profiles(make_client, client, expected, names, args, check_deadline):
    profiles = []
    for workers in (1,2,4,8):
        check_deadline()
        opts = copy.copy(args)
        opts.workers = workers
        opts.soak_seconds = args.sweep_seconds
        before,_ = duration_snapshot(client)
        profile = concurrent_read_phase(make_client, expected, names, opts, check_deadline, soak=True)
        want = profile["combined"]["count"]
        # A TLS handler can finish just after its client receives the final
        # bytes. Wait for those exact observations, not a guessed queue size.
        limit = time.monotonic()+3
        while True:
            check_deadline()
            after,_ = duration_snapshot(client)
            delta = duration_delta(before, after)
            if delta["tls_read"]["observations"] == want and delta["native_read"]["observations"] == want:
                break
            require(delta["tls_read"]["observations"] <= want and delta["native_read"]["observations"] <= want
                    and time.monotonic() < limit, "latency observation count differs from verified read operations")
            time.sleep(.05)
        profile["measured_histograms"] = delta
        native_ms=delta["native_read"]["mean_ms"]
        tls_ms=delta["tls_read"]["mean_ms"]
        profile["tls_minus_native_mean_ms"] = round(tls_ms-native_ms,3)
        profiles.append(profile)
    return profiles


def terminate(proc):
    if proc.poll() is None:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)


def benchmark(stage, state, args):
    state.mkdir(mode=0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith("BLOODK8S_")}
    env["BLOODK8S_STATE_DIR"] = str(state)
    subprocess.run(["bash", str(stage / "scripts/api-tls.sh")], env=env, check=True)
    subprocess.run(["bash", str(stage / "scripts/auth-readers.sh"), "check"], env=env, check=True)
    token = (state / "auth.token").read_text().strip()
    wrapper = state / "bin"
    wrapper.mkdir(mode=0o700)
    # The actual transport is used, but it can only dial a socket in this fresh
    # private directory that does not exist. No real CRI or network helper.
    env["BLOODK8S_BENCH_CRI"] = str(stage / "bin/blood-cri")
    env["BLOODK8S_BENCH_SOCKET"] = "unix://" + str(state / "absent-cri.sock")
    path = wrapper / "blood-cri"
    path.write_text('#!/bin/sh\nexec "$BLOODK8S_BENCH_CRI" --endpoint "$BLOODK8S_BENCH_SOCKET" --timeout 2s "$@"\n')
    path.chmod(0o700)
    env["PATH"] = str(wrapper) + os.pathsep + env["PATH"]
    context = ssl.create_default_context(cafile=str(state / "api.crt"))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    def make_client(timeout=10):
        return Client(args.tls_port, context, token, timeout)
    processes = {}
    sampler = None
    thread = None
    with (state / "api.log").open("wb") as log, (state / "tls.log").open("wb") as tlslog:
        try:
            port_check(args.api_port, args.tls_port)
            processes["native_api"] = subprocess.Popen([stage / "bin/bloodk8s"], cwd=state, env=env, stdout=log, stderr=log, start_new_session=True)
            processes["tls_proxy"] = subprocess.Popen([stage / "bin/blood-tls", state / "api.crt", state / "api.key"], cwd=state, env=env, stdout=tlslog, stderr=tlslog, start_new_session=True)
            until = time.monotonic() + 20
            while True:
                require(all(p.poll() is None for p in processes.values()), "isolated server exited during startup")
                cli = make_client(timeout=2)
                try:
                    cli.request("GET", "/livez")
                    break
                except (OSError, http.client.HTTPException, RuntimeError):
                    require(time.monotonic() < until, "isolated HTTPS startup timeout")
                    time.sleep(.1)
                finally:
                    cli.close()
            client = make_client()
            try:
                # Prove the native API is using the intended no-runtime test
                # conditions. The health endpoint is live but not Ready.
                client.request("GET", "/readyz", expected=503)
                initial, _ = client.request("GET", COLLECTION)
                base = {x["metadata"]["name"] for x in initial["items"]}
                before = snapshot(state)
                sampler = Sampler(state, processes)
                thread = threading.Thread(target=sampler.run, daemon=True)
                thread.start()
                bench_start = time.monotonic()
                deadline = bench_start + args.deadline_seconds
                def check_deadline():
                    require(time.monotonic() < deadline, "benchmark runtime deadline exceeded")
                    require(all(p.poll() is None for p in processes.values()), "isolated API process exited")
                rounds = []
                for number in range(args.rounds):
                    names = [f"bench-{number:02d}-{i:04d}" for i in range(args.objects)]
                    require(not (base & set(names)), "benchmark namespace collision")
                    rv, _ = listed(client, base)
                    result = {"round": number + 1}
                    result["create"] = watch_write_phase(make_client, client, names, rv, "ADDED", args, check_deadline)
                    expected = base | set(names)
                    result["after_create"] = snapshot(state)
                    begin = time.monotonic()
                    reads = []
                    for i in range(args.serial_reads):
                        check_deadline()
                        _, value = listed(client, expected)
                        reads.append(value)
                    result["serial_list"] = phase(reads, time.monotonic() - begin)
                    result["concurrent_reads"] = concurrent_read_phase(make_client, expected, names, args, check_deadline)
                    if args.concurrency_sweep and number == args.rounds - 1:
                        result["concurrency_sweep"] = sweep_profiles(make_client, client, expected, names, args, check_deadline)
                    if number == args.rounds - 1 and args.soak_seconds:
                        result["mixed_read_soak"] = concurrent_read_phase(make_client, expected, names, args, check_deadline, soak=True)
                    rv, _ = listed(client, expected)
                    result["delete"] = watch_write_phase(make_client, client, names, rv, "DELETED", args, check_deadline)
                    listed(client, base)
                    result["after_delete"] = snapshot(state)
                    rounds.append(result)
                check_deadline()
                after = snapshot(state)
                require(after["revision"] >= before["revision"] + args.objects * args.rounds * 2 and after["records"] == before["records"],
                        "durable revision growth or deletion failed")
                require(after["journal_events"] <= 2048, "watch journal exceeded retention bound")
                sampler.stop.set()
                thread.join(timeout=5)
                memory = sampler.result()
                memory["max_observed_snapshot_bytes"] = max(memory["max_sampled_snapshot_bytes"],
                    before["snapshot_bytes"], after["snapshot_bytes"],
                    *(r[boundary]["snapshot_bytes"] for r in rounds for boundary in ("after_create", "after_delete")))
                _, raw_metrics = duration_snapshot(client)
                subprocess.run(["python3",str(stage/"tests/metrics-check.py"),"--require-api-latency"],
                               input=raw_metrics,check=True)
                if args.metrics_output:
                    args.metrics_output.parent.mkdir(parents=True,exist_ok=True)
                    with args.metrics_output.open("xb") as handle:
                        handle.write(raw_metrics)
                return {"initial": before, "rounds": rounds, "final": after, "memory": memory,
                        "benchmark_seconds": round(time.monotonic() - bench_start, 3),
                        "successful": True, "scope": "API only; no Pod/container/CNI/storage-runtime scale claims"}
            finally:
                client.close()
        finally:
            if sampler:
                sampler.stop.set()
            if thread:
                thread.join(timeout=5)
            for proc in reversed(list(processes.values())):
                terminate(proc)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-port", type=int, default=18085)
    parser.add_argument("--tls-port", type=int, default=16445)
    parser.add_argument("--objects", type=int, default=25, help="Namespaces per churn round")
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--reads-per-worker", type=int, default=20)
    parser.add_argument("--serial-reads", type=int, default=10)
    parser.add_argument("--soak-seconds", type=int, default=10,
                        help="Final-round mixed-read soak (0 disables; capped at 10k operations per worker)")
    parser.add_argument("--watchers", type=int, default=2)
    parser.add_argument("--concurrency-sweep",action="store_true",help="Final round: validate matched 1/2/4/8-reader profiles and measured histogram deltas")
    parser.add_argument("--sweep-seconds",type=int,default=4,help="Bounded duration per sweep profile (2–10 seconds)")
    parser.add_argument("--metrics-output",type=Path,help="Optional new raw final Prometheus exposition file (bounded, no identifiers)")
    parser.add_argument("--deadline-seconds", type=int, default=180)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(platform.system() == "Linux" and platform.machine() == "x86_64" and os.geteuid() != 0,
            "run as an unprivileged user on Linux amd64")
    require(not Path("/run/bloodk8s/containerd.sock").exists() and not Path("/run/bloodk8s/containerd.sock").is_symlink(),
            "refusing API-only benchmark on host with a dedicated runtime socket")
    require(1024 <= args.api_port <= 65535 and 1024 <= args.tls_port <= 65535
            and args.api_port != args.tls_port and {args.api_port, args.tls_port}.isdisjoint({8080, 6443}), "use distinct non-default loopback ports")
    require(1 <= args.objects <= 100 and 1 <= args.rounds <= 5 and 1 <= args.workers <= 8
            and 2 <= args.reads_per_worker <= 100 and 1 <= args.serial_reads <= 100
            and 1 <= args.watchers <= 4 and 30 <= args.deadline_seconds <= 300
            and 0 <= args.soak_seconds <= min(60, args.deadline_seconds - 10)
            and 2 <= args.sweep_seconds <= 10, "benchmark limits exceeded")
    require(not args.output.exists() and not args.output.is_symlink(), "refusing to overwrite report")
    if args.metrics_output:
        require(not args.metrics_output.is_symlink(),"refusing metrics output symlink")
        args.metrics_output=args.metrics_output.resolve()
        require(not args.metrics_output.exists() and args.metrics_output!=args.output.resolve(), "refusing to overwrite metrics output")
    port_check(args.api_port, args.tls_port)
    commit = command("git", "rev-parse", "--verify", "HEAD")
    parameters = vars(args).copy()
    parameters.pop("output")
    parameters.pop("metrics_output")
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="bloodk8s-api-benchmark-") as tmp:
            stage = Path(tmp) / "source"
            stage.mkdir()
            build_info = build(stage, commit, args)
            result = benchmark(stage, Path(tmp) / "state", args)
        report = {"format": "bloodk8s-api-benchmark-v1", "source_commit": commit, "runner_sha256": sha(Path(__file__).read_bytes()),
                  "source_changes": "isolated loopback listen/log/backend port literals only",
                  "host": host_info(), "build": build_info, "parameters": parameters, **result}
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x") as handle:
            json.dump(report, handle, sort_keys=True, indent=2)
            handle.write("\n")
        print(f"PASS: API-only benchmark; {args.objects * args.rounds * 2} validated mutations; JSON: {args.output}")
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda signum, frame: (_ for _ in ()).throw(KeyboardInterrupt()))
    main()
