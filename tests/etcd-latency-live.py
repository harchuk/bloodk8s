#!/usr/bin/env python3
"""Real scoped etcd API responsiveness while serial reconciliation is active."""
import concurrent.futures
import json
import os
from pathlib import Path
import runpy
import socket
import statistics
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
fixture = runpy.run_path(str(ROOT / "tests/etcd-rbac-api-live.py"))
ScopedCluster, API, rbac = (fixture[k] for k in ("ScopedCluster", "API", "rbac_fixture"))


def main():
    os.umask(0o077)
    runtime = Path("/run/bloodk8s/containerd.sock")
    assert not runtime.exists() and not runtime.is_symlink()
    for port in (8080, 6443):
        with socket.socket() as sock:
            sock.settimeout(0.5)
            assert sock.connect_ex(("127.0.0.1", port)) != 0, f"API port {port} already in use"
    temp_parent = Path(os.environ.get("BLOODK8S_ETCD_TEST_TMPDIR", ROOT / ".deps/etcd-latency-test-tmp"))
    temp_parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="blood-etcd-latency-", dir=temp_parent) as tmp:
        work = Path(tmp)
        cluster = ScopedCluster(work)
        api = None
        try:
            for i in range(3):
                cluster.start(i)
            cluster.healthy([0, 1, 2])
            rbac["gateway_client_certificate"](cluster)
            cluster.accounts = rbac["provision"](cluster, {"native-writer": b"/bloodk8s/api-live/"})
            api = API(work, cluster)
            api.config["auth_file"] = str(cluster.accounts["native-writer"][0])
            api.write_config()
            api.start()
            api.kc("create", "namespace", "latency-probe")
            stop = threading.Event()
            samples = []
            sample_lock = threading.Lock()

            def timed(*args):
                started = time.monotonic()
                raw = api.kc(*args)  # existing 25s kubectl request / 32s process limits
                elapsed = time.monotonic() - started
                with sample_lock:
                    samples.append(elapsed)
                return raw

            def read_client():
                count = 0
                while not stop.is_set() and count < 12:
                    assert timed("get", "--raw", "/livez").strip() == b"ok"
                    actual = json.loads(timed("get", "--raw", "/api/v1/namespaces/latency-probe"))
                    assert actual["metadata"]["name"] == "latency-probe"
                    count += 1
                    stop.wait(0.1)
                return count

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
                readers = [executor.submit(read_client) for _ in range(2)]
                try:
                    last_rv = 0
                    for i in range(6):
                        label = f"round-{i}"
                        timed("label", "namespace", "latency-probe", "latency=" + label, "--overwrite")
                        actual = json.loads(timed("get", "namespace", "latency-probe", "-o", "json"))
                        rv = int(actual["metadata"]["resourceVersion"])
                        assert rv > last_rv and actual["metadata"]["labels"]["latency"] == label
                        last_rv = rv
                finally:
                    stop.set()
                counts = [future.result() for future in readers]
            assert sum(counts) >= 2, "No concurrent actual read traffic"
            metrics = timed("get", "--raw", "/metrics").decode()
            for component in ("node", "controller", "kubelet", "services", "cycle"):
                lines = [line for line in metrics.splitlines()
                         if line.startswith('bloodk8s_reconcile_duration_seconds_count{component="' + component + '"')]
                assert sum(int(line.rsplit(" ", 1)[-1]) for line in lines) > 0, "No complete observed component"
            ordered = sorted(samples)
            p95 = ordered[max(0, (len(ordered) * 95 + 99) // 100 - 1)]
            print(f"PASS actual scoped etcd concurrent reads/writes: requests={len(samples)} "
                  f"p50={statistics.median(samples):.3f}s p95={p95:.3f}s max={max(samples):.3f}s; all within existing deadlines",
                  flush=True)
        finally:
            if api is not None:
                api.stop()
            cluster.cleanup()


if __name__ == "__main__":
    main()
