#!/usr/bin/env python3
"""Real CoreDNS integration smoke on unprivileged localhost (not Pod E2E)."""
import importlib.util
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

spec = importlib.util.spec_from_file_location("sync", Path(__file__).with_name("service-sync.py"))
sync = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sync)


def query(port):
    hdr = struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0)
    q = b"\x05nginx\x07default\x03svc\x07cluster\x05local\x00" + struct.pack("!2H", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.5)
        sock.sendto(hdr + q, ("127.0.0.1", port))
        data = sock.recv(4096)
    return struct.unpack("!6H", data[:12]), data


def await_dns(proc, port, deleted):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("CoreDNS exited before answering the query")
        try:
            h, response = query(port)
            if h[0] == 0x1234 and h[1] & 15 == 3 and deleted:
                return
            if (h[0] == 0x1234 and h[1] & 15 == 0 and h[3] >= 1
                    and bytes((10, 96, 0, 10)) in response and not deleted):
                return
        except (socket.timeout, ConnectionError):
            pass
        time.sleep(0.1)
    raise TimeoutError("CoreDNS did not return the expected record")


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "/usr/local/lib/bloodk8s/bin/coredns"
    services = sync.validate({"services": [{"namespace": "default", "name": "nginx",
                                            "clusterIP": "10.96.0.10", "ports": []}]})
    with tempfile.TemporaryDirectory() as tmp:
        state = Path(tmp)
        sync.atomic_zone(services, state)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        corefile = state / "Corefile"
        corefile.write_text(f"""cluster.local:{port} {{
    bind 127.0.0.1
    errors
    file {state}/db.cluster.local cluster.local {{
        reload 1s
    }}
}}
""")
        with (state / "coredns.log").open("w+") as log:
            proc = subprocess.Popen([binary, "-conf", str(corefile)], stdout=log, stderr=subprocess.STDOUT)
            try:
                await_dns(proc, port, False)
                print("Service DNS resolves to 10.96.0.10")
                sync.atomic_zone([], state)
                await_dns(proc, port, True)
                print("Service deletion reloads zone to NXDOMAIN")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                log.seek(0)
                print(log.read(), end="")


if __name__ == "__main__":
    main()
