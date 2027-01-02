#!/usr/bin/env python3
"""Validate archive integrity, layout, executable metadata and optional CycloneDX schema."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import subprocess
import tarfile
import tempfile

EVIDENCE = runpy.run_path(str(Path(__file__).with_name("release-evidence.py")))
GO_INSTALLER = runpy.run_path(str(Path(__file__).with_name("install-go-release.py")))

BINARIES = {"bloodk8s", "bloodk8s-worker", "blood-cri", "blood-tls"}
SCHEMA_FILES = {
    "bom-1.6.schema.json": "3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "spdx.schema.json": "baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e",
}
REQUIRED = {
    "LICENSE", "README.md", "ARCHITECTURE.md", "ROADMAP.md", "SECURITY.md", "CONTRIBUTING.md",
    "package.blood", "package.lock", "adapter/cri/go.mod", "adapter/cri/go.sum",
    "adapter/etcd/gateway.py", "adapter/etcd/README.md",
    "scripts/run.sh", "scripts/run-ha-api.sh", "scripts/ha-service-preflight.py", "scripts/root-release-preflight.py", "scripts/ha-auth-provision.py", "scripts/ha-auth-rotate.py", "scripts/ha-lb-config.py", "scripts/run-worker.sh", "scripts/worker-transport.py", "scripts/serve-api.sh", "scripts/setup-runtime.sh", "scripts/image-durability-profile.py", "scripts/setup-worker-runtime.sh", "scripts/worker-network.py", "scripts/worker-network-services.py", "scripts/worker-retained-logs.py", "scripts/worker-lease.py", "scripts/systemd-health.sh",
    "scripts/api-tls.sh", "scripts/auth-token.sh", "scripts/auth-readers.sh", "scripts/kubeconfig.sh",
    "scripts/state-backup.py", "scripts/remote-backup.py", "scripts/api-tls-rotate.py", "scripts/auth-admin-rotate.py", "scripts/storage-keys.py", "scripts/runtime-guard.py", "scripts/node-transport.py", "scripts/local-volume.py", "scripts/guarded-mode.sh", "network/service-sync.py", "network/mesh-sync.py", "network/mesh-lease-kernel.py", "network/mesh-service-sync.py", "network/bloodk8s-guard", "network/10-bloodk8s.conflist",
    "network/Corefile", "network/README.md", "monitoring/README.md",
    "monitoring/prometheus.yml.example", "monitoring/alerts.yml", "monitoring/alerts.test.yml",
    "monitoring/grafana-dashboard.json",
    "monitoring/prometheus-ha.yml.example", "monitoring/blackbox-ha.yml.example",
    "monitoring/ha-alerts.yml", "monitoring/ha-alerts.test.yml", "monitoring/test-ha-blackbox.py",
    "packaging/systemd/bloodk8s.target", "packaging/systemd/bloodk8s-api.service", "packaging/systemd/bloodk8s-ha-api.service",
    "packaging/systemd/bloodk8s-containerd.service", "packaging/systemd/bloodk8s-dns.service",
    "packaging/systemd/bloodk8s-network.service", "packaging/systemd/bloodk8s-worker.service", "packaging/systemd/bloodk8s-worker-containerd.service",
    "licenses/blood/LICENSE", "licenses/blood/THIRD-PARTY-NOTICES.md",
    "licenses/blood/UNICODE-LICENSE.txt", "licenses/go-stdlib/LICENSE",
    "docs/worker-heartbeat.md", "docs/systemd-operations.md", "docs/release-packaging.md", "docs/etcd-snapshot-store.md",
    "sbom.cdx.json", "build-info.json", "MANIFEST.sha256",
    *[f"bin/{name}" for name in BINARIES],
    "packaging/systemd/root-immutable/bloodk8s.target", "packaging/systemd/root-immutable/bloodk8s-network.service", "packaging/systemd/root-immutable/bloodk8s-containerd.service", "packaging/systemd/root-immutable/bloodk8s-dns.service", "packaging/systemd/root-immutable/bloodk8s-api.service",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def allowed(name):
    return name in REQUIRED or EVIDENCE["allowed_evidence_name"](name) or bool(re.fullmatch(r"docs/[a-z0-9-]+\.md", name)) or bool(
        re.fullmatch(r"licenses/(?:go-stdlib|go-modules/[A-Za-z0-9_@.%+-]+)/[A-Za-z0-9_.-]+", name)
    )


def read_archive(archive):
    require(archive.stat().st_size <= 128 * 1024 * 1024, "oversized compressed release candidate")
    expected = archive.with_name(archive.name + ".sha256").read_text()
    require(expected == f"{sha(archive.read_bytes())}  {archive.name}\n", "archive checksum mismatch")
    match = re.fullmatch(r"(bloodk8s-([0-9a-f]{12})-linux-amd64)\.tar\.gz", archive.name)
    require(match is not None, "invalid candidate archive name")
    root, revision = match.groups()
    files, members, times, total = {}, set(), set(), 0
    with tarfile.open(archive, "r|gz") as tf:
        for member in tf:
            path = PurePosixPath(member.name)
            require(
                path.parts and path.parts[0] == root and not path.is_absolute()
                and ".." not in path.parts and str(path) == member.name
                and member.name not in members,
                "unsafe or duplicate archive path",
            )
            members.add(member.name)
            require(len(members) <= 1000, "too many archive members")
            require(member.uid == 0 and member.gid == 0 and not member.pax_headers,
                    "non-normalized archive ownership or extended metadata")
            times.add(member.mtime)
            if member.isdir():
                require(member.mode == 0o755, "invalid directory mode")
                continue
            require(member.isfile(), "archive contains link or special member")
            name = str(PurePosixPath(*path.parts[1:]))
            require(allowed(name), f"unexpected candidate file: {name}")
            executable = name.startswith(("bin/", "scripts/")) or name in ("network/service-sync.py", "network/mesh-sync.py", "network/mesh-lease-kernel.py", "network/mesh-service-sync.py", "network/bloodk8s-guard", "adapter/etcd/gateway.py")
            require(member.mode == (0o755 if executable else 0o644), f"invalid file mode: {name}")
            require(member.size <= 64 * 1024 * 1024, "oversized archive member")
            total += member.size
            require(total <= 128 * 1024 * 1024, "oversized uncompressed release candidate")
            files[name] = tf.extractfile(member).read()
    require(REQUIRED <= files.keys(), f"missing candidate files: {sorted(REQUIRED-files.keys())}")
    require(len(times) == 1, "non-normalized archive member timestamps")
    require(files["MANIFEST.sha256"] == "".join(
        f"{sha(data)}  {name}\n" for name, data in sorted(files.items()) if name != "MANIFEST.sha256"
    ).encode(), "internal file checksum mismatch")
    EVIDENCE["verify_evidence"](files)
    provenance = json.loads(files["build-info.json"])
    require(re.fullmatch(r"[0-9a-f]{40}", provenance["source_commit"]) and provenance["source_commit"].startswith(revision),
            "source commit mismatches archive name")
    require(provenance["source_date_epoch"] in times, "archive timestamps do not use source commit time")
    require(provenance["target"] == "linux/amd64" and set(provenance["binaries"]) == BINARIES, "invalid binary manifest")
    compiler = provenance.get("compiler", {})
    require(isinstance(compiler,dict) and compiler.get("go") == GO_INSTALLER["GO_VERSION"] and compiler.get("go_archive_sha256") == GO_INSTALLER["GO_ARCHIVE_SHA"]
            and isinstance(compiler.get("go_executable_sha256"),str) and re.fullmatch(r"[0-9a-f]{64}", compiler["go_executable_sha256"]), "Go compiler archive or executable identity mismatch")
    for name, binary in provenance["binaries"].items():
        data = files[f"bin/{name}"]
        require(binary["sha256"] == sha(data), f"binary digest mismatch: {name}")
        require(data[:6] == b"\x7fELF\x02\x01" and data[18:20] == b"\x3e\x00", f"not Linux amd64 ELF: {name}")
    require(provenance["dependency_inputs_sha256"] == {
        name: sha(files[name]) for name in ("package.blood", "package.lock", "adapter/cri/go.mod", "adapter/cri/go.sum")
    }, "dependency inputs digest mismatch")
    return files, provenance


def check_sbom(files, provenance, schema_dir):
    bom = json.loads(files["sbom.cdx.json"])
    require(bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6", "unexpected SBOM format")
    require(bom["metadata"]["component"]["version"] == provenance["source_commit"], "SBOM source mismatch")
    refs = {"bloodk8s"}
    for c in bom["components"]:
        ref = c["bom-ref"]
        require(ref not in refs, "duplicate SBOM component ref")
        refs.add(ref)
    for dep in bom["dependencies"]:
        require(dep["ref"] in refs and set(dep["dependsOn"]) <= refs, "dangling SBOM dependency")
    go_component = next((c for c in bom["components"] if c["bom-ref"] == "go:stdlib"), {})
    require(go_component.get("version") == GO_INSTALLER["GO_VERSION"] and go_component.get("properties") == [
        {"name":"bloodk8s:compiler:archive-sha256","value":GO_INSTALLER["GO_ARCHIVE_SHA"]},
        {"name":"bloodk8s:compiler:executable-sha256","value":provenance["compiler"]["go_executable_sha256"]},
    ], "SBOM Go compiler identity mismatch")
    for name in BINARIES:
        component = next(c for c in bom["components"] if c["bom-ref"] == "binary:" + name)
        require({"alg": "SHA-256", "content": sha(files["bin/" + name])} in component["hashes"], "SBOM binary mismatch")
    if schema_dir:
        from jsonschema import Draft7Validator
        from referencing import Registry, Resource
        schemas = {}
        for name, expected in SCHEMA_FILES.items():
            data = (schema_dir / name).read_bytes()
            require(sha(data) == expected, f"CycloneDX schema checksum mismatch: {name}")
            schema = json.loads(data)
            schemas[name] = schema
        registry = Registry().with_resources(
            (schema["$id"], Resource.from_contents(schema)) for schema in schemas.values()
        )
        Draft7Validator(schemas["bom-1.6.schema.json"], registry=registry).validate(bom)
        print("PASS: checksum-pinned CycloneDX 1.6 schema validation")
    print("PASS: archive/BOM binary and dependency metadata consistency")


def smoke_executables(files):
    # Explicit opt-in; only execute a locally built/trusted archive. Never
    # start API listeners or contact CRI on this test path.
    with tempfile.TemporaryDirectory(prefix="bloodk8s-package-smoke-") as tmp:
        directory = Path(tmp)
        for name in BINARIES:
            binary = directory / name
            binary.write_bytes(files["bin/" + name])
            binary.chmod(0o700)
        probes = {
            "bloodk8s": ([], None),
            "bloodk8s-worker": ([], None),
            "blood-cri": (["--help"], "flag: help requested"),
            "blood-tls": ([], "usage: blood-tls CERT KEY"),
        }
        for name, (args, message) in probes.items():
            result = subprocess.run([str(directory / name), *args], cwd=directory,
                                    capture_output=True, timeout=10)
            require(result.returncode > 0 and result.returncode < 128,
                    f"binary did not execute and reject incomplete invocation: {name}")
            if message:
                require(message.encode() in result.stderr, f"unexpected CLI failure: {name}")
        require(set(p.name for p in directory.iterdir()) == BINARIES,
                "incomplete invocation wrote cluster state")
    print("PASS: trusted packaged binaries executed without credentials/runtime/listener")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("--schema-dir", type=Path)
    p.add_argument("--execute-trusted", action="store_true",
                   help="Execute locally built/trusted binaries only; do not use on untrusted input")
    args = p.parse_args()
    files, provenance = read_archive(args.archive)
    evidence = EVIDENCE["verify_evidence"](files)
    print(f"Verified {evidence['evidence_members']} benchmark evidence members and {evidence['verified_links']} exact archive links")
    check_sbom(files, provenance, args.schema_dir)
    top = args.archive.name.removesuffix(".tar.gz")
    for filename, internal in ((f"{top}.sbom.cdx.json", "sbom.cdx.json"), (f"{top}.build-info.json", "build-info.json")):
        require(args.archive.with_name(filename).read_bytes() == files[internal], "external metadata mismatch")
    if args.execute_trusted:
        smoke_executables(files)


if __name__ == "__main__":
    main()
