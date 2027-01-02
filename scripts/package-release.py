#!/usr/bin/env python3
"""Build a Linux amd64 candidate from committed source, and package it deterministically."""
import argparse
import datetime
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import tarfile
import tempfile
from urllib.parse import quote
import uuid
import zlib

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = runpy.run_path(str(Path(__file__).with_name("release-evidence.py")))
BLOOD_VERSION = "blood 0.0.29 (#60aab0c7, store vintage #0a10e4f8)"
BLOOD_ARCHIVE_SHA = "9b79537d6096747979ea1d63d92a14aacd4a041ab8e1b4c6e8e74329ab421083"
GO_INSTALLER = runpy.run_path(str(Path(__file__).with_name("install-go-release.py")))
GO_VERSION = GO_INSTALLER["GO_VERSION"]
GO_ARCHIVE_SHA = GO_INSTALLER["GO_ARCHIVE_SHA"]
BINARIES = ("bloodk8s", "bloodk8s-worker", "blood-cri", "blood-tls")
SUPPORT = (
    "README.md", "ARCHITECTURE.md", "ROADMAP.md", "SECURITY.md",
    "CONTRIBUTING.md", "LICENSE", "package.blood", "package.lock",
    "adapter/cri/go.mod", "adapter/cri/go.sum", "adapter/etcd/gateway.py", "adapter/etcd/README.md",
    "scripts/run.sh", "scripts/run-ha-api.sh", "scripts/ha-service-preflight.py", "scripts/root-release-preflight.py", "scripts/ha-auth-provision.py", "scripts/ha-auth-rotate.py", "scripts/ha-lb-config.py", "scripts/run-worker.sh", "scripts/worker-transport.py", "scripts/serve-api.sh", "scripts/setup-runtime.sh", "scripts/image-durability-profile.py", "scripts/setup-worker-runtime.sh", "scripts/worker-network.py", "scripts/worker-network-services.py", "scripts/worker-retained-logs.py", "scripts/worker-lease.py", "scripts/runtime-guard.py", "scripts/node-transport.py", "scripts/local-volume.py", "scripts/guarded-mode.sh",
    "scripts/systemd-health.sh", "scripts/api-tls.sh", "scripts/auth-token.sh",
    "scripts/auth-readers.sh", "scripts/kubeconfig.sh", "scripts/state-backup.py", "scripts/remote-backup.py",
    "scripts/api-tls-rotate.py", "scripts/auth-admin-rotate.py", "scripts/storage-keys.py",
    "network/10-bloodk8s.conflist", "network/Corefile", "network/README.md",
    "network/service-sync.py", "network/mesh-sync.py", "network/mesh-lease-kernel.py", "network/mesh-service-sync.py", "network/bloodk8s-guard",
    "monitoring/README.md", "monitoring/alerts.yml", "monitoring/alerts.test.yml",
    "monitoring/prometheus.yml.example", "monitoring/grafana-dashboard.json",
    "monitoring/prometheus-ha.yml.example", "monitoring/blackbox-ha.yml.example",
    "monitoring/ha-alerts.yml", "monitoring/ha-alerts.test.yml", "monitoring/test-ha-blackbox.py",
    "packaging/systemd/bloodk8s.target", "packaging/systemd/bloodk8s-network.service",
    "packaging/systemd/bloodk8s-containerd.service", "packaging/systemd/bloodk8s-dns.service",
    "packaging/systemd/bloodk8s-api.service", "packaging/systemd/bloodk8s-ha-api.service", "packaging/systemd/bloodk8s-worker.service", "packaging/systemd/bloodk8s-worker-containerd.service",
    "packaging/systemd/root-immutable/bloodk8s.target", "packaging/systemd/root-immutable/bloodk8s-network.service", "packaging/systemd/root-immutable/bloodk8s-containerd.service", "packaging/systemd/root-immutable/bloodk8s-dns.service", "packaging/systemd/root-immutable/bloodk8s-api.service",
)


def run(*args, cwd=ROOT, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True).strip()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def checked_file(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"Not a regular file: {path.name}")
    return path.read_bytes()


def prop(name, value):
    return {"name": name, "value": str(value)}


def file_component(name, ref, version, data, props=()):
    return {
        "type": "application", "name": name, "bom-ref": ref, "version": version,
        "hashes": [{"alg": "SHA-256", "content": sha(data)}],
        "properties": list(props),
    }


def blood_components(lock):
    """Parse the pinned Blood lock's small LockedDep grammar, failing on unknown layout."""
    block_re = r"LockedDep\s*\{([^{}]*)\}"
    blocks = re.findall(block_re, lock)
    remainder = re.sub(block_re, "", lock)
    if not blocks or not re.fullmatch(r"\s*Lock\s*\{\s*deps:\s*\[\s*\]\s*\}\s*", remainder):
        raise ValueError("Unrecognized Blood lock layout")
    packages = {}
    for block in blocks:
        fields = dict(re.findall(r'^\s*(name|url|version|commit|hash|path):\s*"([^"]+)"\s*$', block, re.M))
        if set(fields) != {"name", "url", "version", "commit", "hash", "path"}:
            raise ValueError("Incomplete Blood lock identity")
        name = fields["name"]
        if (
            name in packages or not re.fullmatch(r"[a-zA-Z0-9_.-]+", name)
            or not re.fullmatch(r"[a-f0-9]{40}", fields["commit"])
            or not re.fullmatch(r"blake3:[a-f0-9]{64}", fields["hash"])
        ):
            raise ValueError("Invalid or duplicate Blood dependency identity")
        deps = re.search(r"^\s*deps:\s*\[(.*?)\]\s*$", block, re.M)
        fields["deps"] = re.findall(r'"([^"]+)"', deps.group(1)) if deps else []
        packages[name] = fields
    components, graph = [], {}
    for name, fields in sorted(packages.items()):
        if any(dep not in packages for dep in fields["deps"]):
            raise ValueError("Blood lock references missing dependency")
        ref = f"blood:{name}"
        components.append({
            "type": "library", "name": name, "version": fields["version"], "bom-ref": ref,
            "externalReferences": [{"type": "vcs", "url": fields["url"]}],
            "properties": [
                prop("bloodk8s:blood-lock:commit", fields["commit"]),
                prop("bloodk8s:blood-lock:hash", fields["hash"]),
                prop("bloodk8s:blood-lock:path", fields["path"]),
            ],
        })
        graph[ref] = [f"blood:{dep}" for dep in fields["deps"]]
    return components, graph


def go_build_metadata(binary, cwd, env):
    """Use linked module metadata, not the broader go.sum resolution graph."""
    lines = run("go", "version", "-m", str(binary), cwd=cwd, env=env).splitlines()
    if lines[0].split()[-1] != GO_VERSION:
        raise ValueError("Unexpected Go binary compiler version")
    modules, settings, import_path = {}, {}, ""
    for line in lines[1:]:
        fields = line.strip().split("\t")
        if fields[0] == "dep":
            if len(fields) != 4 or not fields[3].startswith("h1:") or fields[1] in modules:
                raise ValueError("Invalid linked Go module metadata")
            modules[fields[1]] = (fields[2], fields[3])
        elif fields[0] == "=>":
            raise ValueError("Local/alternate Go module replacements are not release inputs")
        elif fields[0] == "path":
            import_path = fields[1]
        elif fields[0] == "build":
            key, _, value = fields[1].partition("=")
            if key in {"GOOS", "GOARCH", "GOAMD64", "CGO_ENABLED", "-trimpath", "-compiler", "-buildmode"}:
                settings[key] = value
    if not import_path.startswith("github.com/harchuk/bloodk8s/adapter/cri"):
        raise ValueError("Unexpected Go binary module")
    for key, value in {"GOOS": "linux", "GOARCH": "amd64", "GOAMD64": "v1", "-trimpath": "true", "CGO_ENABLED": "1"}.items():
        if settings.get(key) != value:
            raise ValueError(f"Unexpected Go build setting {key}")
    return modules, {"version": GO_VERSION, "import_path": import_path, "settings": settings}


def add_notices(files, directory, prefix, required):
    names = ("LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING", "NOTICE", "NOTICE.txt", "NOTICE.md", "PATENTS", "COPYRIGHT")
    found = []
    for path in sorted(directory.iterdir()):
        if path.name.upper() in {name.upper() for name in names} and path.is_file() and not path.is_symlink():
            files[f"licenses/{prefix}/{path.name}"] = (checked_file(path), 0o644)
            found.append(path.name.upper())
    if required and not any(name.startswith(("LICENSE", "COPYING")) for name in found):
        raise ValueError(f"Missing third-party license for {prefix}")


def sbom_and_provenance(stage, files, commit, epoch, env, blood_tool, go_executable_sha):
    lock = files["package.lock"][0]
    blood_deps, blood_graph = blood_components(lock.decode())
    components = list(blood_deps)
    graph = dict(blood_graph)
    modules = {}
    binaries = {}
    for name in BINARIES:
        binary = stage / "bin" / name
        data = checked_file(binary)
        # ELF magic/class/endianness and little-endian EM_X86_64.
        if data[:6] != b"\x7fELF\x02\x01" or data[18:20] != b"\x3e\x00":
            raise ValueError(f"Unexpected ELF target for {name}")
        needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", run("readelf", "-d", str(binary), cwd=stage, env=env))
        if any("/" in library for library in needed):
            raise ValueError("Unexpected absolute path in binary library dependencies")
        ref = "binary:" + name
        files[f"bin/{name}"] = (data, 0o755)
        components.append(file_component(name, ref, commit, data, [prop("bloodk8s:archive:path", f"bin/{name}")]))
        binaries[name] = {"sha256": sha(data), "elf_needed": sorted(needed)}
        if name in ("bloodk8s","bloodk8s-worker"):
            graph[ref] = ["blood:stdlib", *sorted(blood_graph)]
            continue
        deps, metadata = go_build_metadata(binary, stage, env)
        binaries[name]["go"] = metadata
        graph[ref] = ["go:stdlib"]
        for path, (version, checksum) in sorted(deps.items()):
            if path in modules and modules[path] != (version, checksum):
                raise ValueError("Conflicting linked Go module versions")
            modules[path] = (version, checksum)
            graph[ref].append(f"go:{path}@{version}")

    components.append({
        "type": "library", "name": "Blood standard library/runtime", "version": "0.0.29",
        "bom-ref": "blood:stdlib", "externalReferences": [
            {"type": "vcs", "url": "https://github.com/anomalyco/blood/tree/v0.0.29"}],
        "properties": [prop("bloodk8s:compiler:archive-sha256", BLOOD_ARCHIVE_SHA)],
    })
    components.append({"type": "library", "name": "Go standard library/runtime", "version": GO_VERSION, "bom-ref": "go:stdlib",
                       "properties": [prop("bloodk8s:compiler:archive-sha256", GO_ARCHIVE_SHA),
                                      prop("bloodk8s:compiler:executable-sha256", go_executable_sha)]})
    go_root = Path(run("go", "env", "GOROOT", cwd=stage, env=env))
    add_notices(files, go_root, "go-stdlib", required=True)
    for name in ("LICENSE", "THIRD-PARTY-NOTICES.md", "UNICODE-LICENSE.txt"):
        files[f"licenses/blood/{name}"] = (checked_file(blood_tool.parent / name), 0o644)
    for path, (version, checksum) in sorted(modules.items()):
        ref = f"go:{path}@{version}"
        components.append({
            "type": "library", "name": path, "version": version, "bom-ref": ref,
            "purl": f"pkg:golang/{quote(path, safe='/')}@{quote(version, safe='')}",
            "properties": [prop("bloodk8s:go-module:h1", checksum)],
        })
        module = json.loads(run("go", "list", "-m", "-json", path, cwd=stage / "adapter/cri", env=env))
        if module["Version"] != version or "Replace" in module:
            raise ValueError("Linked Go module differs from the pinned resolution")
        # Safe deterministic per-module notice directory, no host filesystem paths.
        prefix = "go-modules/" + quote(path + "@" + version, safe="-_.@/").replace("/", "__")
        add_notices(files, Path(module["Dir"]), prefix, required=True)

    graph["bloodk8s"] = ["binary:" + name for name in BINARIES]
    serial_seed = commit + ":" + ":".join(binaries[name]["sha256"] for name in BINARIES)
    timestamp = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    bom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX",
        "specVersion": "1.6", "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, serial_seed)),
        "version": 1, "metadata": {
            "timestamp": timestamp,
            "component": {"type": "application", "name": "bloodk8s", "version": commit, "bom-ref": "bloodk8s",
                          "licenses": [{"license": {"id": "Apache-2.0"}}]},
            "properties": [
                prop("bloodk8s:inventory:scope", "linked Go module metadata and Blood lock; external host and runtime components excluded"),
                prop("bloodk8s:timestamp:semantics", "source commit time"),
            ],
        },
        "components": sorted(components, key=lambda c: c["bom-ref"]),
        "dependencies": [{"ref": ref, "dependsOn": sorted(deps)} for ref, deps in sorted(graph.items())],
        "compositions": [{"aggregate": "incomplete", "assemblies": ["bloodk8s"]}],
    }
    clang = env.get("BLOOD_CC", "clang")
    provenance = {
        "format": "bloodk8s-build-info-v1", "source_commit": commit, "source_date_epoch": epoch,
        "target": "linux/amd64", "compiler": {
            "blood": BLOOD_VERSION, "blood_archive_sha256": BLOOD_ARCHIVE_SHA,
            "blood_executable_sha256": sha(checked_file(blood_tool)),
            "go": GO_VERSION, "go_archive_sha256": GO_ARCHIVE_SHA,
            "go_executable_sha256": go_executable_sha, "clang": run(clang, "--version", env=env).splitlines()[0],
            "cc": run("cc", "--version", env=env).splitlines()[0],
            "ld": run("ld", "--version", env=env).splitlines()[0],
            "glibc": run("getconf", "GNU_LIBC_VERSION", env=env),
        },
        "archive_tools": {"python": run("python3", "--version", env=env), "zlib": zlib.ZLIB_RUNTIME_VERSION},
        "dependency_inputs_sha256": {name: sha(files[name][0]) for name in ("package.blood", "package.lock", "adapter/cri/go.mod", "adapter/cri/go.sum")},
        "binaries": binaries,
        "notes": "Unsigned build information; external runtime/host components are not bundled.",
    }
    return canonical(bom), canonical(provenance)


def write_archive(path, top, files, epoch):
    # Explicit TarInfo prevents inherited ownership, timestamps, symlinks,
    # extended attributes, or host paths. gzip header contains no filename/time.
    with path.open("xb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0, compresslevel=9) as gz, tarfile.open(fileobj=gz, mode="w|", format=tarfile.USTAR_FORMAT) as tf:
        dirs = {top}
        for name in files:
            parent = Path(top) / Path(name).parent
            dirs.update(str(p) for p in (parent, *parent.parents) if str(p) != ".")
        for name in sorted(dirs):
            info = tarfile.TarInfo(name)
            info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, epoch
            info.uid = info.gid = 0
            tf.addfile(info)
        for name, (data, mode) in sorted(files.items()):
            info = tarfile.TarInfo(top + "/" + name)
            info.mode, info.mtime, info.size = mode, epoch, len(data)
            info.uid = info.gid = 0
            tf.addfile(info, io.BytesIO(data))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output-dir", type=Path, default=ROOT / "build/releases")
    args = p.parse_args()
    if os.uname().sysname != "Linux" or os.uname().machine != "x86_64":
        raise SystemExit("Release build requires Linux amd64")
    if run("git", "status", "--porcelain", "--untracked-files=normal"):
        raise SystemExit("Refusing release packaging from a dirty checkout; commit all intended source first")
    commit = run("git", "rev-parse", "--verify", "HEAD")
    epoch = int(run("git", "show", "-s", "--format=%ct", commit))
    env = dict(os.environ, LC_ALL="C", TZ="UTC", BLOOD_TOOLCHAIN="local", SOURCE_DATE_EPOCH=str(epoch),
               GOOS="linux", GOARCH="amd64", GOAMD64="v1", CGO_ENABLED="1",
               GOFLAGS="-mod=readonly", GOTOOLCHAIN="local", GOENV="off", GOWORK="off", CC="cc", CXX="c++")
    for flag in ("CGO_CFLAGS", "CGO_CPPFLAGS", "CGO_CXXFLAGS", "CGO_FFLAGS", "CGO_LDFLAGS"):
        env.pop(flag, None)
    local_blood = ROOT / ".deps/blood/bin"
    if (local_blood / "blood").is_file():
        env["PATH"] = str(local_blood) + os.pathsep + env["PATH"]
    blood_tool = Path(shutil.which("blood", path=env["PATH"]) or "").resolve(strict=True)
    if run("blood", "--version", env=env) != BLOOD_VERSION:
        raise SystemExit("Release requires the exact pinned Blood compiler")
    if (blood_tool.parent / ".archive-sha256").read_text().strip() != BLOOD_ARCHIVE_SHA:
        raise SystemExit("Blood installed archive digest marker differs from the pin")
    env = GO_INSTALLER["go_environment"](env)
    go_tool, go_executable_sha = GO_INSTALLER["verified_install"](ROOT / ".deps/go-release/go", env)
    env["PATH"] = str(go_tool.parent) + os.pathsep + env["PATH"]
    if run("go", "version", env=env) != "go version " + GO_VERSION + " linux/amd64":
        raise SystemExit("Release requires the exact checksum-pinned Go toolchain")
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    top = f"bloodk8s-{commit[:12]}-linux-amd64"
    archive = output_dir / (top + ".tar.gz")
    destinations = (archive, output_dir / (archive.name + ".sha256"),
                    output_dir / (top + ".sbom.cdx.json"), output_dir / (top + ".build-info.json"))
    if any(path.exists() or path.is_symlink() for path in destinations):
        raise SystemExit("Refusing to overwrite a candidate release artifact; choose an empty output directory")
    with tempfile.TemporaryDirectory(prefix="bloodk8s-release-build-") as tmp:
        stage = Path(tmp) / "src"
        stage.mkdir()
        # Always compile a fresh, exact Git snapshot rather than accepting an
        # ignored or pre-existing bin directory as proof of the build inputs.
        tracked = subprocess.check_output(["git", "archive", "--format=tar", commit], cwd=ROOT)
        with tarfile.open(fileobj=io.BytesIO(tracked)) as tf:
            if any(not (member.isfile() or member.isdir()) for member in tf.getmembers()):
                raise ValueError("Release source archive contains links or special files")
            tf.extractall(stage, filter="data")
        # Establish an isolated Git root so Blood's cache boundary check
        # cannot mistake the staging parent for the source checkout.
        subprocess.run(["git", "init", "--quiet", "--template="], cwd=stage, env=env, check=True)
        subprocess.run(["bash", "scripts/build.sh"], cwd=stage, env=env, check=True)
        files = {}
        support = set(SUPPORT)
        support.update(str(path.relative_to(stage)) for path in (stage / "docs").glob("*.md"))
        support.update(EVIDENCE["collect_evidence"](stage))
        for name in sorted(support):
            data = checked_file(stage / name)
            mode = 0o755 if name.startswith("scripts/") or name in ("network/service-sync.py", "network/mesh-sync.py", "network/mesh-lease-kernel.py", "network/mesh-service-sync.py", "network/bloodk8s-guard", "adapter/etcd/gateway.py") else 0o644
            files[name] = (data, mode)
        evidence = EVIDENCE["verify_evidence"]({name: data for name, (data, _) in files.items()})
        print(f"Included {evidence['evidence_members']} benchmark evidence members and {evidence['verified_links']} exact links")
        bom, provenance = sbom_and_provenance(stage, files, commit, epoch, env, blood_tool, go_executable_sha)
        files["sbom.cdx.json"] = (bom, 0o644)
        files["build-info.json"] = (provenance, 0o644)
        files["MANIFEST.sha256"] = ("".join(f"{sha(data)}  {name}\n" for name, (data, _) in sorted(files.items())).encode(), 0o644)
        # Create all candidate outputs in a staging directory under the output
        # parent, then publish without clobbering any existing path.
        with tempfile.TemporaryDirectory(prefix=".release-", dir=output_dir) as staging:
            stage_out = Path(staging)
            candidate = stage_out / archive.name
            write_archive(candidate, top, files, epoch)
            (stage_out / destinations[1].name).write_text(f"{sha(candidate.read_bytes())}  {archive.name}\n")
            (stage_out / destinations[2].name).write_bytes(bom)
            (stage_out / destinations[3].name).write_bytes(provenance)
            published = []
            try:
                for destination in destinations:
                    os.link(stage_out / destination.name, destination)
                    published.append(destination)
            except OSError:
                for destination in published:
                    destination.unlink()
                raise
    print(archive.name)


if __name__ == "__main__":
    main()
