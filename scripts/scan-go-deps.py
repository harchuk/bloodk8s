#!/usr/bin/env python3
"""Fail-closed Go adapter source and optional exact candidate binary vulnerability scan."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "v1.11.0"
MODULE_CHECKSUM = "h1:iRXbH7VKDQgmgSut6EX60AYCaBK9i5DWWe7jpwj7QWw="
MODULE = "golang.org/x/vuln"
COMMAND = MODULE + "/cmd/govulncheck"
DATABASE = "https://vuln.go.dev"


def run_logged(command, target, env, cwd=ROOT):
    # Preserve findings and tool errors independently; print the real output.
    # Text format has a nonzero exit status for findings (unlike JSON/SARIF).
    with target.open("xb") as log:
        try:
            result = subprocess.run(command, cwd=cwd, env=env, stdout=log,
                                    stderr=subprocess.STDOUT, timeout=600)
            status = result.returncode
        except subprocess.TimeoutExpired:
            log.write(b"Scan timed out; no clean result.\n")
            status = 124
    print(target.name + ":")
    print(target.read_text(errors="replace"), flush=True)
    return status


def status_name(code):
    return "clear" if code == 0 else "findings" if code == 3 else "error"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output-dir", required=True, type=Path,
                   help="New directory for scan output (never overwrites prior reports)")
    p.add_argument("--candidate", type=Path, help="Exact candidate tar.gz from this checkout")
    args = p.parse_args()
    out = args.output_dir.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    env = dict(os.environ, GOTOOLCHAIN="local", GOWORK="off", GOENV="off", GOOS="linux",
               GOARCH="amd64", GOAMD64="v1", CGO_ENABLED="1", GOTELEMETRY="off",
               GOFLAGS="-mod=readonly", GOPROXY="https://proxy.golang.org",
               GOSUMDB="sum.golang.org", GOPRIVATE="", GONOPROXY="none", GONOSUMDB="")
    source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    report = {
        "source_commit": source,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "scanner": COMMAND + "@" + VERSION, "scanner_module_checksum": MODULE_CHECKSUM,
        "database": DATABASE,
        "target": "linux/amd64+cgo", "scans": [],
        "scope": "Go source reachability and optional linked candidate binary symbols only",
    }
    result = 1
    try:
        expected_go_sha = None
        installer = runpy.run_path(str(ROOT / "scripts/install-go-release.py"))
        if args.candidate:
            env = installer["go_environment"](env)
            tool, expected_go_sha = installer["verified_install"](ROOT / ".deps/go-release/go", env)
            env["PATH"] = str(tool.parent) + os.pathsep + env["PATH"]
        go = subprocess.check_output(["go", "env", "GOVERSION"], env=env, text=True).strip()
        report["go"] = go
        if subprocess.check_output(["git", "status", "--porcelain", "--", "adapter/cri"],
                                   cwd=ROOT, text=True).strip():
            raise ValueError("Go source/dependencies must match the checked-out commit")
        expected_go = installer["GO_VERSION"]
        if go != expected_go:
            raise ValueError(f"Go pin mismatch: expected {expected_go}, got {go}")
        candidate_files = None
        if args.candidate:
            archive = args.candidate.resolve()
            verifier = runpy.run_path(str(ROOT / "scripts/verify-release.py"))
            candidate_files, provenance = verifier["read_archive"](archive)
            verifier["check_sbom"](candidate_files, provenance, None)
            if (provenance["source_commit"] != source or provenance["compiler"]["go"] != go
                    or provenance["compiler"]["go_archive_sha256"] != installer["GO_ARCHIVE_SHA"]
                    or provenance["compiler"]["go_executable_sha256"] != expected_go_sha):
                raise ValueError("Candidate must match exact checkout and Go pin")
            for filename, internal in (
                (archive.name.removesuffix(".tar.gz") + ".sbom.cdx.json", "sbom.cdx.json"),
                (archive.name.removesuffix(".tar.gz") + ".build-info.json", "build-info.json"),
            ):
                if archive.with_name(filename).read_bytes() != candidate_files[internal]:
                    raise ValueError("External candidate metadata mismatch")
            # The source scan must use the same dependency lock as these bytes.
            for name in ("adapter/cri/go.mod", "adapter/cri/go.sum"):
                if (ROOT / name).read_bytes() != candidate_files[name]:
                    raise ValueError("Candidate dependency input differs from checkout")
            report["candidate_sha256"] = sha(archive.read_bytes())
            report["go_archive_sha256"] = installer["GO_ARCHIVE_SHA"]
            report["go_executable_sha256"] = expected_go_sha
        with tempfile.TemporaryDirectory(prefix="bloodk8s-go-scan-") as tmp:
            directory = Path(tmp)
            install_env = dict(env, GOBIN=tmp, GOFLAGS="")
            code = run_logged(["go", "install", COMMAND + "@" + VERSION],
                              out / "install.log", install_env)
            if code:
                raise RuntimeError("Pinned scanner installation failed")
            scanner = directory / "govulncheck"
            metadata = subprocess.check_output(["go", "version", "-m", str(scanner)],
                                               env=env, text=True)
            if f"\tpath\t{COMMAND}\n" not in metadata or (
                f"\tmod\t{MODULE}\t{VERSION}\t{MODULE_CHECKSUM}\n" not in metadata
            ):
                raise ValueError("Unexpected scanner module/version identity")
            (out / "scanner-build.txt").write_text(metadata.replace(tmp, "<private-temp>"))
            jobs = [("source", ["./..."], ROOT / "adapter/cri", None)]
            if candidate_files:
                for name in ("blood-cri", "blood-tls"):
                    binary = directory / name
                    binary.write_bytes(candidate_files["bin/" + name])
                    # Scan the bytes without granting execution permission.
                    binary.chmod(0o600)
                    jobs.append((name, ["-mode=binary", str(binary)], ROOT, sha(binary.read_bytes())))
            for name, flags, cwd, digest in jobs:
                code = run_logged([str(scanner), "-db", DATABASE, "-show=version,traces", *flags],
                                  out / (name + ".log"), env, cwd)
                entry = {"name": name, "exit_code": code, "status": status_name(code)}
                if digest:
                    entry["binary_sha256"] = digest
                report["scans"].append(entry)
            result = 0 if all(s["status"] == "clear" for s in report["scans"]) else 1
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
        report["error"] = str(err)
        print("SCAN ERROR:", err, flush=True)
    finally:
        report["result"] = "clear" if result == 0 else "blocked"
        (out / "summary.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return result


if __name__ == "__main__":
    raise SystemExit(main())
