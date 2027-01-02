"""Focused archive/evidence policy tests, not release binaries or runtime E2E."""
import base64
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
POLICY = runpy.run_path(str(ROOT / "scripts/release-evidence.py"))
PACKAGER = runpy.run_path(str(ROOT / "scripts/package-release.py"))
VERIFIER = runpy.run_path(str(ROOT / "scripts/verify-release.py"))
PREFIX = "docs/benchmarks/"


class EvidencePolicy(unittest.TestCase):
    def test_exact_tracked_archive_staging_excludes_untracked_data(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            ev = root / PREFIX
            ev.mkdir(parents=True)
            (ev / "one.json").write_text('{"observations":1}')
            (ev / "two.md").write_text("[result](one.json)")
            subprocess.run(["git", "init", "--quiet", "--template="], cwd=root, check=True)
            subprocess.run(["git", "add", "docs"], cwd=root, check=True)
            subprocess.run(["git", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                            "commit", "-qm", "fixture"], cwd=root, check=True)
            (ev / "untracked-private.json").write_text('{"fixture_only":true}')
            (ev / "debug.log").write_text("not evidence")
            stage = Path(directory) / "stage"
            stage.mkdir()
            archived = subprocess.check_output(["git", "archive", "HEAD"], cwd=root)
            with tarfile.open(fileobj=io.BytesIO(archived)) as tf:
                tf.extractall(stage, filter="data")
            names = POLICY["collect_evidence"](stage)
            self.assertEqual(names, (PREFIX + "one.json", PREFIX + "two.md"))
            files = {name: (stage / name).read_bytes() for name in names}
            self.assertEqual(POLICY["verify_evidence"](files)["verified_links"], 1)

    def test_current_committed_support_link_closure(self):
        # Exactly the source archive selection used by package-release.py;
        # this is a real tracked documentation check, not candidate binaries.
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            raw = subprocess.check_output(["git", "archive", "--format=tar", "HEAD"], cwd=ROOT)
            with tarfile.open(fileobj=io.BytesIO(raw)) as tf:
                self.assertTrue(all(m.isfile() or m.isdir() for m in tf.getmembers()))
                tf.extractall(stage, filter="data")
            support = set(PACKAGER["SUPPORT"])
            support.update(p.relative_to(stage).as_posix() for p in (stage / "docs").glob("*.md"))
            support.update(POLICY["collect_evidence"](stage))
            report = POLICY["verify_evidence"]({n: (stage / n).read_bytes() for n in support})
            self.assertGreater(report["evidence_members"], 0)
            self.assertGreater(report["verified_links"], 0)
            print("Committed support closure:", report)

    def test_committed_held_candidate_patch_preserves_measured_bytes(self):
        # Read exactly the tracked evidence, not mutable checkout bytes.
        def committed_json(name):
            return json.loads(subprocess.check_output(["git", "show", "HEAD:" + PREFIX + name], cwd=ROOT))
        candidate = committed_json("ha-remote-queue-bound-candidate.json")
        measurement = committed_json("ha-remote-queue-bound-20270102.json")
        self.assertEqual(candidate["schema"], "bloodk8s-held-candidate-patch-v1")
        self.assertEqual(candidate["disposition"], "held-unapplied")
        self.assertEqual(candidate["encoding"], "base64")
        patch = base64.b64decode(candidate["patchBase64"], validate=True)
        self.assertEqual(base64.b64encode(patch).decode("ascii"), candidate["patchBase64"])
        self.assertEqual(len(patch), candidate["patchBytes"])
        self.assertEqual(hashlib.sha256(patch).hexdigest(), candidate["patchSha256"])
        self.assertEqual(candidate["patchSha256"], measurement["candidatePatchSha256"])
        self.assertEqual({line for line in patch.splitlines() if line.startswith(b"--- ")},
                         {b"--- a/src/node.blood", b"--- a/src/ha_controller.blood"})
        self.assertEqual(patch.count(b"\n \n"), 2, "exact original blank context lines lost")

    def test_collection_rejects_symlink_oversize_and_invalid_name(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            ev = stage / PREFIX
            ev.mkdir(parents=True)
            file = ev / "ok.json"
            file.write_text("{}")
            link = ev / "linked.json"
            link.symlink_to(file)
            with self.assertRaisesRegex(ValueError, "invalid benchmark evidence member"):
                POLICY["collect_evidence"](stage)
            link.unlink()
            invalid = ev / "Uppercase.json"
            invalid.write_text("{}")
            with self.assertRaisesRegex(ValueError, "invalid benchmark evidence member"):
                POLICY["collect_evidence"](stage)
            invalid.unlink()
            file.write_bytes(b"x" * (POLICY["MAX_EVIDENCE_MEMBER"] + 1))
            with self.assertRaisesRegex(ValueError, "oversized benchmark evidence member"):
                POLICY["collect_evidence"](stage)

    def test_links_resolve_only_actual_member_bytes(self):
        files = {
            "docs/operator.md": b"[evidence](./benchmarks/result.md#scope)\n"
                                b"[raw][r]\n[r]: benchmarks/raw.json?download=1\n"
                                b"[external](https://example.invalid/benchmarks/absent.json)\n"
                                b"```sh\n[example](benchmarks/nonexistent.json)\n```\n",
            PREFIX + "result.md": b"[JSON](raw.json)\n[operator](../operator.md)\n",
            PREFIX + "raw.json": b'{"observations":3}',
        }
        report = POLICY["verify_evidence"](files)
        self.assertEqual(report["evidence_members"], 2)
        self.assertEqual(report["verified_links"], 4)
        missing = dict(files)
        del missing[PREFIX + "raw.json"]
        with self.assertRaisesRegex(ValueError, "missing benchmark evidence link target"):
            POLICY["verify_evidence"](missing)
        unsafe = dict(files, **{"docs/operator.md": b"[escape](benchmarks/%2e%2e/elsewhere.json)"})
        with self.assertRaisesRegex(ValueError, "escapes evidence directory"):
            POLICY["verify_evidence"](unsafe)
        unsafe2 = dict(files, **{PREFIX + "result.md": b"[escape](../../../private.json)"})
        with self.assertRaisesRegex(ValueError, "escapes archive"):
            POLICY["verify_evidence"](unsafe2)

    def test_invalid_json_and_aggregate_limits(self):
        for bad in (b'{"x":1,"x":2}', b'{"x":NaN}', b'"private-looking-scalar"', b'{invalid'):
            with self.subTest(bad=bad), self.assertRaises((ValueError, json.JSONDecodeError)):
                POLICY["verify_evidence"]({PREFIX + "raw.json": bad})
        with self.assertRaisesRegex(ValueError, "invalid benchmark evidence member"):
            POLICY["verify_evidence"]({PREFIX + "nested/no.json": b"{}"})
        # Use real valid markdown bytes; each file is exactly at the member
        # limit, but nine exceed the independent aggregate limit.
        data = b"x" * POLICY["MAX_EVIDENCE_MEMBER"]
        oversized = {PREFIX + f"fixture-{i}.md": data for i in range(9)}
        with self.assertRaisesRegex(ValueError, "oversized aggregate benchmark evidence"):
            POLICY["verify_evidence"](oversized)


class ExactArchive(unittest.TestCase):
    # Controlled structural fixture only: use a normal Linux ELF for static
    # reader format checks, not a Blood binary, and never execute the archive.
    @staticmethod
    def fixture(invalid_mode=False, missing=False, extra=False, bad_go_pin=False):
        executable = {
            "network/service-sync.py", "network/mesh-sync.py", "network/mesh-lease-kernel.py",
            "network/mesh-service-sync.py", "network/bloodk8s-guard", "adapter/etcd/gateway.py",
        }
        files = {}
        for name in sorted(VERIFIER["REQUIRED"]):
            mode = 0o755 if name.startswith(("bin/", "scripts/")) or name in executable else 0o644
            data = Path("/bin/true").read_bytes() if name.startswith("bin/") else b"controlled fixture\n"
            files[name] = (data, mode)
        files["docs/release-packaging.md"] = (b"[actual evidence](benchmarks/raw.json)\n", 0o644)
        if not missing:
            files[PREFIX + "raw.json"] = (b'{"fixture":true}', 0o755 if invalid_mode else 0o644)
        if extra:
            files[PREFIX + "debug.log"] = (b"not allowed", 0o644)
        sha = lambda name: hashlib.sha256(files[name][0]).hexdigest()
        provenance = {
            "source_commit": "a" * 40, "source_date_epoch": 1700000000, "target": "linux/amd64",
            "compiler": {"go": PACKAGER["GO_VERSION"], "go_archive_sha256": ("0"*64 if bad_go_pin else PACKAGER["GO_ARCHIVE_SHA"]), "go_executable_sha256": "a"*64},
            "binaries": {n: {"sha256": sha("bin/" + n)} for n in VERIFIER["BINARIES"]},
            "dependency_inputs_sha256": {n: sha(n) for n in ("package.blood", "package.lock", "adapter/cri/go.mod", "adapter/cri/go.sum")},
        }
        files["build-info.json"] = (json.dumps(provenance).encode(), 0o644)
        files["MANIFEST.sha256"] = ("".join(
            f"{hashlib.sha256(data).hexdigest()}  {name}\n"
            for name, (data, _) in sorted(files.items()) if name != "MANIFEST.sha256"
        ).encode(), 0o644)
        return files

    def archive(self, parent, **opts):
        parent.mkdir()
        top = "bloodk8s-aaaaaaaaaaaa-linux-amd64"
        path = parent / (top + ".tar.gz")
        PACKAGER["write_archive"](path, top, self.fixture(**opts), 1700000000)
        path.with_name(path.name + ".sha256").write_text(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n")
        return path

    def test_exact_archive_includes_links_and_is_deterministic(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            a, b = self.archive(root / "a"), self.archive(root / "b")
            self.assertEqual(a.read_bytes(), b.read_bytes())
            files, _ = VERIFIER["read_archive"](a)
            self.assertEqual(files[PREFIX + "raw.json"], b'{"fixture":true}')
            self.assertEqual(POLICY["verify_evidence"](files)["verified_links"], 1)
            with tarfile.open(a, "r:gz") as tf:
                member = tf.getmember("bloodk8s-aaaaaaaaaaaa-linux-amd64/" + PREFIX + "raw.json")
                self.assertEqual((member.uid, member.gid, member.mode, member.mtime), (0, 0, 0o644, 1700000000))

    def test_recomputed_manifest_does_not_hide_bad_go_archive_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            a = self.archive(Path(directory) / "bad-pin", bad_go_pin=True)
            with self.assertRaisesRegex(ValueError, "Go compiler archive or executable identity mismatch"):
                VERIFIER["read_archive"](a)

    def test_recomputed_manifest_does_not_hide_missing_evidence_link(self):
        with tempfile.TemporaryDirectory() as directory:
            a = self.archive(Path(directory) / "missing", missing=True)
            # Outer digest and internal manifest were recomputed from this
            # incomplete fixture. Exact link validation must still reject it.
            with self.assertRaisesRegex(ValueError, "missing benchmark evidence link target"):
                VERIFIER["read_archive"](a)

    def test_member_mode_and_allowlist_stay_strict(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, opts, error in (
                ("mode", {"invalid_mode": True}, "invalid file mode"),
                ("extension", {"extra": True}, "unexpected candidate file"),
            ):
                with self.subTest(name=name):
                    a = self.archive(root / name, **opts)
                    with self.assertRaisesRegex(ValueError, error):
                        VERIFIER["read_archive"](a)


if __name__ == "__main__":
    unittest.main()
