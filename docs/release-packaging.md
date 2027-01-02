# Linux amd64 release candidates

Builds are distributed first as **candidate CI artifacts**, not published
GitHub Releases. Publishing a release/tag remains gated on successful runtime
acceptance, compatibility, security and release review in the
[roadmap](roadmap.md) and [validation evidence](validation.md).

## Rebuild and verify

From a clean checkout of the exact reviewed commit, on the supported Linux
amd64 compiler host:

```sh
bash scripts/install-blood.sh         # pinned upstream archive and installer checksums
# Go 1.26.12, Clang 16+, C compiler, linker, binutils, Python 3.12+
python3 scripts/package-release.py --output-dir build/releases
python3 scripts/verify-release.py build/releases/*.tar.gz
```

The package builder refuses dirty tracked/untracked source changes, requires
the pinned compiler archive marker and exact tool versions, and builds
fresh from a Git archive of HEAD in a private staging directory. It never
treats an existing `bin/` directory as a release build. Runtime data,
credentials, source-checkout secrets, ignored state, and arbitrary untracked
files are not packaged.

The output is `bloodk8s-<commit-prefix>-linux-amd64.tar.gz`, a matching
`.sha256` checksum file, an external `.sbom.cdx.json` and a
`.build-info.json`. The same SBOM and build-info files are also inside
the archive alongside `MANIFEST.sha256`, which identifies every packaged
file. The verifier checks archive/member bounds, safe paths, normalized
metadata, all digests, linked binary identities, SBOM cross-references
and matching external metadata before extracting anything. It does not
execute artifacts unless the caller explicitly opts in:

```sh
# Only for a trusted, locally built candidate, not an unknown download:
python3 scripts/verify-release.py --execute-trusted build/releases/*.tar.gz

# Validate against the official 1.6 JSON schema, pinned to a source commit
# and per-file digests. The verifier uses local resources only, no remote refs.
bash scripts/fetch-sbom-schema.sh build/cdx-schema
# Install jsonschema 4.26.0 in a private Python environment if not present.
python3 scripts/verify-release.py --schema-dir build/cdx-schema build/releases/*.tar.gz
```

Executable checks use incomplete invocations without credentials, listener
or CRI access. They establish that the packaged programs run on the build
host, not that the privileged cluster meets E2E acceptance.

## Deterministic packaging and build information

The source commit timestamp is used as `SOURCE_DATE_EPOCH` and archive
member time. Tar file names/order, modes and ownership are normalized;
gzip uses a zero header mtime and no original filename. Metadata is sorted,
with a deterministic SBOM document UUID based on the source and binary
digests. A clean rebuild using the same toolchain, dependency locks,
platform and archive libraries is compared in CI. This provides a
repeatability check on the actual CI builder, not proof of independent
cross-host bit-for-bit reproducibility: the native Blood executable and
CGo adapters depend on the host compiler/linker/glibc, and different zlib
versions can change compressed bytes.

`build-info.json` records the full Git commit, source timestamp,
compiler/archive digest, compiler/linker/host libc versions, Go build
metadata, dependency input hashes, binary SHA-256 and ELF dynamic-library
requirements. Host-specific filesystem paths, credentials and build
environment variables are not included. This is unsigned provenance;
hashes detect accidental changes but do **not** prove authenticity.
The [supply-chain gate](supply-chain.md) signs only an exact accepted
main-branch candidate; verify its provenance independently before installation.

The [CycloneDX 1.6](https://cyclonedx.org/specification/overview/) SBOM
contains the shipped binaries, linked Go module metadata from
`go version -m`, Go standard runtime, Blood standard runtime and package
dependencies from the pinned `package.lock`. Go module checksums and Blood
lock digests are preserved as properties rather than mislabeled as hashes
of the binary. License texts/notices from the exact installed Blood archive,
Go toolchain and linked Go modules are included under `licenses/`.
The SBOM marks the inventory incomplete: source-lock dependencies can be
broader than statically linked Blood code, transitive library relationships
within Go modules are not reconstructed, host OS packages and libc, runtime
containerd/runc, CNI, CoreDNS, and user container images are **not bundled**.
Review their separate versions and security posture during deployment.
No vulnerability-free or full runtime supply-chain claim is made.

## Install the verified candidate

On the dedicated VM described in [systemd operations](systemd-operations.md),
obtain the archive, checksum, SBOM and build-info from the **same trusted
candidate artifact**. Verify the archive with the matching source's
`scripts/verify-release.py` before extraction. Verify the signed archive against the expected main-branch commit and workflow
using the [supply-chain instructions](supply-chain.md). Hashes in a compromised
download location alone cannot authenticate the artifact.

```sh
sha256sum --check --strict bloodk8s-*-linux-amd64.tar.gz.sha256
tar -xzf bloodk8s-*-linux-amd64.tar.gz
cd bloodk8s-*-linux-amd64
sha256sum --check --strict MANIFEST.sha256
```

The archive has ready-to-install native `bin/bloodk8s`, `bin/blood-cri`
and `bin/blood-tls`, runtime scripts, network configuration, systemd units,
operator documentation and monitoring examples. No compiler is needed to
run them, but compatible host libraries and the dedicated runtime tools are
required. The known build host's glibc version/ELF requirements are in
`build-info.json`; cross-distribution compatibility is not assumed.

Use the installation and release-directory procedure in
[systemd operations](systemd-operations.md), skipping source compilation
and using the verified archive's `bin/`, `scripts/`, `network/` and
`packaging/systemd/` files. Keep the extracted metadata and license notices
alongside the versioned installation for audit. Never copy a mutable
checkout into the production state directory. The runtime installation
step is a separate explicit action on the isolated Linux host.

The package does not start daemons, download runtime images or make network
changes as part of build/verification. See
[Reproducible Builds: SOURCE_DATE_EPOCH](https://reproducible-builds.org/specs/source-date-epoch/)
for the normalized source timestamp convention.


## Benchmark evidence closure

The exact tracked source archive contributes the flat, sanitized
`docs/benchmarks/*.md` and structured `*.json` evidence alongside the top-level
documentation. Only lowercase ASCII names (letters, digits, hyphens; bounded
length), regular files and normalized non-executable 0644 documentation members are
accepted. Evidence is independently bounded at 2 MiB per file and 16 MiB
aggregate, within the existing archive limits; untracked files, other extensions
and nested directories are not packaged. JSON is checked for duplicate keys,
nonfinite numbers and invalid syntax.

The package builder and independent verifier check relative benchmark
documentation links against exact included archive member paths, not the
checkout, network, or a guessed location. External URLs are not fetched.
Missing evidence still fails verification even when the outer checksum
and internal manifest have been recomputed. Evidence remains covered by
the normalized archive SHA-256 and internal file manifest. The focused
archive test uses controlled structural fixtures (never executed); the
current tracked support-link test and real candidate rebuild/verification
are separate release CI steps.

### Release workflow dependency references

All external actions in `release-candidate.yml` resolve to full commit SHAs,
not moving major tags. The package and systemd jobs use the revisions
observed in the successful [qualification run 53289289002](https://github.com/harchuk/bloodk8s/actions/runs/53289289002):
[checkout](https://github.com/actions/checkout/commit/11d5960a326750d5838078e36cf38b85af677262),
[setup-go](https://github.com/actions/setup-go/commit/40f1582b2485089dde7abd97c1529aa768e1baff),
[upload-artifact](https://github.com/actions/upload-artifact/commit/ea165f8d65b6e75b540449e92b4886f43607fa02)
and [download-artifact](https://github.com/actions/download-artifact/commit/d3f86a106a0bac45b974a628896c90dbdf5c8093).
Previously pinned scanner/attestation references are unchanged. Checkouts do
not persist credentials. The static release workflow regression rejects
mutable external action references and changes to the narrow signing
permission/dependency boundary; the actual release pipeline still tests the
exact package and runs the signing/verification job only on trusted public
canonical main. This is not a claim that every dependency, runner OS image,
package mirror or other project workflow is pinned or independently audited.
Reviewed upgrades must update pins and rerun the release qualification.
The exact pinned candidate [run 53290176115](https://github.com/harchuk/bloodk8s/actions/runs/53290176115)
passed package, supply-chain scanning, real standalone systemd runtime and
non-root HA isolation (four actual jobs); the canonical-main-only signing
job was skipped as intended on the candidate branch. See [bounded evidence](benchmarks/release-actions-pins-20270102.json).
The prior integrated main release run
[53289791102](https://github.com/harchuk/bloodk8s/actions/runs/53289791102)
passed all five jobs including its actual attestation and independent
verification before this pin hardening; do not conflate the two artifacts.

### Independent fresh-runner reproduction qualification gate

In addition to the original two same-runner builds, the separate trusted
fresh GitHub-hosted Linux runner rebuilds the exact same source commit and
pinned Blood/Go toolchain with no signing authority and without the setup-go
build cache. It checks archive and all three sidecars for exact bytes,
reports only expected member hashes and sizes, and fails on any difference
or extra/missing/symlinked artifact. It requires different salted machine
and boot fingerprints from the same source/run/attempt; the raw disposable
runner identities are never uploaded, and fingerprints are separate from
release bytes. A partial job retry with an earlier-attempt proof fails
closed: repeat the whole workflow. This proves a distinct hosted runner VM
under the recorded setup, not distinct physical hardware or reproducibility
on arbitrary OS/toolchain versions. The candidate remains unqualified until
actual execution on both runners; no mismatches are normalized away.
