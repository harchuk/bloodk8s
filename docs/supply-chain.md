# Release supply-chain verification

## Go vulnerability gate

The [official govulncheck](https://go.dev/doc/security/vuln/) command is
installed with an exact module version (`golang.org/x/vuln@v1.11.0`), using
the official Go module proxy/checksum database. It scans the source of both
Go transport adapters (Linux amd64 with CGO enabled) and, for a release
candidate, the actual verified `blood-cri` and `blood-tls` bytes without
executing them. The scanner uses the [live Go vulnerability database](https://vuln.go.dev), not a pinned or empty advisory snapshot.

On a clean checkout with the package-pinned Go toolchain:

```sh
python3 scripts/scan-go-deps.py --output-dir build/go-audit
# Scan the exact verified release candidate, including the binary bytes:
python3 scripts/scan-go-deps.py --output-dir build/go-candidate-audit \
  --candidate build/releases/bloodk8s-*-linux-amd64.tar.gz
```

Reports include the scanner identity, database version/freshness printed by
the tool, source revision, Go version, per-scan exit code, and candidate
and binary digests when applicable. The scan runs in the human-readable
format, which exits nonzero on findings. JSON/SARIF alone is not a gate
because govulncheck can return success despite findings in those formats.
The wrapper fails closed on installation, timeout, database or scan
errors; the uploaded logs retain the actual results rather than a
synthetic "clean" report. A weekly source-only audit detects advisories
published between release-candidate builds. An unavailable database is
not a clean scan.

Source mode can identify vulnerable function call paths; binary mode can
find linked vulnerable symbols that are unreachable in actual operation.
Neither mode proves exploitability or absence of all vulnerabilities.
Do not suppress findings merely because CRI is local; patch, verify, and
document the paths that remain.

### Baseline evidence

On 2027-01-01, using official govulncheck v1.1.4 and database modified
2026-12-16 21:59:06 UTC, the existing Go 1.24.12 binaries reported:

| Binary | SHA-256 | Linked-symbol findings | Result |
| --- | --- | ---: | --- |
| blood-cri | `4c822551b744bbc581fe06b3dd72782b659265068a37f72dce0cf0bc022502f9` | 32 | exit 3 |
| blood-tls | `4d29524fd2b009f1cb8857e162bda2b0adb66c86eda284c0b803e29cf3e8ef10` | 30 | exit 3 |

Source reachability analysis was interrupted by memory pressure (exit 137)
and did not establish a clean result. The older binaries included standard
library HTTP/TLS findings, [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051)
(x/net; fixed in 0.64.0), and [GO-2026-6348](https://pkg.go.dev/vuln/GO-2026-6348)
(gRPC; fixed in 1.83.1). Go 1.24 is outside the supported security branches.
These findings motivated the upgrade to supported Go 1.26.12, gRPC 1.83.2,
x/net 0.64.0 and compatible transitive dependencies. Acceptance requires
scanning rebuilt candidate binaries, not inferring security from version
numbers alone.

After upgrading, official govulncheck v1.11.0 reported **no known
vulnerabilities** (exit 0) in the committed isolated source fixture
`c50de87d0c1ee5b11de465234bc117be674f11f8` and both locally rebuilt
Linux amd64 binaries, against the same live database revision
2026-12-16 21:59:06 UTC:

| Binary | Rebuilt local SHA-256 | Result |
| --- | --- | --- |
| blood-cri | `58b1af9a64a5913fe9cbfff62d7ef7715546440440279023ff1b80e3919eb425` | exit 0 |
| blood-tls | `bc77bb6ba78771af86ee5118bf101199660807d74ec92dd7733ac16ccbafc335` | exit 0 |

The Go 1.26.12 adapter build, dependency checksum verification, go vet and
18 tests passed. The actual Unix-socket transport test was skipped because
the restricted local environment denied socket creation. The source scan
wrapper itself completed successfully with its pinned scanner checksum
recorded in the report. This is local remediation evidence, not the
release-candidate scan or privileged runtime acceptance: those checks must
pass for the exact CI-built archive before signing.

## Signed candidate provenance

Only the canonical public repository's main-branch push/manual runs sign
the untagged archive. The OIDC job has no source checkout and obtains only
the same workflow's named artifact after deterministic build, vulnerability
gate, and packaged systemd acceptance. The action is pinned to an official
commit; repository-scoped write permission and OIDC are granted only to
that job. It uses the public Sigstore instance without a stored signing key.
PRs, forks, other refs and self-hosted runners are not signing environments.
This does not create a release, tag, registry upload or claim SLSA level 3.

Users can independently verify the downloaded archive using a current
[GitHub CLI](https://cli.github.com/manual/gh_attestation_verify). Obtain
the full expected commit from the reviewed main revision/workflow run,
not solely from metadata packaged with the archive:

```sh
commit='<full-reviewed-main-commit>'
archive="bloodk8s-$(printf '%s' "$commit" | cut -c1-12)-linux-amd64.tar.gz"
gh attestation verify "$archive" --repo harchuk/bloodk8s \
  --signer-workflow harchuk/bloodk8s/.github/workflows/release-candidate.yml \
  --source-ref refs/heads/main --source-digest "$commit" --deny-self-hosted-runners
```

Trust the cryptographic verification of the archive bytes, expected
repository/ref/commit/workflow and runner identity, not just the unsigned
build-info JSON or downloaded checksum. If the signature is missing,
verification fails, or the expected source differs, do not install it as
an accepted candidate. An attestation records an identity and source
provenance, not correctness or blanket security. See [GitHub's artifact
attestation documentation](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).

## Remaining inventory boundaries

The CycloneDX release inventory includes linked Go modules and pinned Blood
lock entries, compiler/runtime provenance, and listed ELF requirements.
Govulncheck does **not** scan native Blood code/stdlib, C/C++ linked libraries,
Python scripts, host libc/kernel packages, containerd/runc, CNI, CoreDNS,
etcd or deployed OCI images. Maintain an independent host/runtime package
inventory using the distribution security advisories, pinned upstream
release checksums and per-image scans. Blood currently has no established
Go-style advisory/reachability database; review upstream security notices
and lock changes separately. No complete vulnerability-free or production
certification claim follows from these checks.
