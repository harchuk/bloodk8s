# Actual kubectl client compatibility matrix

The project tests unmodified Linux amd64 clients from the official
[Kubernetes releases](https://kubernetes.io/releases/) and
[download service](https://dl.k8s.io/). As of 2027-01-01 the maintained
minors are 1.36, 1.37 and 1.38. The test pins their latest published
patches plus the historical 1.30.0 acceptance client. Exact release
SHA-256 values are committed in
[`checksums.txt`](https://github.com/harchuk/bloodk8s/blob/main/.github/actions/pinned-kubectl/checksums.txt).
The older 1.30 client is an interoperability baseline, not a
recommendation to run an end-of-life Kubernetes installation.

Each matrix job uses the exact native Blood and Go adapter binaries
from the main CI build, with an isolated state directory, private TLS
CA and administrator credential, and a deliberately missing CRI
socket. Stock kubectl uses normal content negotiation, with no
request rewrite, hidden flags or substitute client. The test covers
actual discovery, list, OpenAPI v3 explain, client-side manifest apply
and reapply, replica reconciliation and scale, Service exposure,
ConfigMap watch events, Job and CronJob resource management, and
delete/cascade. Pending workloads are expected because no runtime
is present. This does not claim Helm, runtime E2E, upstream version-skew
support or Kubernetes conformance.

## Observed result (2027-01-01)

The native combined build tested locally had SHA-256
`e6a7bb98c4c7b7942f82e41d8d64b31c74af6f1db0736986fbde8974a351ddd9`;
Go CRI and TLS adapters were the upgraded Go 1.26.12 builds
`58b1af9a64a5913fe9cbfff62d7ef7715546440440279023ff1b80e3919eb425`
and `bc77bb6ba78771af86ee5118bf101199660807d74ec92dd7733ac16ccbafc335`.

| Client | Client release commit | Checks passed | Blocked | Profile |
| --- | --- | ---: | ---: | --- |
| v1.30.0 | `7c48c2bd72b9bf5c44d21d7338cc7bea77d0ad2a` | 19/19 | 0 | Tested profile passed |
| v1.36.8 | `1abd67dc4ffb0df7ceec088d2235ed34f0e2f398` | 14/19 | 5 | Partial |
| v1.37.4 | `f1f5c455cad34a306c94bf844cc68f5feb1ee861` | 14/19 | 5 | Partial |
| v1.38.0 | `bc998a1c03da86cbfa27d4904077a94ac827033f` | 14/19 | 5 | Partial |

All three maintained clients can use JSON manifests via normal
`kubectl apply -f`, `get`, `explain`, `scale`, `expose`, `watch` and
`delete` in this measured subset. Their typed imperative creations
(`kubectl create namespace/configmap/deployment/job/cronjob`) returned
the native JSON transport's 415 UnsupportedMediaType error. These
are **blocked commands**, not passes. Use a JSON/YAML manifest until
the protobuf request transport is implemented. Server-side apply
was explicitly rejected for all tested versions, consistent with
the documented API contract.

## Reproduce and interpret CI

```sh
python3 tests/kubectl-matrix.py --output-dir build/kubectl-matrix \
  --client v1.38.0=/path/to/checksum-verified/kubectl
# Strict full command profile: nonzero even for a known protobuf gap.
python3 tests/kubectl-matrix.py --output-dir build/kubectl-matrix-strict \
  --client v1.38.0=/path/to/checksum-verified/kubectl --require-full
```

Reports preserve each failed command, client, exact binary digest,
error message and compatibility profile. The ordinary CI lane accepts
only these five explicitly known transport gaps for maintained clients,
and verifies the rejected operations did not create an object. It fails
on any unexpected error or missing expected behavior. Its report says
`partial-known-gaps`, not "full compatibility". The strict production
gate uses `--require-full` and fails until every tested command
succeeds (apart from deliberately unsupported SSA rejection).

The native server reports its semantic API target as
`v1.30.0-bloodk8s`; the upstream Kubernetes version-skew guarantee
does not apply to this independent implementation. These measured
results, not a broad upstream compatibility assertion, define the profile.
