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
ConfigMap watch events, bounded ConfigMap and Service server-side apply (create,
no-op, conflict, force; atomic Service selector and immutable VIP), explicit
unsupported Job Apply refusal without creation, Job and CronJob resource management, and
delete/cascade. Pending workloads are expected because no runtime
is present. This does not claim Helm, runtime E2E, upstream version-skew
support or Kubernetes conformance.

## Historical JSON-only baseline (2027-01-01)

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
the native JSON transport's 415 UnsupportedMediaType error. These were **blocked commands**, not passes. Server-side apply
was explicitly rejected for all tested versions, consistent with
the documented API contract.

## Measured protobuf request transport (2027-01-01)

Using the **same** native Blood binary above and the new
[bounded protobuf transport](protobuf-transport.md), the official
stock clients passed every strict tested check (exit 0):

| Client | Checks passed | Blocked | Profile |
| --- | ---: | ---: | --- |
| v1.30.0 | 20/20 | 0 | Tested profile passed |
| v1.36.8 | 20/20 | 0 | Tested profile passed |
| v1.37.4 | 20/20 | 0 | Tested profile passed |
| v1.38.0 | 20/20 | 0 | Tested profile passed |

All five previously blocked typed imperative create commands succeed.
Each client also tested real request security: valid protobuf without
authorization returns HTTP 401; unknown nested wire fields return 400;
known Kubernetes ConfigMap BinaryData unsupported by native Blood
admission is preserved and rejected with 422. No rejected request
created an object. Other prior tested functions continue to work.

The rebuilt Go adapters' exact SHA-256 values were
`17d4d672faec33a23316e0da250869a4010069b19e877e498e76a06fb9cb2d90`
(CRI) and
`491ab1c9ce225ff287580575c5e5dfa2e8c8c5a35792f9d60040c48fe151829c`
(TLS). Both actual binaries and source fixture
`5b89ff3dc1b4112b9956d8624b304115efeaad7a` passed govulncheck
v1.11.0 (exit 0, live DB last modified 2026-12-16 21:59:06 UTC).
Official serializer round trips for all ten registered GVKs, malformed
wire and size limits, authentication forwarding, Go adapter tests, vet
and exact official descriptor regeneration passed. This is a tested
API-only profile, not full Kubernetes compatibility or runtime conformance.

## Strict Service Apply profile (2027-01-02)

The exact published [`351c118`](https://github.com/harchuk/bloodk8s/commit/351c118fba83f86fe2842441b2cf8044dede4844) native API build passed every strict check in all four pinned, unmodified clients ([CI run 53277334153](https://github.com/harchuk/bloodk8s/actions/runs/53277334153)).

| Client | Checks passed | Blocked | Actual job |
| --- | ---: | ---: | --- |
| v1.30.0 | 22/22 | 0 | [164992709397](https://github.com/harchuk/bloodk8s/actions/runs/53277334153/job/164992709397) |
| v1.36.8 | 22/22 | 0 | [164992709437](https://github.com/harchuk/bloodk8s/actions/runs/53277334153/job/164992709437) |
| v1.37.4 | 22/22 | 0 | [164992709492](https://github.com/harchuk/bloodk8s/actions/runs/53277334153/job/164992709492) |
| v1.38.0 | 22/22 | 0 | [164992709659](https://github.com/harchuk/bloodk8s/actions/runs/53277334153/job/164992709659) |

Each actual client verified Service SSA creation, an identical no-op, atomic
selector conflict and force with exact immutable UID/ClusterIP and associative
TCP/UDP port ownership. Unsupported Job Apply was refused without creating a
Job. The prior `5f00e3a` matrix had correctly exposed a stale test expectation
that Service Apply should be refused; the exact revised test now asserts the
implemented supported behavior and retains a real unsupported-resource
negative case. No native API change was needed for that correction.

These remain API-only compatibility tests, with runtime deliberately absent.
They do not qualify actual Service packet forwarding, whole upstream
version-skew compatibility, general server-side apply, Helm release storage
or other untested Kubernetes behavior. See [recorded evidence](benchmarks/kubectl-service-ssa-20270102.json).

## Reproduce and interpret CI

```sh
python3 tests/kubectl-matrix.py --output-dir build/kubectl-matrix \
  --client v1.38.0=/path/to/checksum-verified/kubectl
# Strict full command profile: nonzero even for a known protobuf gap.
python3 tests/kubectl-matrix.py --output-dir build/kubectl-matrix-strict \
  --client v1.38.0=/path/to/checksum-verified/kubectl --require-full
```

Reports preserve each failed command, client, exact binary digest,
error message and compatibility profile. The ordinary CI lane now uses `--require-full`. It fails on
any incompatible tested action, including a regression to the old
five protobuf-gap errors, and also checks the native wire rejection
cases. The optional non-strict mode exists to compare historical
JSON-only builds: it allows only those exact explicitly rejected
known gaps after verifying no object was created, and its report says
`partial-known-gaps`, not full compatibility. This lane is not
a substitute for privileged runtime acceptance.

The native server reports its semantic API target as
`v1.30.0-bloodk8s`; the upstream Kubernetes version-skew guarantee
does not apply to this independent implementation. These measured
results, not a broad upstream compatibility assertion, define the profile.
