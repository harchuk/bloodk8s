# Server dry-run

The bounded Kubernetes `dryRun=All` write preview is available for text
ConfigMap, Deployment and Service on local plaintext/encrypted snapshot
storage and both remote etcd storage formats. A preview executes the same native request authentication, admission,
defaulting, immutable/stale-resourceVersion checks, field-manager ownership,
Secret consumer authorization and Service allocation logic as an actual
write. It returns the projected object and ordinary create/update status,
without committing the resource, journal event or storage marker.

Use real kubectl:

```sh
kubectl create deployment example --image=nginx --replicas=0 --dry-run=server -o yaml
kubectl apply --server-side --dry-run=server --field-manager=gitops -f supported.yaml
kubectl diff --server-side --field-manager=gitops -f supported.yaml
```

The supported write methods are collection POST, item PUT and the existing
supported JSON merge, strategic merge and server-side Apply PATCH media for
these three kinds only. The same object constraints and ownership conflicts
apply; a forced preview shows prospective ownership transfer without
performing it. Apply on absence still requires both patch and create grants.
Existing Secret-consuming Deployment writes retain all current authorization
checks; a preview does not resolve Secret values or permit a consumer that the
actual write would reject.

The preview is calculated from one authoritative snapshot and checked
again against its exact logical revision and prior object UID/RV. It
re-authenticates the original credential before producing a response. The
store constructs the same prospective resource/event in memory, including
generated metadata, and returns before the durable commit. The response is
`Cache-Control: no-store`. Normal metadata-only mutation attempt auditing is
retained; this is not a claim of no audit-file activity.

For remote etcd snapshot-v2 and records-v1, preview computes the same actual
serialized/encrypted capacity plan in memory, then discards the prospective
writes. A bounded linearizable read-only transaction retains the ordinary
write plan's exact physical modification revision, object/journal compares
where applicable, current writer epoch and lease, and control-plane/auth
policy constraints. Its success branch reads only the exact physical snapshot
key (keys-only) or records-v1 logical revision key. The logical resourceVersion
is not an etcd physical revision. No lease renewal or pending write is issued
by preview itself; ordinary independent controller/HA lease activity can
continue. An unavailable authority or a changed observed revision returns an
error rather than a speculative success. HA standby refuses writes/previews.

**Generated data is tentative.** The displayed new UID/resourceVersion,
creation timestamp and Service ClusterIP are not reservations, durable
resource identities or valid evidence that the object exists. A later real
request recomputes them from then-current state, and may conflict. A
projected Service IP can be consumed by a different real Service, or the
available pool can change. A successful preview says nothing about a future
disk/IO availability failure. No controller, watch event, child workload,
network rule, DNS update or actual allocation is triggered by a preview.

Exact repeated, empty or other dryRun values are rejected, not interpreted
as ordinary writes. DELETE, Scale, Secret writes, Pod and other workload
kinds and internal control routes do not support server dry-run. Remote
capacity or authority failure is explicit; neither a successful preview nor
a failed one commits the prospective resource state. There is no
arbitrary Kubernetes admission webhook or dry-run conformance claim.

See the official [Kubernetes dry-run contract](https://kubernetes.io/docs/reference/using-api/api-concepts/#dry-run).

## Qualification

The exact [candidate CI 53291361748](https://github.com/harchuk/bloodk8s/actions/runs/53291361748) at 621791d passed all five jobs:
254 native tests, both stock kubectl clients v1.30.0/v1.38.0 in actual local plaintext
and encrypted mode, full API/DeleteOptions/Secret consumer regression, and real
remote etcd snapshot-v2/records-v1 explicit no-write refusal. The fixture compares
complete snapshot bytes, including encrypted state, across previews and demonstrates
the later real Service can consume a tentative VIP. See [exact evidence](benchmarks/local-dry-run-20270102.json).
This was the historical local-only qualification, not evidence of current
remote support. Reproduce local tests with `bash tests/dry-run-focused.sh`.
Exact [remote candidate CI 53295091293](https://github.com/harchuk/bloodk8s/actions/runs/53295091293)
at `8bd17bb` passed all eight jobs (255 native tests and seven actual
environment gates). See [sanitized evidence](benchmarks/remote-dry-run-20270102.json).
The initial combined canonical main run at `8740ea0` passed 6/8; both
snapshot standalone jobs failed strict comparisons after actual Service
creation. Its logs did not identify the cause. The fixture now waits for
actual Service UID-owned Endpoint/EndpointSlice convergence and subsequent
deletion cleanup, keeps the exact byte/mod and prospective-vs-real assertions,
and emits sanitized event identity/revision context on failure. Exact main
product source `aa2e7f2` plus that fixture-only change passed all eight jobs
in [candidate CI 53297274071](https://github.com/harchuk/bloodk8s/actions/runs/53297274071)
at `b4b4530a`. See [combined convergence evidence](benchmarks/remote-dry-run-convergence-20270102.json);
the original failure cause remains unconfirmed.

Reproduce remote qualification using the dedicated `remote-dry-run.yml` workflow:
real three-member etcd (both storage formats, plaintext/encrypted), exact
capacity rejection and unchanged durable bytes/physical revisions, stock
kubectl preview/diff, and bound encrypted HA active/standby with real
writer-lease revocation during the exact final proof. This covers API
preview only, not rootful runtime or general HA/Kubernetes conformance.
