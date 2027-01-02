# Pod logs

The native Blood API reads current container logs through the dedicated CRI
adapter. It resolves the container from the Pod spec and the observed
container ID, retrieves the actual log path from CRI ContainerStatus and
restricts the file to the configured log root. No fabricated logs or
unbounded host file reads are used.

Supported requests:

```sh
kubectl logs POD
kubectl logs POD -c CONTAINER
kubectl logs POD --tail=20
kubectl logs POD --tail=20 --timestamps
kubectl logs POD --tail=0
```

Tail follows the Kubernetes v1.30 CRI-file convention: it counts final
newline-delimited physical CRI records, not reassembled application lines;
a P/F fragmented record may therefore start mid-line when tailing.
Timestamps are the observed CRI timestamps with nine fractional digits,
inserted at the start of each logical line, not each fragment. Stdout and
stderr are read in file order. The current file and formatted output are
bounded to 8 MiB. For a larger file, a positive tail can read a bounded
suffix; if the requested complete tail cannot fit, the request fails
rather than silently returning fewer records. Zero tail still requires
an existing observed container and readable log file.

Previous-container logs, follow/streaming, since-time/seconds, byte limits,
split streams, backend TLS bypass and log rotation are not implemented.
Requests for unsupported behavior or malformed/duplicate options fail
with HTTP 400. A missing runtime or container log is not represented as
a successful empty response.

References: Kubernetes v1.30 [CRI logging implementation](https://github.com/kubernetes/kubernetes/blob/v1.30.0/pkg/kubelet/kuberuntime/logs/logs.go)
and [tail semantics](https://github.com/kubernetes/kubernetes/blob/v1.30.0/pkg/util/tail/tail.go).
`tests/log-options-live.sh` verifies native query admission and OpenAPI;
`tests/e2e/log-options.sh` compares standard kubectl results against
actual CRI records on a dedicated rootful Linux runner.

## Authenticated remote worker logs

The explicitly enabled supervised worker (`BLOODK8S_REMOTE_LOGS=1`) can
serve the same non-streaming current-container options for an exactly
assigned running remote Pod. The public request requires `pods/log`
authorization independently of ordinary Pod reads. The server and worker
bind a bounded ephemeral single-use request to the current enrolled mTLS
identity, Pod UID, node UID/session epoch, container ID and attempt.
The worker rechecks the real CRI identity, exact local private log path,
guarded CNI and current lease before and after reading. Response text is
bounded to 64 KiB; no log payload is persisted to cluster state or emitted
in audit/diagnostic records. Unavailable or stale identity/proof returns
an error, never a successful empty substitute. A short retry may be
necessary while a live worker's lease or observation is being updated.

In the actual dedicated rootful Linux acceptance at commit
[`6d8729d`](https://github.com/harchuk/bloodk8s/commit/6d8729d1613ed4cb3dedcca22f67477c23f46b8d),
[CI job 164980300670](https://github.com/harchuk/bloodk8s/actions/runs/53273524672/job/164980300670),
standard kubectl full, tail=1, timestamped tail=1 and tail=0 responses
matched stable actual CRI-file records. The exact random process marker
was not in the desired spec. Full, timestamps and empty required no
retry; tail required one bounded retry (the run did not distinguish
explicit transient unavailability from a changing source file).
Unsupported previous was rejected. The actual runtime and Service
HTTP/DNS/cleanup and loss-quarantine checks passed in the same job.
See [recorded evidence](benchmarks/reverse-log-authorization-20270102.json).

This qualifies a controlled single Running remote container only.
It does not qualify terminal retained logs, previous-container or follow
streaming semantics, workload HA, high concurrency, or a latency SLA.
The independent TLS/RBAC/nonce/audit tests use explicitly synthetic log
reply bytes and are recorded separately from real CRI evidence.

## Retained final remote container attempt

The same bounded authenticated endpoint can address a still-existing
terminal remote Pod's exact final container attempt. Before cleanup the
worker must observe the actual exited CRI container. After cleanup it must
verify the server's immutable retained digest/length descriptor, the
root-private raw CRI snapshot, exact Pod/node/session/attempt identity and
actual CRI/CNI absence before and after reading. The API revalidates the
requester and current node proof before disclosing any response.

The API authorizes retained reads for a maximum of seven days after the
committed cleanup acknowledgement. The local worker also expires its
private raw snapshot seven days after its own completion mark and rechecks
its real clock and file under the retention lock after decoding. The deadline
is checked at worker and server response finalization; already-authorized
bytes can arrive later in network transit. A deleted
Pod, replaced/revoked worker session, expired or corrupt snapshot is not
readable. A bounded truncated suffix cannot satisfy a full-log request;
positive tail requires known physical CRI record alignment and enough
complete retained records. Both live and retained text reject malformed
UTF-8 rather than silently substitute characters. Previous/follow remain
unsupported.

The independent privileged `worker-terminal-retained-logs` job passed at
[`11489b5`](https://github.com/harchuk/bloodk8s/commit/11489b50745f3337b5e3b19d09ee996a667d054b),
[CI job 164988292292](https://github.com/harchuk/bloodk8s/actions/runs/53275959441/job/164988292292).
After actual Never container exit, CRI/CNI/IPAM cleanup and two-phase
retention confirmation, standard kubectl full/tail/timestamped tail/zero
tail matched the exact actual CRI snapshot with zero retries in all four
operations; previous was refused. The disposable fixture aged only the
known acknowledged local completion mark under the real retention lock.
Actual worker reads then refused without payload, the real helper pruned
the exact retained snapshot/mark, and the terminal Pod UID, status and
server log descriptor remained unchanged until its explicit deletion.
This exercises local expiry, not a seven-day wait or an actual server
deadline boundary. The earlier `3916b1d` run also passed the four actual
retained read options before a missing Python fixture import prevented
the expiry test. See [recorded evidence](benchmarks/remote-terminal-logs-20270102.json).

The accepted scope is a single controlled terminal workload, not automatic
finite-workload scheduling, previous/follow streaming, multi-worker
availability or a latency SLA.
