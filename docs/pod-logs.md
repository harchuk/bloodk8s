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
