# Batch Jobs

```sh
kubectl create job hello --image=busybox:1.36.1 -- sh -c 'echo hello'
kubectl get jobs
kubectl get pods -l job-name=hello
kubectl logs job/hello
kubectl delete job hello
```

The native `batch/v1` Job controller implements finite, non-indexed Jobs. Use
`spec.completions` from 1 to 128 (default 1), `spec.parallelism` from 0 to 16
(default 1), and `spec.backoffLimit` from 0 to 32 (default 6). The Pod template
must explicitly choose `Never` or `OnFailure`. Job names currently use DNS
labels of at most 63 characters. The controller generates the standard
Job name and controller UID labels/selector and creates UID-owned Pods.

Jobs participate in ordinary API discovery, CRUD/list/watch, durable storage,
OpenAPI v2/v3, and explicit namespaced RBAC. Job deletion uses background
cascading cleanup of its Pods and actual CRI resources. Manual Pod deletion
replaces an uncompleted active Pod when required. The Job template, completion
count, controller labels/selector, completion mode and retry limit are immutable.
JSON merge patch can change parallelism; 0 pauses by removing active Pods
without counting them as successfully completed. Resume by changing parallelism.

A successful or failed Pod is counted only after the kubelet has observed
all its named containers actually terminate and recorded exit codes and
container identities. The controller retains terminal Pods for logs and
inspection; current runtime resources for terminal Pods are retained too, so
delete finished Jobs to reclaim their sandbox/IP allocations. A private durable, UID-keyed accounting record ensures deleting
a counted Pod cannot erase its completion or cause duplicate execution.
It is persisted before the API deletes a terminal Pod, and cleaned after
Job deletion. It uses the same snapshot/etcd commit discipline as API objects.

A Job completes once its observed successful count reaches the completion
target. Failed terminal Pods consume the retry budget, and `OnFailure` also
uses observed active container restart counts to end endlessly failing Jobs.
A Job stopped by the latter may have zero observed Failed Pods: canceled
active Pods are not falsely recorded as failed terminal observations.
Both terminal decisions survive process restart. Failure retries are bounded
by count and the reconciliation loop; the full upstream Job exponential
retry timing policy is not yet implemented.

Unsupported features: Indexed mode, suspended Jobs, TTL after finish,
activeDeadlineSeconds, custom pod failure/success policies, manual selectors,
CronJobs, per-index backoff, Job status subresource writes and external
controller implementations. Unsupported fields fail admission. This remains
an at-least-once workload controller, not an exactly-once task executor: an
unobserved successful container or manually deleted running Pod can rerun.
See [upstream Job semantics](https://kubernetes.io/docs/concepts/workloads/controllers/job/).
