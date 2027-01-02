# Health-only generic workload flag: qualification held

The exact [beeb920 candidate run](https://github.com/harchuk/bloodk8s/actions/runs/53294492182)
built and passed the full pinned baseline/candidate test suites. The product
candidate omitted only the generic HA workload controller family for an exact
protected Node-owned health Pod matching the current Node; other workload
families and expiry are unchanged. It was not activated.

The four actual disposable bound encrypted three-member etcd/rootful worker
cases all failed qualification. The fixture had the same existing actual
kernel ACK renewal prerequisite and request deadlines in both variants.
Records baseline reached a successful first ACK, then the second ACK timed
out; records candidate reached a successful first ACK, then the next mesh
plan timed out. Snapshot candidate reached a successful first ACK, then
heartbeat and recovery timed out. Snapshot baseline reached the genuine
health-only sample but failed post-window exact GET/UID/alive verification;
the composite assertion did not identify which component failed. It emitted
no valid measurement. None reached the ordinary Deployment/ReplicaSet/Pod
regression, so no candidate efficacy or runtime availability qualification
can be inferred.

[Sanitized exact result](ha-health-only-workload-hold-20270102.json) preserves
the source/fixture hashes, job IDs, tested artifact archive digests and
available numeric worker stage lines from the actual failed jobs. Hosted
runners were individually isolated, not a verified identical-host latency
comparison. The broad worker/etcd reactor bottleneck remains; keep this
optimization held rather than retrying with weaker prerequisites or
widened timeouts.
