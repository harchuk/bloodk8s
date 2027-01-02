# Owned host veth MAC pin — actual acceptance

[Sanitized actual job evidence](cni-host-mac-pin-20270102.json).

Actual scheduler job 165010116972 on `b9ded11` had intermittent
`host-mac-mismatch` alone in the fixed reciprocal diagnostic. It did not
identify the writer of the changed MAC. The proposed asynchronous host udev
persistent-MAC policy is plausible, not proven. Candidate
`bde4334125af0d6cdca46d6edf435a531150173a` preserves the original CNI result
MAC and exact security predicates; it only pins the original host endpoint
during ADD after verified reciprocal indices, bridge, actual Pod MAC/IP,
and a pinned namespace FD, with kernel ACK and NET_ADDR_SET. It does not
adopt or ignore drift, repair CHECK, modify host-wide .link configuration,
or weaken the immutable source filter.

## Real actual accepted cases

- [Rootful real CNI transport](https://github.com/harchuk/bloodk8s/actions/runs/53285072679/job/165016458106):
  pure 11/11, both legacy and dynamic real bridge ADD with deliberate
  owned host-only MAC drift, original MAC restoration, exact NET_ADDR_SET,
  real upstream bridge CHECK. Swapped peer with matching other MAC,
  malformed/multicast input, wrong Pod MAC, and later CHECK/receipt drift
  were refused. Actual IPv4/MAC/ARP/IPv6 source filters retained through
  guard DEL, then real bridge/IPAM cleanup. Dynamic restrictive FORWARD
  and actual timed kernel gate SIGKILL expiry/recovery/withdrawal passed.
- [Real scheduler rerun](https://github.com/harchuk/bloodk8s/actions/runs/53285078584/job/165017346690):
  protected actual health workload, standard kubectl Deployment placement,
  real containerd/CNI/Service DNS/HTTP and exact cleanup; Never and
  overcapacity refused. Actual mTLS worker mesh ACK renewal and control-plane
  loss quarantine passed. No host-mac-mismatch or RunPodSandbox failure
  lines found in its actual logs.
- [Worker health](https://github.com/harchuk/bloodk8s/actions/runs/53285078584/job/165017346618),
  [assigned worker](https://github.com/harchuk/bloodk8s/actions/runs/53285078584/job/165017346698),
  [dynamic worker network](https://github.com/harchuk/bloodk8s/actions/runs/53285078584/job/165017346736),
  and [guarded ingress/egress](https://github.com/harchuk/bloodk8s/actions/runs/53285078584/job/165017346435)
  actual independent jobs passed on the same commit.

## Separate primary CI red gate

[worker-terminal-retained-logs](https://github.com/harchuk/bloodk8s/actions/runs/53285078584/job/165017346808)
failed the distinct assertion `actual durable local terminal confirmation
unavailable`. Its actual containerd logs show RunPodSandbox success,
StartContainer success, RemoveContainer success, StopPodSandbox success and
RemovePodSandbox task-service cleanup success before the terminal local
confirmation assertion. No host-mac-mismatch or RunPodSandbox failure
matched those logs. This does not qualify retained logs or the entire primary
workflow. Its separate convergence repair/acceptance remains outstanding.

This validates the exact rootful repair and this actual scheduler rerun; it
does not prove that udev was the original competing writer or guarantee no
recurrence. Continue monitoring fixed MAC/identity diagnostic predicates.
The one actual worker scheduler fixture is not production-ready multi-VM HA
acceptance.
