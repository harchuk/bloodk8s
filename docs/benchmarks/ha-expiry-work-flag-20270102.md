# Held bound HA expiry work-flag candidate

**HOLD, not enabled.** Candidate
`9025091abd05cdafbbbe119fedc617db66221995` on
`2f3a5bd3b5ee5d81c8fbc9ca39071f6a993be3d8`;
source diff SHA-256
`27f05e4cea13358bbd7341f59009c935f46615463ae155582f016b5151a8e941`.
The candidate reuses the exact static expiry eligibility predicate
in HA work-family selection, only skipping provably impossible
pre-observation Pending/unbound/local/terminal Pods from an
already fully validated snapshot. Unknown shapes retain
expiry work; actual eligible stale-observation evaluation,
clock, reads, CAS and runtime paths unchanged.

[Exact CI run 53290332535](https://github.com/harchuk/bloodk8s/actions/runs/53290332535)
build job 165033070285: pinned full build/test success,
253/253 native tests. Both dedicated rootful bound-health
expiry jobs failed before an actual Running protected CRI
health sandbox or the explicit worker-stop expiry assertion.
The earlier run failed a test-only clone/ownership compile
and was corrected without changing the predicate.

[Sanitized exact diagnostic excerpts](ha-expiry-work-flag-20270102.json)
retain reported stage measurements (not complete request traces):
- records-v1 job 165035946621: actual mesh ACK HTTP200 in
  1926 ms, server lease26s and actual host receipt confirmation;
  later real heartbeat4339 ms HTTP200, mesh-plan2661 ms HTTP200,
  assignment rows1 selected0, runtime spec unavailable,
  Service plan503, second mesh ACK5057 ms HTTP0, worker exited1.
- snapshot-v2 job 165035946629: actual mesh ACK renewal4867 ms
  HTTP200, server lease21s; assignment rows1 selected0,
  reserve exact workload unavailable, Service plan503/HTTP0;
  heartbeat5062 ms HTTP0 and actual local lease-expiry
  quarantine.

Neither observed eligible Pod expiry, genuine workload
activation or HA runtime qualification. These are not an
apples-to-apples matched latency comparison with main, nor a
reason to widen deadlines or retry unchanged. Keep held.
The remaining bottleneck is authorized runtime opportunities
under serial control-plane processing, not the static expiry
flag alone.
