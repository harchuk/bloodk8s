# Fresh guarded runtime activation

On a dedicated **fresh** Linux amd64 runtime, the explicit
`BLOODK8S_GUARDED_RUNTIME=1` setup path creates a persistent, root-owned
activation marker. It refuses an existing dedicated containerd socket or
non-empty containerd root/state instead of silently mixing guarded and
unguarded sandboxes. Once the marker exists, later setup and launcher commands
verify it and do not downgrade. The setup installs the verified CNI-chain
mechanism and receipt directory; it writes a fully closed binding/filter
snapshot before starting containerd. The normal launcher supplies the exact
root-owned CNI guard verifier and receipt directory to the native gate.

Transport acceptance for the independent guard and conntrack replacement
mechanisms passed privileged GitHub Actions at 5e01176
([CNI guard](https://github.com/harchuk/bloodk8s/actions/runs/53132639161),
[conntrack/ingress](https://github.com/harchuk/bloodk8s/actions/runs/53132639115)).
This does not establish complete runtime admission: run
`tests/e2e/guarded-runtime.sh` on a disposable fresh guarded runtime with the
real built native binary. It starts actual CRI HTTP server/client, checks
receipt integrity, real Pod-IP/ClusterIP/DNS HTTP, removes a live sandbox
receipt and observes HTTP 503 readiness plus a newly allocated sandbox with
no container; restoring it must permit actual start. It then injects a
real adapter refusal by disabling the dedicated bridge netfilter flag,
verifies readiness 503 and no new workload start, restores the flag, and
requires actual networking recovery.

Do not enable NetworkPolicy discovery until this runtime acceptance and
API-level policy lifecycle tests pass. Existing legacy clusters require an
explicit workload migration procedure rather than this fresh-runtime path.
