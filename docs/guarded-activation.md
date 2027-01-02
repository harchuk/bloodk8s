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

### Image-unpack durability profile (fresh guarded local runtime)

On a brand-new guarded local runtime using the qualified containerd v2.4.2
split CRI image configuration, startup binds a durable root-private
`image-unpack-syncfs-v1` marker before any image pull and generates
`image_pull_with_sync_fs = true` under the dedicated CRI images plugin.
The pinned containerd implementation switches to local image pull and
requests filesystem sync when unpacking. This is an image-unpack durability
tradeoff; pull throughput and write latency are not yet qualified. The
profile is scoped to the dedicated local guarded runtime, not a default
containerd service or remote worker configuration.

Previously generated dedicated configs or image stores are **not**
automatically opted in or repaired. An unmarked manually enabled setting
or pre-existing runtime state with a missing config is refused for explicit
operator verification. A marked profile fails closed if the selected
containerd no longer supports the qualified profile or guarded mode is not
active. Keep the marker and dedicated state together; do not delete or
modify image/snapshot metadata to work around an unclean shutdown. The
qualified fresh-image-only diagnostic is not a recovery procedure for an
already-corrupted image cache. A migration to a newly provisioned dedicated
runtime requires a separately validated workload/data backup and restore
plan. See [validation](validation.md) for exact KVM measurements; full
application/host recovery remains a distinct acceptance gate.
