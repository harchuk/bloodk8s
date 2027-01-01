# Dedicated worker Service/DNS supervisor

This is a worker-side prerequisite, not public API activation or full
multi-node Kubernetes conformance. Native worker must obtain an authenticated
current Service plan from the control plane after exact mesh ACK and actual
CRI sandbox observation. The root-private atomic spool is
`/var/lib/bloodk8s/worker/service-plan.json`; no user or Pod may write it.

`scripts/worker-network-services.py watch` is a dedicated child of the
native worker runtime supervisor. The native authenticated refresh child passes the returned
plan on stdin to `worker-network-services.py apply`, which atomically writes
the private spool and waits only for the matching actual verification proof;
it never fabricates a receipt or starts a watchdog. Production paths are fixed; CLI requires
real dedicated worker marker, runtime-owner lock proof and owned runtime
socket, root-owned state and binary. The worker must retain its runtime
owner lock across child supervision, kill the child process group before
releasing ownership, and invoke `quarantine` before changing mesh identity,
on lease loss, restart or expiry. No legacy fixed subnet Service/NetworkPolicy
chains may coexist. The test-only fixture operates solely in a private netns
and is not a production CLI override.

The helper validates the exact current mesh receipt/generation/local
identity/digest and the short-lived authoritative Service snapshot, applies
narrow dedicated DNAT and verified endpoint bindings, and starts only its own
CoreDNS bound to the assigned local bridge gateway (`10.244.<slot>.1:53`).
Cluster zone only; no external forwarding is configured by this helper.
Dedicated DNS firewall rules allow only local Pod CIDR DNS at that gateway
during the lease, and the node-local readiness probe. No unrelated host
rules or process are changed. CoreDNS output is root-private. Routine same-gateway renewals reuse the owned DNS process. Actual
authoritative SOA serial after reload, not merely a running process, proves the exact
rendered zone was loaded before DNS access opens. PIDFD, actual process
start time, executable, argv and parent-death signal prevent stopping
unrelated processes and stale owned DNS.

`verify` returns canonical local proof only after exact current plan,
mesh receipt, Service receipt, worker lease, owned watchdog and CoreDNS,
kernel DNAT/DNS hooks, actual zone contents and authoritative response
have all been validated. Proof contains:
`applied, dnsReady, stateRevision, meshGeneration, meshReceiptDigest,
servicePlanDigest, local:{nodeUID,epoch,podCIDR}, clusterID, expiresAt,
dnsGateway, zoneSerial, podBindings`.
A real sandbox reservation (Pending, not Ready) may appear in podBindings
only with fresh authenticated actual sandbox/guard proof. Service endpoints
remain Ready-only. Workload create/start must wait for exact reserved
sandbox identity in this plan and actual local verifier, not a heartbeat.

The watchdog also uses an independent monotonic deadline and absolute
server expiry, rejects same/older state revision or replay after restart,
closes data paths and DNS on invalidation, stops only owned DNS, and leaves
an unapplied receipt. Kernel time rules independently block translated
Service traffic and Pod DNS after absolute expiry even if the supervisor
is killed; no privileged daemon claims readiness from a persisted receipt.
A fresh higher revision, current mesh ACK and new proof are needed for
recovery. The worker-side watchdog is separate from the mesh lease because
a sandbox observation can expire earlier than the node ACK.

Actual privileged mesh CI covers two private routed node/Pod namespaces,
real pinned CoreDNS, exact verified worker proof, live cross-node ClusterIP,
autonomous lease expiration, SIGKILL supervisor crash and kernel deadline,
stale spool refusal, fresh recovery and explicit owned quarantine. These
are actual dataplane/socket tests, not a full multi-node CRI/API cluster.

The native refresh process invokes `withdraw` on unavailable/expired plans. It atomically removes desired spool input under the same exclusive lock as `apply`, then requires a fresh nonce ACK from the live owned watcher after actual Service and DNS fencing. The watcher remains alive. A failed or missing ACK is a supervisor failure, not successful withdrawal. Routine plans keep the same owned CoreDNS PID only after exact new authoritative SOA verification.

API-only HA endpoint projection uses the same verified Pod identity and
current mesh authorization as Service plans. A fresh sandbox observation
can survive a continuous same-identity/generation/digest ACK renewal, but
missing/truncated durable predecessor history, a lease gap or revocation
resets the authorization floor. The protected health sandbox is a binding
only and never becomes a Service backend. Positive multi-VM acceptance
remains separately gated.

Exact semantic lease renewal ignores only `stateRevision` and `expiresAt` when comparing the previous applied transport. It retains the live DNS process and unchanged SOA serial only if the watchdog verifies the actual owned process, authoritative zone, and existing kernel DNS time fence. The adapter re-applies exact scoped NAT/time fences without deliberately interrupting unchanged DNS or translated traffic. Any semantic change, pending conntrack purge, missing proof or actual mismatch uses the full closed publication path.
