# Held HA expiry work-family selection candidate

Source-only, not enabled. The actual `stale_observed` predicate in
`node_workloads` first needs an assigned nonlocal Pod, nonterminal
phase, and (Running phase or a real persisted sandbox proof).
Only then does it look up current actual observation/lease time.
HA work selection previously enabled observation expiry for every
Pod, including ordinary unassigned and assigned pre-CRI Pending
Pods without a sandbox proof. That executes an extra synchronous
authenticated full observation even when no expiry can occur.

Factor the *identical* time-independent eligibility predicate and
reuse it for work-family selection from the already fully validated
HA callback snapshot. Unknown/malformed Pod shape, phase, node
assignment, annotations or sandbox marker retains conservative
expiry work. Unknown resources still enable all families. A Pod
that can possibly have stale observation always takes the existing
fully observed time-dependent expiry loop, same actual UID/RV/global
CAS and lease proof. Workload, mesh, cron and endpoint families
unchanged; no cached plan, no omitted read on a real mutation,
no extra or concurrent writer. A skipped impossible family never
claims fresh runtime evidence: the actual initial snapshot was
already fully validated, and later controller families/read
requests continue using fresh observations. This is not a claim
to detect arbitrary privileged raw storage tamper between two
otherwise redundant reads.

The hypothesis targets real pre-CRI startup: previously measured
serial controller/worker queue windows failed 45s even when a
per-commit authority call was eliminated. Here reduce unnecessary
idle expiry-family reads when work cannot occur. No speed claim
until exact same-host baseline/candidate paired startup, both
storage formats, same baseline worker/CRI/TLS, unchanged 45s
and 5s deadline, exact actual owner and all original ACK/CIDR/
plan/session qualification checks. Preserve partial failures.

The pinned-native unit cases cover known pre-observation Pending,
unbound, local, terminal, genuinely eligible remotely observed
shape, malformed, unknown phase and unknown resource behavior.
The actual bound expiry gate reuses the existing privileged
`tests/e2e/worker-mesh-live.py` protected-health scenario:
a real rootful dedicated containerd/CNI worker, two real native
TLS API replicas and three real scoped mTLS etcd members,
explicit bound health=true/scheduling=false. Require a real
Running protected health sandbox, actual CRI identity and CNI
receipt as before; stop the actual worker and require the same
Pod UID with increased valid RV, Unknown phase, no Pod IP or
sandbox proof, and expired capability while genuine HA owner
remains stable. No synthetic observation, seed, forced claim
or relaxed worker/runtime deadline. If actual startup cannot
reach real CRI, this is an unqualified failed gate, not an
expiry pass.

The branch-only candidate workflow builds pinned exact tested
artifacts and executes the distinct records-v1 and snapshot-v2
actual rootful jobs. No local rootful tests or public deployment
are performed by these source changes.
