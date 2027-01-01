# IP reuse and conntrack admission

A correctly selected Pod IP is not sufficient to allow a new sandbox to start.
For example, an established UDP conntrack tuple can outlive a deleted Pod.
When IPAM reuses its IPv4 address, an unconditional ESTABLISHED/RELATED allow
could let that old flow bypass ingress selection for the new identity.

The native lifecycle planner now publishes an exact `podBindings` list
`{uid, sandboxID, ip}` together with `knownPodIPs` and the explicit ingress
tuples. The mechanism requires a one-to-one match between admitted IPs and
observed sandbox bindings. An older snapshot cannot silently disable identity
fencing.

When changing the binding snapshot, the adapter:

1. Compares the previously applied and desired concrete owner identities.
2. Installs an intermediate quarantine permitting only unchanged identities
   before any ESTABLISHED/RELATED allow, including host INPUT/OUTPUT.
3. Deletes IPv4 conntrack entries involving every newly allocated, released,
   or changed owner address, checking original source/destination and reply
   source/destination (Service DNAT often identifies the backend only in the
   reply tuple).
4. Queries all four tuple directions and aborts if any matching flow remains.
   Failure retains the staged quarantine and does not publish a successful
   snapshot. Continuous probing during transition may delay admission rather
   than allow an unverified address.
5. Applies the complete final filter/NAT and records the snapshot only after
   successful network/DNS publication.

The transport E2E uses real UDP packets and conntrack entries for direct
Pod-IP and ClusterIP DNAT paths, then changes the explicit sandbox identity
while retaining its IPv4 address. The old tuple must be absent before the
new identity is admitted; a repeated request from the same source port must
obey the new deny policy. This tests transport behavior, not actual Pod
deletion/re-creation through containerd.

Remaining integration preconditions: install conntrack tooling on the
dedicated runtime; never replay a prior binding snapshot as a startup
authorization (begin with quarantine and freshly inspect all sandboxes);
verify active CNI guard for every admitted sandbox; integrate the native
begin/complete gate before real CRI workload startup; prove readiness fails
on unsuccessful publication. Run actual containerd/CNI Kubernetes API E2E
including address reuse before exposing NetworkPolicy.
