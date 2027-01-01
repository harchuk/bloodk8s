# Authenticated native worker heartbeat

The separate `bloodk8s-worker` binary implements the node identity/session
protocol in Blood. It performs real Linux `/proc/cpuinfo`, `/proc/meminfo`,
and dedicated containerd CRI Status observations. The narrow Python TLS
adapter uses the standard-library pinned CA/client certificate transport;
there is no bearer token, proxy use, arbitrary request URL or redirect
following. The private key never enters Blood process arguments or heartbeat
payloads.

This worker **does not run workloads or make Nodes scheduling-ready yet**.
CRI NetworkReady is an actual report from containerd, not proof of inter-node
routing, Pod isolation, assigned Pod CIDR, Service connectivity or a complete
remote runtime. The configured Pod-count ceiling is a reported limit, not an
allocated CNI IP pool. The authenticated control plane keeps these observations
separate from Kubernetes Node readiness. A genuine assigned executable spec,
node-specific runtime owner, per-node CNI/mesh proof, status/report fencing
and runtime lifecycle acceptance remain required before enabling remote
placement.

## Setup

Complete the dedicated node certificate enrollment described in
[node identity](node-identity.md). The node client key must be owned by the
worker (usually root), mode 0600. The server's public TLS trust anchor must be
pinned independently of the node-issuing CA. For an independent worker host,
provision the dedicated runtime socket and trusted CNI configuration, not an
arbitrary host containerd socket. Do not copy the control-plane admin token,
bridge secret or issuing CA private key to this machine.

Create a private, owner-only `/etc/bloodk8s/worker.json` (mode 0600):

```json
{
  "endpoint": "https://127.0.0.1:6443",
  "nodeName": "worker-a",
  "caFile": "/etc/bloodk8s/pki/api-trust.crt",
  "certFile": "/etc/bloodk8s/pki/worker-a.crt",
  "keyFile": "/etc/bloodk8s/pki/worker-a.key",
  "maxPods": 125
}
```

The example is a local protocol acceptance endpoint. A networked control-plane
listener/load balancer must be configured and verified independently before
substituting its HTTPS origin. Workers must never be named the reserved local
node `bloodk8s`.

```sh
sudo bash scripts/run-worker.sh /etc/bloodk8s/worker.json --once
sudo bash scripts/run-worker.sh /etc/bloodk8s/worker.json
```

The launcher holds an exclusive private worker-state lock. The default state
directory is `/var/lib/bloodk8s/worker`, mode 0700. The optional
`bloodk8s-worker.service` is a heartbeat-only unit, not installed/enabled by
default. The native binary fails closed on incomplete config or invalid
session. Use the supported launcher; direct unguarded execution is for
isolated acceptance fixtures only.

## Session recovery and fencing

Registration persists the nonce, preceding epoch and enrollment generation
before sending; retry of the exact pending registration is idempotent. The
committed epoch and acknowledged heartbeat sequence are fsync'd in a private
state record. Heartbeats run every five seconds and require the exact next
server sequence. If the response is lost, the worker reads its own current
server session, accepts only the same epoch/identity and exact last-or-next
sequence, then retries or records the real acknowledged sequence. It never
invents an ACK. Old/revoked certificates and changed epochs cannot silently
re-register. The worker stops if the session is fenced. A transient startup
failure exits; the optional supervisor restarts it with a bounded delay.

If state was lost, certificate enrollment was rotated, or the previous
session has changed, the operator must establish that the previous physical
worker is stopped/fenced. Only then run the one-time explicit operation
`--replace-session --once`, which asks the control plane to fence the
previous epoch and register a new one. Restart the normal service **without**
that flag. Do not clone a worker certificate/key/state to another host, and
do not treat a new heartbeat as proof that a previous physical worker has
stopped any workload.

The live acceptance test uses real native mTLS client/server processes,
disposable certificates and a deliberately absent CRI socket for negative
observations. A separate privileged disposable-host run uses the actual
dedicated containerd socket and compares observed conditions and host
capacity. Tests prove persistent session/sequence recovery, lost ACK,
idempotent registration, explicit replacement fencing and no synthetic Nodes;
they are not a multi-node runtime or routing acceptance test.

To validate an already assigned workload's executable projection without any
CRI mutations, use `--once --inspect-assignments` after the authenticated
workload API is installed. The worker validates the complete assignment list
and exact Pod UID/resourceVersion/node UID/epoch for every available runtime
spec. It does not log images, commands or payload contents. A missing, stale,
oversized or partially unavailable response is refused, never interpreted as
an empty desired set. The native request planners and conservative GC
candidate selection are deliberately not activated by inspection.
