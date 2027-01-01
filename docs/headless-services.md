# Headless DNS services

```yaml
apiVersion: v1
kind: Service
metadata:
  name: peers
spec:
  clusterIP: None
  selector:
    app: peer
  ports:
  - name: http
    port: 80
    targetPort: 8080
```

A selector-based headless Service does not allocate a virtual IP or install
DNAT rules. It persists with `clusterIP: None` and `clusterIPs: ["None"]`,
and coexists with ordinary allocated ClusterIP Services. Multiple headless
Services share the literal None, not an address. The native Blood planner
selects same-namespace genuinely Ready Pods with valid observed Pod IPs,
resolves numeric or named target ports and sends a separate validated DNS
plan to the mechanism-only zone renderer. Endpoint/EndpointSlice resources
use the same Ready host identities. Portless headless Services are supported
with A records and empty EndpointSlice port lists.

For stable per-Pod names, specify both Pod hostname and subdomain:

```yaml
spec:
  hostname: peer-0
  subdomain: peers
```

The runtime sandbox receives the explicit hostname, and CoreDNS serves:

* `peers.default.svc.cluster.local` — A records for selected Ready endpoint IPs.
* `peer-0.peers.default.svc.cluster.local` — A record for that Ready Pod when
  its subdomain matches the Service in its own namespace.
* `_http._tcp.peers.default.svc.cluster.local` — SRV records targeting the
  chosen endpoint hostnames and resolved target ports.

An unnamed endpoint gets a conventional IP-derived DNS alias, not a stable
Pod identity. Named per-Pod records update when an actual selected Pod IP
changes and disappear when that endpoint or Service is removed. Normal VIP
DNS continues to work. DNS zone publication is atomic and CoreDNS reloads
the updated serial; existing client caches respect their own TTL (zone TTL
is five seconds, so do not promise instant invalidation).

Current limits: IPv4 only, required nonempty selector, at most 64 headless
Services and 16 ports per headless Service; DNS transport rejects more than
16,384 SRV rows. Unsupported selectorless Services, custom DNS policies,
publishNotReadyAddresses=true, ExternalName and IPv6 are rejected instead of
silently emulated. Hostname and subdomain are DNS labels. Explicit hostname
does not grant any host-network access.

Test actual loopback CoreDNS against the pinned binary (no root required):

```sh
python3 network/smoke-headless.py /usr/local/lib/bloodk8s/bin/coredns
```

The privileged E2E additionally checks real Pod IPs, actual sandbox hostname,
DNS A/SRV, direct Pod traffic, and removal. See [Kubernetes DNS for Services
and Pods](https://kubernetes.io/docs/concepts/services-networking/dns-pod-service/)
and [headless Services](https://kubernetes.io/docs/concepts/services-networking/service/#headless-services).
