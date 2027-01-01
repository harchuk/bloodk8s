# Dedicated CNI veth source guard

This mechanism is intended for a future complete IPv4-only NetworkPolicy
runtime. It is not yet activated in the production CNI conflist. The original
same-bridge and ClusterIP ingress transport acceptance passed in privileged
Linux GitHub Actions [run 53131176431](https://github.com/harchuk/bloodk8s/actions/runs/53131176431)
(commit 45448de); quarantine, CNI guard and Kubernetes API integration require
their own real acceptance.

## Mechanism

The chained `bloodk8s-guard` consumes the real CNI bridge result (one bridge,
one host veth, one sandbox veth, one allocated IPv4). It refuses unexpected
network/addresses/interface/sandbox shapes, confirms the actual kernel veth
types, bridge master, reciprocal link ifindices, host and container MACs,
actual allocated IPv4 address, and peer netns identity. The last check uses
read-only RTM_GETNSID with the exact network namespace FD and compares it
against the host veth's link_netnsid; an interface name or IP alone is not an
identity.

The mechanism attaches a fresh clsact only to this verified host veth. It never
replaces a preexisting qdisc or touches unrelated links. Ingress (Pod-originated
traffic) allows IPv4 with the exact assigned source IP and source Ethernet MAC,
and ARP with the exact assigned sender IP and Ethernet/ARP sender MAC. Other
frames default to drop. Egress accepts IPv4/ARP and drops other protocols,
including IPv6. The catch-all drops are installed before allow filters;
the filter remains until primary bridge CNI DEL destroys the veth, rather than
being removed early by plugin DEL. This avoids a policy teardown window. On a
new verified veth the exact filters never carry over by a reused interface
name. The plugin also disables IPv6 via sysctls only within the Pod namespace,
verifies the interface has no IPv6 address, checks the actual traffic-control
rules after installation, and supports CNI CHECK. A failure refuses ADD/CHECK;
it does not silently accept the sandbox.

Runtime dependencies: pinned containernetworking bridge/host-local plugins,
Linux iproute2 (ip, tc; clsact, flower, matchall, gact kernel support), nsenter,
sysctl and Python 3. No global host firewall or IPv6 sysctl is changed.
The explicit bridge remains the managed CNI boundary.

## Activation gates

* Run the standalone privileged CNI guard transport test. It executes the
  pinned real CNI bridge plugin in a private network namespace, chains the
  guard, validates legitimate HTTP, rejects a wrong veth, checks counters for
  source IP spoofing, source MAC spoofing, ARP sender spoofing, raw IPv6 in
  both veth directions, CHECK, and retained guard on DEL. A rootless or
  capability-limited executor is not acceptance evidence.
* Integrate guard installation into the managed CNI config only after
  successful E2E. All previously started sandboxes must be fully stopped and
  rebuilt with the guard before enabling a policy API; do not silently upgrade
  only new Pods. Add actual guard receipt/verification to the native sandbox
  lifecycle gate and fail readiness/start when its complete state is absent.
  A CNI CHECK/missing kernel filter must not be ignored.
* Ensure policy transport always selects the actual fresh sandbox identity,
  quarantine unknown addresses before workload start, require a fresh
  acknowledged revision, and invalidate the ACK before retries. Do not expose
  NetworkPolicy discovery or advertise production isolation until full
  API-to-containerd/CNI E2E succeeds. Review nftables/iptables hook ordering,
  conntrack handling and cross-workload resource/host boundaries separately.

References: [CNI specification](https://www.cni.dev/docs/spec/),
[bridge plugin](https://www.cni.dev/plugins/current/main/bridge/),
[iproute2 flower classifier](https://man7.org/linux/man-pages/man8/tc-flower.8.html),
[Linux bridge netfilter](https://docs.kernel.org/networking/bridge.html).
