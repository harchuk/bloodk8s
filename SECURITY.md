# Security policy

## Status and deployment

bloodk8s is developed toward a production-ready Kubernetes-compatible platform.
The supported security boundary for the current release is an isolated, dedicated host; network exposure and untrusted multi-tenant workloads are blocked pending the security gates in [ROADMAP.md](ROADMAP.md).

**Do not expose its API.** The client endpoint uses TLS 1.3 and a local administrator bearer token, with the native Blood HTTP backend restricted to loopback and enforcing the same credential. Multi-principal authorization, tenant isolation and complete admission control remain release gates. See [local authentication](docs/local-auth.md). Access to the API or the containerd socket can grant
powerful control over a host. Containers may execute untrusted code;
the current configuration is not a hardened sandbox.

Run only on disposable, isolated Linux VMs. Use a dedicated containerd
instance, restrictive state and socket permissions, and non-conflicting
CNI/network ranges. Do not give Internet access to the API or publish
generated kubeconfig files and runtime state. The setup script modifies
networking and runs with root access. Do not use it on a shared host.

The Blood compiler is pre-alpha. Its ownership checks and cryptographic
primitives should not be relied on as audited security controls. Review
upstream's [warning](https://github.com/anomalyco/blood/tree/v0.0.29)
before proposing production-grade security features.

## Reporting vulnerabilities

Please use the repository's **Security → Report a vulnerability** feature
if enabled. If it is not available, contact the maintainer privately before
posting any exploit details. Do not open a public issue containing secrets,
live credentials, sensitive infrastructure information or a working exploit.

Include the affected revision, compiler version, environment, minimal
reproduction, impact and suggested mitigation. The maintainer will
coordinate disclosure when possible; there is no guaranteed response SLA.
