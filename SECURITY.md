# Security policy

## Status and deployment

bloodk8s is early experimental software, not a supported production
Kubernetes distribution. There are no supported production releases.

**Do not expose its API.** It uses plaintext HTTP on loopback and has no
production-ready authentication, authorization, tenant isolation or
admission control. Access to the API or the containerd socket can grant
powerful control over a host. Containers may execute untrusted code;
the lab setup is not a hardened sandbox.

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
