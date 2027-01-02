# bloodk8s

**Independent Kubernetes-compatible orchestration, implemented in Blood.**

bloodk8s owns the control plane: API semantics, persistent desired state, scheduling, reconciliation, workload status and service discovery. It uses existing standards (CRI, OCI and CNI) to operate real containers. It does not embed Kubernetes, K3s or another orchestrator.

[Get started](getting-started.md){ .md-button .md-button--primary } [Read the architecture](architecture.md){ .md-button }

**Development is paused.** See the [frozen development checkpoint](development-status.md) for verified functionality, remaining release gates and preserved work. Not qualified for production.

## What it does

- Standard kubectl discovery, resource operations, watch and JSON/strategic merge patch for documented resource types.
- Single-host container lifecycle through dedicated containerd and runc.
- Resource-aware scheduling, replica reconciliation, Deployment updates and workload controllers.
- CNI networking, ClusterIP Services and CoreDNS; optional etcd-backed cluster state.
- TLS authentication, restricted authorization, workload security, audit and recovery tools.

## Learn and operate

| I want to… | Read |
| --- | --- |
| Install a dedicated cluster and deploy nginx | [Getting Started](getting-started.md) |
| Understand the control plane and runtime | [Core Concepts](core-concepts.md) |
| Operate, secure, recover and monitor installations | [Operator Manual](operator-manual.md) |
| Check supported API operations | [API contract](kubectl-contract.md) |
| Understand the architecture or contribute | [Developer Guide](developer-guide.md) |
| See actual verification results | [Validation evidence](validation.md) |

## Release and compatibility

The supported contract is defined by the documented API and actual tests, not the entire Kubernetes surface. The current target is a dedicated Linux amd64 node; multi-node operation, full compatibility and additional security controls are explicit [production release gates](roadmap.md). No Kubernetes conformance certification is claimed.
