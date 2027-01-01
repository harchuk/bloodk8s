# Operator Manual

Operate bloodk8s on a dedicated machine and retain state separately from the installed release. Verify readiness independently of service-manager status.

## Installation and maintenance

1. [Build and install](getting-started.md), then configure [systemd](systemd-operations.md).
2. Check [readiness and liveness](readiness.md) after every restart.
3. Keep [runtime ownership](runtime-owner.md) intact; do not run competing control planes against the dedicated runtime.
4. Verify release artifacts using the [supply-chain procedure](supply-chain.md).

## Security and recovery

- Keep the API on loopback and protect [credentials and TLS](local-auth.md).
- Review [workload security restrictions](workload-security.md), [audit](audit.md) and [transport limits](transport-limits.md).
- Activate [storage encryption](storage-encryption.md) offline and retain independent recovery material.
- Follow [backup and recovery](state-recovery.md) before changing storage or upgrading.
- Optional etcd [snapshots](etcd-snapshot-store.md) and [records](etcd-records-store.md) are single-writer control-plane storage, not automatic workload failover.

## Monitoring and incidents

Use [Prometheus metrics](metrics.md), [readiness](readiness.md), and [troubleshooting](troubleshooting.md). Monitor the actual runtime, reconciliation freshness and DNS response rather than container counts alone. Current support and release gates are recorded in the [roadmap](roadmap.md).
