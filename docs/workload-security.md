# Workload security context

Bloodk8s validates a deliberately restrictive, supported subset of Kubernetes
Pod and container `securityContext` fields. Native admission and the native
kubelet use the same mapper, so an accepted setting becomes a CRI v1
`LinuxContainerSecurityContext` field rather than decorative API metadata.

| Field | Scope / supported value | Enforcement |
| --- | --- | --- |
| `runAsUser` | Pod default or container override; numeric 1–4294967294 | CRI RunAsUser wrapper; explicit nonzero Linux UID |
| `runAsGroup` | Pod default or container override; numeric 1–4294967294, requires effective explicit UID | CRI RunAsGroup wrapper |
| `runAsNonRoot` | Pod default or container override; true with explicit effective positive UID | Admission verifies numeric UID, kubelet refuses invalid context |
| `privileged` | Container, false only | CRI privileged false |
| `allowPrivilegeEscalation` | Container, false only | CRI noNewPrivs true |
| `readOnlyRootFilesystem` | Container, true only | CRI readonlyRootfs true |
| `capabilities` | Container, exactly `drop: [ALL]` | CRI dropCapabilities ALL; additions not supported |
| `seccompProfile` | Pod default or container override, `type: RuntimeDefault` only | CRI RuntimeDefault profile |

Container settings take precedence over Pod defaults for the supported
shared fields. An explicit nonzero UID does not imply a nonzero GID unless
both are specified. A non-root assertion without an explicit numeric UID is
rejected: image user names and image-defined UID resolution are not yet
implemented. Pod defaults apply to application containers; the infrastructure
sandbox retains its existing isolated Pod networking/IPC and container PID
settings. No host namespace or user-namespace policy is exposed.

Example:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: hardened
spec:
  securityContext:
    runAsUser: 10001
    runAsGroup: 10002
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      image: docker.io/library/busybox:1.36.1
      command: ["sh", "-c", "exec sleep 3600"]
      securityContext:
        privileged: false
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
```

Privileged containers, hostNetwork/hostPID/hostIPC, explicit root UID/GID,
privilege escalation, arbitrary capability additions, unconfined or custom
seccomp profiles, procMount overrides, SELinux/AppArmor settings,
supplementalGroups, fsGroup and other unsupported fields are rejected with
native API validation (even if a client bypasses OpenAPI). Explicit false
for a restrictive opt-in (`runAsNonRoot`, `readOnlyRootFilesystem`) or true
for `allowPrivilegeEscalation` is not a supported setting. Empty or omitted
security contexts preserve the image/runtime defaults so existing workloads
continue to run. This is **not** a mandatory cluster-wide Restricted Pod
Security admission policy, sandbox escape defense, or tenant-isolation claim.

Validation also covers Deployment and ReplicaSet Pod templates and merged
patches. Native kubelet construction refuses invalid effective context
instead of silently dropping it. Actual CRI creation failures remain
runtime failures; no simulated enforcement or synthetic Running status.

The API integration suite checks advertised fields, accepted settings,
native 422 for unsafe requests, explicitly bypassed client validation,
controller template propagation and denied weakening via Deployment patch.
The Go binding test verifies the mapped fields arrive on real CRI protobuf
transport. The disposable Linux runtime E2E checks the actual container
process UID/GID, NoNewPrivs, effective/bounding capabilities, seccomp filter,
read-only root mount and a failed in-container write. A runtime lacking
seccomp support or ignoring constraints must fail this E2E rather than be
reported as compliant.
