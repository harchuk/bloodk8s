# CRI transport boundary

This adapter is a **transport binding**, not a scheduler, controller or runtime
simulator. It invokes the official Kubernetes
[CRI v1 protobuf service](https://github.com/kubernetes/cri-api/blob/v0.32.0/pkg/apis/runtime/v1/api.proto)
over a local Unix socket. It does not import Kubernetes or any Kubernetes
controller implementation. containerd is responsible for OCI execution and CNI.

Build using Go 1.26.12 (Linux amd64). The official [Go download
archive](https://go.dev/dl/) is `go1.26.12.linux-amd64.tar.gz`, SHA-256
`625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f`.
Use `GOTOOLCHAIN=local` to prevent an implicit compiler download.

```sh
cd adapter/cri
go test ./...
go build -trimpath -o ../../bin/blood-cri .
```

Use the same binary from Blood with the default dedicated containerd socket
`unix:///run/bloodk8s/containerd.sock`. The executable accepts an official CRI
request as one JSON object on stdin (empty means `{}`), or via the optional
`--request-file /protected/path/request.json`. stdout contains the official
CRI response as protobuf JSON (camelCase fields, enum names, 64-bit numbers as
strings), or a nonzero exit code and stderr error. No shell expansion or remote
network endpoint is used. See the pinned protobuf schema for every field.

```sh
blood-cri version <<<'{"version":"0.1.0"}'
blood-cri status <<<'{"verbose":false}'
blood-cri list-sandboxes <<<'{"filter":{"labelSelector":{"bloodk8s.io/managed":"true"}}}'
blood-cri pull-image <<<'{"image":{"image":"docker.io/library/nginx:latest"}}'
blood-cri --request-file /var/lib/bloodk8s/request.json run-sandbox
```

| Operation | CRI method |
|---|---|
| version, status | Version, Status |
| run-sandbox, sandbox-status, list-sandboxes | RunPodSandbox, PodSandboxStatus, ListPodSandbox |
| stop-sandbox, remove-sandbox | StopPodSandbox, RemovePodSandbox |
| pull-image, image-status, list-images | PullImage, ImageStatus, ListImages |
| create-container, start-container, container-status, list-containers | CreateContainer, StartContainer, ContainerStatus, ListContainers |
| stop-container, remove-container | StopContainer, RemoveContainer |
| exec-sync | ExecSync |
| logs | ContainerStatus, then read actual CRI log file |

Example Pod sandbox request:

```json
{
  "config": {
    "metadata": {"name":"demo","namespace":"default","uid":"caller-persisted-uid","attempt":0},
    "labels": {"bloodk8s.io/managed":"true","io.kubernetes.pod.uid":"caller-persisted-uid","io.kubernetes.pod.name":"demo","io.kubernetes.pod.namespace":"default"},
    "logDirectory": "/var/log/bloodk8s/default_demo_caller-persisted-uid",
    "dnsConfig": {
      "servers":["10.244.0.1"],
      "searches":["default.svc.cluster.local","svc.cluster.local","cluster.local"],
      "options":["ndots:5"]
    },
    "linux":{"securityContext":{"namespaceOptions":{"network":"POD","pid":"CONTAINER","ipc":"POD"}}}
  }
}
```

The caller must persist identities and attempts, adopt only its own CRI
objects (using both ownership labels and UID), create log directories,
provide the same sandbox config when creating containers, and reconcile on
actual statuses. For container creation, provide the returned sandbox ID,
`config.metadata`, `config.image`, `config.logPath` (relative to
the sandbox log directory), resources and standard labels.
Start/stop/remove requests use `containerId`; sandbox requests use
`podSandboxId`. PullImage does not imply container startup; Running must come
from ContainerStatus with `state == "CONTAINER_RUNNING"`. IP comes from
PodSandboxStatus.network.ip, not from a guessed allocator.

The adapter passes runtime errors through unchanged, including gRPC
NotFound. It does not retry creation or infer idempotence after a timeout;
the Blood reconciler lists/adopts or removes stale resources using persisted
UID and attempt. CRI stop/remove are intended to be idempotent per the spec,
but transport errors cannot be taken as success.

`logs` takes `{"containerId":"<runtime-id>"}` and returns
`{"log":"decoded stdout/stderr text"}`. The runtime's log path must
remain below `--log-root` (default `/var/log/bloodk8s`), and the path cannot
escape through symlinks. CRI partial/full records are combined; malformed
records and logs larger than 8 MiB fail explicitly. Follow/reopen/rotation
are not implemented. The adapter bounds requests at 4 MiB and runtime
responses at 16 MiB. Its default timeout is 5 minutes; `--timeout` can be
set per operation. Use a dedicated privileged host runtime, not an exposed
API. Unix socket access effectively grants control of that containerd
instance; restrict its permissions and the caller's request/state directory.

## Verification

Unit and protocol-integration tests use generated CRI service interfaces
and in-memory gRPC transport to check serialization and actual error
propagation (not container execution). On a Linux host with Unix sockets,
set `BLOOD_CRI_REQUIRE_UNIX_TESTS=1 go test ./...` to require the additional
real Unix socket transport test; it may be skipped only on hosts denying
socket creation. The separate cluster E2E must use containerd and real
containers, and is never replaced by the protocol tests.

Local evidence: verified a downloaded official Go 1.24.12 Linux amd64 archive
(SHA-256 `bddf8e653c82429aea7aec2520774e79925d4bb929fe20e67ecc00dd5af44c50`).
Unit and in-memory wire tests passed. This restricted cloud task environment
had no containerd/runc/crictl or containerd socket, no effective/bounding
capabilities, no-new-privileges enabled, and Unix socket creation returned
EPERM. Therefore actual containerd, CNI, and real Unix socket runtime tests
must be run on the dedicated Linux CI VM; no container E2E was verified here.
