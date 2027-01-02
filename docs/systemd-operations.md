# Single-host systemd operations

These units define the intended operational layout for the Linux amd64
single-node target. The current release's verified compatibility, runtime
and production gates remain in [validation evidence](validation.md) and
[ROADMAP](roadmap.md). Clean privileged installation, API/target restart, real runtime and DNS cleanup are verified in CI. Upgrade/rollback and additional Linux versions remain release gates.

## Host boundary

Use an isolated Linux amd64 VM with systemd, root access, cgroups, internet
access to dependency/image registries, and a dedicated network. The
control plane binds the loopback ports 8080 (native API) and 6443 (TLS).
Pod CIDR `10.244.0.0/24`, Service CIDR `10.96.0.0/24`, bridge `blood0`,
DNS bind address `10.244.0.1:53` and dedicated CRI socket must not conflict
with existing infrastructure. The installer and runtime preparation
modify host forwarding, interfaces and iptables; do not run on a general
workload host or a shared Kubernetes node.

The systemd units use root because of the current CRI/CNI and iptables
integration. This is an explicit host privilege boundary, not a hardened
multi-tenant deployment. Keep the API loopback-only and use authenticated
TLS; never open port 8080 or 6443 externally. Unprivileged node agents,
certificate lifecycle, and supported on-host security policies remain
separate release gates.

## Layout and supervision

| Unit | Purpose |
| --- | --- |
| `bloodk8s.target` | Start/stop all cluster units together |
| `bloodk8s-network.service` | One-time dedicated runtime configuration, bridge, DNS zone and Service dataplane preparation |
| `bloodk8s-containerd.service` | Foreground dedicated containerd, actual CRI readiness check |
| `bloodk8s-dns.service` | Foreground CoreDNS, actual cluster DNS UDP response check |
| `bloodk8s-api.service` | Single-writer native control-plane supervisor plus TLS proxy, pinned HTTPS liveness check |

Containerd and CoreDNS run as real foreground systemd services, rather than
background processes left behind by a oneshot setup script. All three
daemons restart on unexpected exit; their start limits bound repeated
failures. The control-plane supervisor keeps the existing state lock and
terminates its API/proxy children when stopped; the supervisor exits 143 after SIGTERM cleanup and systemd treats that specific status as successful. The service can remain
live in a degraded runtime state to expose diagnostics and reconcile when
dependencies recover. An active target or API unit is therefore **not**
proof of cluster readiness.

Containerd uses its dedicated root and state under `/var/lib/bloodk8s/containerd`
and `/run/bloodk8s/containerd-state`, not the default system containerd.
`Delegate=yes` preserves containerd's workload cgroup management.
`KillMode=process` deliberately stops the daemon rather than killing every
shim-managed process. This also means that stopping containerd is **not**
equivalent to stopping/deleting Pods. Do not infer runtime workload
quiescence from systemd service status.

## Install from a verified build

1. Start with a dedicated VM, review the current release and pin an exact
   commit. Follow compiler prerequisites in the [Quick start](getting-started.md)
   to build and test as an ordinary user. Use the pinned Blood compiler
   and Go version described in CI. Use a fresh checkout; do not install
   an unreviewed dirty working tree.
2. Install the release into a root-owned, immutable revision directory.
   Keep build artifacts separate from state and do not compile or download
   dependencies on every service restart.

Example commands from the verified checkout (set `release` to your actual
reviewed commit):

```sh
git diff --quiet && git diff --cached --quiet
commit="$(git rev-parse --verify HEAD)"
release="/opt/bloodk8s/releases/$commit"

sudo install -d -m 0755 /opt/bloodk8s/releases
sudo test ! -e "$release"
sudo test ! -L "$release"
sudo install -d -m 0755 "$release/bin" "$release/scripts" "$release/network"
sudo install -m 0755 bin/bloodk8s bin/bloodk8s-worker bin/blood-cri bin/blood-tls "$release/bin/"
sudo install -m 0755 scripts/run.sh scripts/serve-api.sh scripts/setup-runtime.sh scripts/runtime-guard.py \
    scripts/systemd-health.sh scripts/api-tls.sh scripts/auth-token.sh \
    scripts/auth-readers.sh scripts/kubeconfig.sh scripts/state-backup.py scripts/remote-backup.py \
    scripts/api-tls-rotate.py scripts/auth-admin-rotate.py scripts/storage-keys.py "$release/scripts/"
sudo install -m 0755 network/service-sync.py "$release/network/"
sudo install -m 0644 network/10-bloodk8s.conflist network/Corefile "$release/network/"
sudo install -d -m 0755 "$release/systemd"
sudo install -m 0644 packaging/systemd/*.service packaging/systemd/bloodk8s.target "$release/systemd/"

# Record the exact local build's installed binary hashes for later comparison.
(cd bin && sha256sum bloodk8s bloodk8s-worker blood-cri blood-tls) |
    sudo tee "$release/bin.sha256" >/dev/null
sudo bash -c 'cd "$1/bin"; sha256sum --check ../bin.sha256' _ "$release"
```

Use only root-owned release directories, executable files and unit files
that are not group or world writable. **Every ancestor** of the root-executed
release tree must also be a real root-owned directory, without group/world
write permission; an immutable leaf is not enough if an unprivileged actor
can replace its parent. Only the operator-owned `current` pointer may be a
symlink, targeting the exact reviewed revision under the release tree.
Check this before executing any installed script as root, including
`setup-runtime.sh`. Refuse an unsafe existing ancestor (for example a
writable `/opt` on some hosted runners); do not recursively chown or chmod a
shared system directory. Apply the same checks to installed runtime tools
and their executable paths. The current standalone/worker unit templates
still rely on correct operator provisioning of `/opt/bloodk8s`; the separate
HA API-only preflight is not installed as a root-runtime guard.
The hash manifest detects accidental changes; it is not a signed upstream
release. Signed distribution and dependency provenance remain separate gates.

3. On the dedicated host, explicitly install dependencies once. Stop any
   existing manual Bloodk8s runtime with its original release's
   `setup-runtime.sh stop` after stopping its foreground control plane.
   Check the dedicated CRI socket and workload state before switching
   managers. Do not mix PID-file-managed manual start/stop and systemd
   mode; the foreground commands refuse to adopt the known manual daemons.

```sh
sudo bash "$release/scripts/setup-runtime.sh" install

# First install only. Refuse clobbering an active installation pointer.
sudo test ! -e /opt/bloodk8s/current
sudo test ! -L /opt/bloodk8s/current
for unit in "$release/systemd/"*; do
    sudo test ! -e "/etc/systemd/system/${unit##*/}"
    sudo test ! -L "/etc/systemd/system/${unit##*/}"
done
sudo ln -s "$release" /opt/bloodk8s/current
sudo install -m 0644 "$release/systemd/"*.service "$release/systemd/bloodk8s.target" /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/bloodk8s-*.service /etc/systemd/system/bloodk8s.target
sudo systemctl daemon-reload
sudo systemctl enable --now bloodk8s.target
```

Run the installation blocks in a shell with `set -e` so a failed guard,
copy or verification stops the sequence. Inspect failures rather than
adding an unconditional force flag. `setup-runtime.sh install` installs
dependencies and pinned supported CNI/CoreDNS tools without starting
Bloodk8s daemons; existing distribution packages and system services must
still be reviewed on the dedicated host. It does not pin the distribution's
containerd package; check the supported runtime version evidence before
installing or upgrading the host.

## Optional immutable standalone root-runtime package profile

For a newly provisioned dedicated standalone runtime host, the alternate
unit templates under `packaging/systemd/root-immutable/` use the **same**
local target and unit names as the ordinary templates, but the fixed
immutable package prefix `/var/lib/bloodk8s-root-release/current`.
They do not change the runtime state, CRI socket, CNI, worker, capability,
network or stop semantics. Select one profile at installation; do not
co-install or run both, and do not overwrite existing unit files, legacy
manual runtime state or an active install pointer. Existing deployments
remain unchanged. This is package-origin hardening for root-executed code,
not a claim of reducing root runtime capabilities or isolating workers.

Use the complete verified archive. Provision the new root-owned immutable
revision tree and trusted release pin **before running any installed code**.
The independent checker lives under the root-trusted
`/etc/bloodk8s-root-profile`, not the unchecked release prefix. Every
alternate unit carries a small inline isolated Python bootstrap in the
root-owned `/etc/systemd/system` unit: it verifies the external checker's
ancestors, actual nofollow single-link root file and embedded SHA-256 before
executing its bytes. The checker then verifies every package ancestor,
exact `current` symlink target, reviewed commit and externally pinned
manifest hash, every manifest file's root ownership, non-group/world-writable mode and digest, and rejects
unlisted files/directories. It performs no runtime operation. Unknown or
changed bytes fail closed. This is not a substitute for verifying the
archive's provenance or trusting system-provided executables.

For fresh hosts only, after verifying the release archive and extracting
into a trusted root-owned private staging tree (no user-writable ancestor),
use the following example (replace placeholders with exact reviewed values;
first review existing host/runtime state and stop/fence under its original
policy if this is not a fresh host, rather than running these commands):

```sh
commit=REVIEWED_COMMIT
verified_extracted=/ABSOLUTE/PATH/TO/VERIFIED/EXTRACTED_RELEASE
prefix=/var/lib/bloodk8s-root-release
trust=/etc/bloodk8s-root-profile
release="$prefix/releases/$commit"
for path in "$prefix" "$trust" /opt/bloodk8s /var/lib/bloodk8s /run/bloodk8s; do
    sudo test ! -e "$path" && sudo test ! -L "$path" || exit 1
done
for unit in bloodk8s-network.service bloodk8s-containerd.service bloodk8s-dns.service bloodk8s-api.service bloodk8s.target; do
    ! systemctl cat "$unit" >/dev/null 2>&1 || exit 1
    sudo test ! -e "/etc/systemd/system/$unit" && sudo test ! -L "/etc/systemd/system/$unit" || exit 1
done
sudo install -d -o root -g root -m 0755 "$prefix/releases" "$trust"
sudo cp -a --no-preserve=ownership "$verified_extracted" "$release"
sudo ln -s "$release" "$prefix/current"
sudo install -o root -g root -m 0644 "$release/scripts/root-release-preflight.py" "$trust/release-preflight.py"
# Independently compare the reviewed checker's exact digest (as embedded in
# the verified alternate unit) before *any* direct privileged invocation.
checker_sha=REVIEWED_CHECKER_SHA256
printf '%s  %s\n' "$checker_sha" "$trust/release-preflight.py" | sudo sha256sum --check --strict
# Compute from the already independently verified extracted archive, not from
# a live unknown package tree. Publish to the fresh trusted directory only.
manifest=$(sha256sum "$verified_extracted/MANIFEST.sha256" | cut -d' ' -f1)
jq -n --arg commit "$commit" --arg digest "$manifest" '{commit:$commit,manifestSha256:$digest}' |
    sudo tee "$trust/release-pin.json" >/dev/null
sudo chmod 0600 "$trust/release-pin.json"
sudo /usr/bin/python3 -I -B "$trust/release-preflight.py"
sudo bash "$release/scripts/setup-runtime.sh" install
sudo install -o root -g root -m 0644 "$release/packaging/systemd/root-immutable/"*.service "$release/packaging/systemd/root-immutable/bloodk8s.target" /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/bloodk8s-*.service /etc/systemd/system/bloodk8s.target
sudo systemctl daemon-reload
sudo systemctl enable --now bloodk8s.target
```

The installed root trust directory must itself have trusted root-only
ancestors; refuse any unsafe existing directory instead of changing host
permissions. Preserve exact verified archive/units/pin relationships and
perform trusted operator-controlled version changes only while the prior
supervisor is appropriately stopped/fenced and workloads have been handled
under their real runtime policy. There is no automatic migration or upgrade
of existing deployments. The dedicated candidate test requires actual
rootful disposable systemd, proves checker refusal of altered pin/listed/unlisted package files and
prelaunch systemd refusal of tampered checker and a writable fixture-owned package ancestor (without
executing runtime preparation), then the standard real CRI/CNI/CoreDNS,
HTTP, API restart and cleanup gates. The exact [qualification run 53290835949](https://github.com/harchuk/bloodk8s/actions/runs/53290835949)
passed its package provenance and [actual root immutable systemd job 165035369411](https://github.com/harchuk/bloodk8s/actions/runs/53290835949/job/165035369411).
The actual unit refused checker tampering and the intentionally writable
fixture-owned ancestor with zero runtime preparation; prior actual pin,
listed-file/link and unlisted-file checks denied. The unchanged real runtime
fixture then proved actual HTTPS/CRI/CoreDNS, two nginx Pods, Service DNS
and HTTP, API restart with actual runtime identity, API-driven cleanup,
cold systemd target stop/start and final stop. See the [bounded evidence](benchmarks/root-immutable-systemd-20270102.json).
This qualifies only this optional package-origin profile, not a physical or
kernel reboot, upgrade/migration of an existing host, worker privilege
separation or multi-host runtime HA.

## Optional dedicated HA API-only service identity

The separate packaged `bloodk8s-ha-api.service` is for an explicitly
provisioned HA API-only replica, not `bloodk8s.target` or a remote worker.
It does not start, install, stop or adopt CRI, CNI, DNS, or workers. Do not
retarget the single-host runtime unit: local runtime needs the dedicated
root CRI socket and network authority. An empty capability set alone does
not isolate a process with access to the containerd socket. Worker and
containerd privilege separation remains a separate gate.

The profile uses a dedicated static `bloodk8s-ha` account and own group
with no supplementary groups, `/var/lib/bloodk8s-ha` (0700), zero Linux
capabilities, NoNewPrivileges, private devices/tmp/home, read-only system
filesystem outside that state directory and private tmp, and inaccessible
runtime/CNI paths. It connects to configured authenticated TLS etcd and
listens on loopback native/HTTPS ports 8080/6443. Configure external HAProxy
and host firewall separately. There is deliberately no automatic recursive
ownership migration or conflict unit that could stop a different service.
The preflight verifies actual UID/GID/capabilities/NNP, root-owned release,
private in-state credentials and unavailable dedicated runtime paths;
native HA independently verifies its durable authority and policy. On
systems with a pre-existing directly masked Docker socket, `stat` may see
systemd's inert inode. Preflight accepts only exact root-owned mode000
systemd socket-marker identity, a read-only no-exec bind at that fixed
path, and no effective write permission (not an ordinary visible socket).
This matches [systemd v255 mask creation](https://github.com/systemd/systemd/blob/v255/src/shared/dev-setup.c)
and [namespace masking](https://github.com/systemd/systemd/blob/v255/src/core/namespace.c).
No connection or payload is sent to the host Docker daemon.

Use a dedicated API-only host without co-located privileged runtime sockets
or auxiliary management services accessible by this account. Do not add the
service user to containerd, Docker, administrative or other privileged
supplementary groups. The unit's `InaccessiblePaths=-...` entries intentionally
permit absent paths; a daemon or socket created after mount setup is not
guaranteed to be masked by that existing namespace. Do not introduce new
privileged services or writable socket paths during operation; perform an
explicit reviewed host provisioning change and re-run the isolation gate
before restarting an eligible service. The startup preflight and the tested
mount masks do not establish general isolation from every arbitrary host
service or future pathname.

Use a **complete verified release archive** (including HA unit, preflight,
HA provisioning helpers and installed etcd gateway), not the minimal
standalone manual-copy example. Install only the dedicated HA release under
`/var/lib/bloodk8s-ha-release/releases/<commit>` (root-owned and not group or
world writable), with a root-owned `current` symlink to that revision. This
fixed immutable package tree is separate from writable service state and the
ordinary local runtime `/opt/bloodk8s` installation. Every ancestor must be a
real root-owned non-group/world-writable directory; preflight refuses an
unsafe ancestor instead of changing host permissions. Do not recursively
chown the package tree to the service account. For example, after verifying
the exact archive in a private staging directory:

```sh
# Existing verified, extracted archive root; use the exact source commit.
commit=REVIEWED_COMMIT
verified_extracted=/ABSOLUTE/PATH/TO/VERIFIED/EXTRACTED_RELEASE
ha_release="/var/lib/bloodk8s-ha-release/releases/$commit"
sudo test ! -e /var/lib/bloodk8s-ha-release
sudo test ! -L /var/lib/bloodk8s-ha-release
sudo install -d -o root -g root -m 0755 /var/lib/bloodk8s-ha-release/releases
sudo cp -a --no-preserve=ownership "$verified_extracted" "$ha_release"
sudo ln -s "$ha_release" /var/lib/bloodk8s-ha-release/current
```

On each dedicated fresh HA host explicitly
create the system account and matching group with disabled login and no
home, and create the new private state directory owned by that account.
Refuse existing account/state paths before first creation. Example:

```sh
! getent passwd bloodk8s-ha
sudo test ! -e /var/lib/bloodk8s-ha
sudo test ! -L /var/lib/bloodk8s-ha
sudo useradd --system --user-group --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin bloodk8s-ha
sudo install -d -m 0700 -o bloodk8s-ha -g bloodk8s-ha /var/lib/bloodk8s-ha
id bloodk8s-ha
```

Follow [Control-plane HA](control-plane-ha.md) for the actual encrypted
cluster/shared API identity provisioning, running private file operations
as this service account. Place each separately scoped etcd replica's
`ca`, `certificate`, `private_key`, `auth_file` and configuration inside its
new state directory, canonical absolute, owner-only 0600 regular single-link
files. Set `gateway` to the installed root-owned `adapter/etcd/gateway.py`.
Never recursively chown or reuse old live/fenced runtime state; offline
provisioning and rotation safeguards still apply. No credentials in env files
or command arguments.

Create a root-owned 0600 `/etc/bloodk8s/ha-api.env` containing only the
explicit bound runtime flags matching the actual replica configuration.
For health and remote scheduling enabled use
`BLOODK8S_REMOTE_HEALTH_BOOTSTRAP=1` and `BLOODK8S_REMOTE_SCHEDULING=1` on
separate lines; legacy explicitly off/off uses `0`/`0`. Flags alone do not
change durable policy. Install the exact packaged HA unit into systemd,
verify it, reload, and start explicitly:

```sh
sudo install -m 0644 /var/lib/bloodk8s-ha-release/current/packaging/systemd/bloodk8s-ha-api.service /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/bloodk8s-ha-api.service
sudo systemctl daemon-reload
sudo systemctl start bloodk8s-ha-api.service
systemctl status bloodk8s-ha-api.service
```

Startup waits for pinned HTTPS `/livez` only. A valid standby or fenced
former active is alive but must not serve resource requests; use actual
authenticated `/leaderz` for routing, not systemd `active` or liveness. An
eligible standby can restart; a former active remains fenced. Do not erase
owner/role files or infer automatic failback.

### Rotate the dedicated eligible standby's direct loopback TLS leaf

For the packaged non-root API service's direct loopback self-signed leaf,
perform rotation as the actual service account, not root. Stop **only the
eligible standby**, keep the incumbent active and independently check its
owner/policy and acknowledged resource state. Do not apply this sequence to
a former-active fenced replica to force a takeover. The live supervisor's
cluster flock refuses rotation while it is running. Use the exact installed
root-owned release path and dedicated private state:

```sh
sudo systemctl stop bloodk8s-ha-api.service
sudo -u bloodk8s-ha -g bloodk8s-ha /usr/bin/python3 -I -B \
    /var/lib/bloodk8s-ha-release/current/scripts/api-tls-rotate.py \
    --state /var/lib/bloodk8s-ha rotate
sudo -u bloodk8s-ha -g bloodk8s-ha /usr/bin/python3 -I -B \
    /var/lib/bloodk8s-ha-release/current/scripts/api-tls-rotate.py \
    --state /var/lib/bloodk8s-ha status --min-days 30
# Refresh client pin in a private destination; umask 077 before redirection.
(umask 077; set -o noclobber; \
    sudo -u bloodk8s-ha -g bloodk8s-ha env PATH=/usr/bin:/bin BLOODK8S_STATE_DIR=/var/lib/bloodk8s-ha \
    bash /var/lib/bloodk8s-ha-release/current/scripts/kubeconfig.sh > "$HOME/bloodk8s-ha-rotated.kubeconfig")
sudo systemctl start bloodk8s-ha-api.service
```

Old leaf-pinned TLS verification must fail; fresh pinned liveness may
succeed while resource requests remain fenced on the standby. Preserve the
shared bearer policy, etcd client credentials and storage keyring. If a
candidate has additional HAProxy health/stable API SANs, use the separately
verified [HAProxy overlap-trust rotation procedure](ha-load-balancer.md)
with `prepare-ha`/`resume`, not this direct-loopback `rotate` command. Do not
modify shared API credentials or HAProxy trust as part of this sequence.

The exact packaged standby leaf lifecycle passed
[CI 53291814763](https://github.com/harchuk/bloodk8s/actions/runs/53291814763/job/165038264056):
actual live-lock refusal unchanged, dedicated non-root offline fresh
leaf/key, private mode/owner and no pending staging, old pinned TLS
certificate verification failure, new pinned live/fenced standby, unchanged
incumbent/policy/acknowledged identity and preserved auth/etcd/keyring files;
subsequent real promotion, stock kubectl and former-active fencing passed.
See [scope and evidence](benchmarks/ha-nonroot-tls-rotation-20270102.json).
The trusted release job now runs this variant in its disposable fixture;
production services are never automatically rotated by this test.

The dedicated package fixture requires disposable real systemd CI, verifies
actual native/TLS child UID, zero capabilities and NNP, and proves that the
same service uid can access an outside-state canary and UNIX sentinel socket
outside the sandbox but not in its actual mount namespace. The socket is only
an isolation sentinel, never a fake CRI. Real encrypted three-member etcd
and independently started HA peers test standby restart, actual promotion,
stock kubectl, exact UID/RV persistence, former-active restart fencing and
subsequent fresh-peer recovery. This is one isolated packaged service
participating in real API HA, not multi-VM runtime acceptance. The exact
profile qualification [run 53289289002](https://github.com/harchuk/bloodk8s/actions/runs/53289289002)
passed both package provenance and
[actual isolation job 165030286985](https://github.com/harchuk/bloodk8s/actions/runs/53289289002/job/165030286985).
See the [bounded evidence and prior failed gates](benchmarks/ha-api-systemd-isolation-20270102.json).
The hosted runner's writable `/opt` ancestor was refused rather than
modified; the dedicated immutable package path and strictly verified direct
socket mask were tested on the passing candidate. Static verification alone
is not operational evidence, and the scope does not qualify worker or
runtime service privilege separation.

## Verify, status and logs

The control-plane state remains under
`/var/lib/bloodk8s/control-plane` (mode 0700), with private credentials and
TLS files (0600). Systemd templates intentionally use this standard path.
Use a private kubeconfig, not the user's existing default configuration.

```sh
systemctl status bloodk8s.target bloodk8s-network.service \
    bloodk8s-containerd.service bloodk8s-dns.service bloodk8s-api.service

# API liveness with pinned TLS only:
sudo bash /opt/bloodk8s/current/scripts/systemd-health.sh live
# Full local readiness = authenticated /readyz + actual CRI + actual DNS query:
sudo bash /opt/bloodk8s/current/scripts/systemd-health.sh ready

umask 077
kubeconfig="$(mktemp "$HOME/bloodk8s-kubeconfig.XXXXXX")"
sudo bash /opt/bloodk8s/current/scripts/kubeconfig.sh > "$kubeconfig"
export KUBECONFIG="$kubeconfig"
kubectl get --raw /readyz
kubectl get nodes
kubectl get pods -A
kubectl get --raw /metrics
sudo crictl --runtime-endpoint unix:///run/bloodk8s/containerd.sock ps -a

sudo journalctl -u bloodk8s-api.service -u bloodk8s-containerd.service \
    -u bloodk8s-dns.service -b --no-pager
```

Only use administrative credentials in the private local context. The health
script does not expose them in command-line arguments or logs. A DNS/CRI
probe failure is an operator-visible failure even if API liveness succeeds.
Review [monitoring and alerting](https://github.com/harchuk/bloodk8s/blob/main/monitoring/README.md) and
[local API authentication](local-auth.md). Redact logs for external sharing;
runtime error details can include workload names, image references or paths.

A failed systemd start limit will not retry forever. After resolving the
underlying failure, use `sudo systemctl reset-failed bloodk8s-api.service`
(or the exact failed unit), then start that unit. Inspect dependency
failures first. Starting individual components is useful for recovery;
do not also start the manual runtime scripts.

## Stop and maintain

A control-plane-only restart is different from a whole-host restart. With
the release pointer fixed, use `sudo systemctl restart bloodk8s-api.service`
if only the API/proxy needs a restart. The runtime and DNS remain managed
separately.

For a planned full maintenance window:

```sh
sudo systemctl stop bloodk8s.target
systemctl is-active bloodk8s-api.service bloodk8s-dns.service \
    bloodk8s-containerd.service bloodk8s-network.service
# Each must be inactive before proceeding. Investigate failed stop jobs.
```

No cluster files, bridge, firewall rules, container images, or workloads
are deleted by this operation. Pod processes may continue through
containerd shim management. If workload downtime/quiescence is required,
coordinate application shutdown and resource deletion **while the control
plane and runtime are still available**, then verify actual workload
termination through the dedicated CRI socket before stopping. Do not use a
generic `killall containerd`, `crictl rm --all`, flush iptables, or remove
runtime directories as a shortcut.

## Upgrade and rollback

There is no HA or guaranteed zero-downtime upgrade. Plan a maintenance
window and use an isolated acceptance VM with a representative state
backup before updating the production deployment target.

- Build the candidate in a new immutable revision directory using the
  installation steps above (without switching `current` or copying unit
  files). Compare its storage/runtime compatibility and release notes.
- Quiesce writes as appropriate, stop the entire target, verify the four
  units are inactive and the old API's lock is released. Take a verified
  [offline state backup](state-recovery.md). Back up runtime, application
  data and any volumes separately. Control-plane backup alone is **not**
  a full cluster backup.
- Record the old release using `readlink -f /opt/bloodk8s/current`. Preserve
  both old and candidate directories, old unit files, configuration and
  runtime data. Never modify installed files in place.
- Switch the release pointer atomically only while the target is stopped.
  Use an adjacent temporary symlink; do not overwrite a non-symlink path
  or an existing staging link.

```sh
# In a root-owned directory, after all maintenance checks above.
candidate="/opt/bloodk8s/releases/REVIEWED_COMMIT"
sudo test -d "$candidate"
sudo test -L /opt/bloodk8s/current
sudo test ! -e /opt/bloodk8s/current.next
sudo test ! -L /opt/bloodk8s/current.next
sudo ln -s "$candidate" /opt/bloodk8s/current.next
sudo mv -T /opt/bloodk8s/current.next /opt/bloodk8s/current
sudo install -m 0644 "$candidate/systemd/"*.service "$candidate/systemd/bloodk8s.target" /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/bloodk8s-*.service /etc/systemd/system/bloodk8s.target
sudo systemctl daemon-reload
sudo systemctl start bloodk8s.target
sudo bash /opt/bloodk8s/current/scripts/systemd-health.sh ready
```

Check real Pods and Services, container identities, state revisions,
resource counts and logs before accepting the change. Version-specific
migration procedures, if required, must precede starting the new API.
No backwards-compatible storage migration is assumed.

If rollback is needed, stop and verify the entire target again. Restore
the old immutable pointer and old unit files using the same guarded
procedure. A binary rollback is safe **only after confirming** the old
binary can read the current state and runtime format. Otherwise use the
offline recovery procedure into a clean dedicated runtime, restoring the
approved checkpoint and application data as separate steps. Keep the
failed/new state for investigation; do not silently discard acknowledged
writes or restore a stale snapshot against live runtime objects. Recreate
client watches/informer caches if revisions rewind.

## Disable and uninstall

Stop the cluster as described above and disable the target:

```sh
sudo systemctl disable --now bloodk8s.target
sudo rm -f /etc/systemd/system/bloodk8s.target \
    /etc/systemd/system/bloodk8s-network.service \
    /etc/systemd/system/bloodk8s-containerd.service \
    /etc/systemd/system/bloodk8s-dns.service \
    /etc/systemd/system/bloodk8s-api.service
sudo systemctl daemon-reload
```

Retain versioned binaries, credentials and backups until the operator
explicitly decides what to archive or destroy. Uninstalling units does not
uninstall containerd/CNI, terminate shim workloads, or remove bridge and
iptables configuration. No automatic broad cleanup is supplied: destroy
the dedicated VM after authorized workload shutdown and data preservation,
or review each owned network/runtime resource individually. Never use
host-wide cleanup on a shared system.

## Validate packaging without changing the host

```sh
bash tests/systemd-units.sh
```

This uses `systemd-analyze verify`, Bash syntax checks and static assertions
for foreground supervision, readiness commands, state-lock entrypoint and
non-destructive stopping. The standalone systemd packaging CI workflow
runs the same checks without enabling, installing or starting units.
It does not substitute for a privileged clean-VM boot/restart/upgrade test.


### Container filesystem permissions

The dedicated containerd process uses umask 0022 so the overlay snapshotter
can create traversable workload root filesystems, including for non-root
processes. Control-plane files, runtime directory and CRI socket retain their
explicit private modes. Existing snapshots created with an earlier restrictive
runtime umask may require maintenance and workload recreation; do not
recursively chmod runtime state or snapshot directories.

## Packaged installation acceptance CI

The [release candidate workflow](https://github.com/harchuk/bloodk8s/blob/main/.github/workflows/release-candidate.yml)
now has a separate privileged systemd acceptance job after candidate build,
repeatability and checksum/SBOM validation. It downloads the exact candidate
archive from that same workflow run (not reconstructed binaries), matches
the full source commit, revalidates all packaged files, and installs the
root-owned versioned tree and its unit templates on a new GitHub-hosted
Ubuntu 24.04 VM.

The [acceptance script](https://github.com/harchuk/bloodk8s/blob/main/tests/systemd-acceptance.sh) refuses non-disposable,
non-hosted, non-Ubuntu-24.04 or non-systemd environments and existing
Bloodk8s directories, interfaces, conflicting routes, API ports and unit
files. It never runs the legacy PID-file runtime path or stops a distribution
containerd service. It exercises:

1. Boot target enablement and real foreground unit startup from the archive;
   authenticated HTTPS, CRI and cluster DNS readiness.
2. A pinned kubectl client creating two nginx replicas with actual CRI
   container and sandbox identity verification, a ClusterIP Service
   and a real BusyBox Pod proving Service DNS and HTTP to a unique marker.
3. An API-unit restart: runtime and DNS daemon PIDs do not change; actual
   Pod UIDs, sandbox/container IDs, IPs and restart counts are identical,
   with working Service DNS and traffic afterwards.
4. Deletion of test workloads and real runtime resource reclamation,
   whole target stop/start with durable default Namespace and Node UID
   preservation, then a final disabled/stopped target.

Only the exact disposable test units and synthetic objects are cleaned up.
Logs/artifacts are scoped to these units and test resources; credentials,
kubeconfig, raw runtime inspect/config data and state snapshots are not
uploaded. Runtime paths and network configuration are deliberately not
destroyed after failures; the dedicated VM is discarded. The job runs for
main pushes and explicit workflow dispatch; it is not a tag or published
release. It tests installed boot-target wiring and cold target startup,
not a kernel reboot (GitHub-hosted jobs cannot safely resume across a reboot).

The job must execute successfully before claiming packaged systemd
installation/restart acceptance. Static validation of this script or the
unit templates alone is not that evidence.

The API launcher takes the fixed per-host runtime lock before the state-directory writer lock. See [runtime ownership](runtime-owner.md) for fencing and operator maintenance limits.


## API-only standby deployment

The standard unit intentionally remains the local runtime owner. For
separate HA API replicas use `scripts/run-ha-api.sh NATIVE_PORT TLS_PORT`
with distinct private state directories, explicit HA etcd config,
distinct TLS/etcd identities, the exact same offline-provisioned API
credential policy and the same escrowed encryption keyring.
See [Control-plane HA](control-plane-ha.md). Do not launch two local
runtime-owning systemd units as a substitute for control-plane HA.
