#!/usr/bin/env bash
# Root-only acceptance test of an already built candidate on a fresh GitHub
# hosted Ubuntu 24.04 VM. This never operates on an existing cluster/host.
set +x
set -Eeuo pipefail
umask 077
die(){ echo "FAIL: $*" >&2; exit 1; }
check(){ printf '\n==> %s\n' "$*"; }

[[ "${BLOODK8S_SYSTEMD_DISPOSABLE:-}" == 1 &&
   "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
   "$EUID" == 0 && "$(uname -s):$(uname -m)" == Linux:x86_64 &&
   "$(cat /proc/1/comm)" == systemd ]] ||
    die 'Requires an explicitly authorized fresh GitHub-hosted Linux amd64 systemd runner'
source /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 ]] || die 'Requires Ubuntu 24.04'
[[ $# == 1 ]] || die 'Usage: systemd-acceptance.sh verified-candidate.tar.gz'
repo="$(cd "$(dirname "$0")/.." && pwd)"
archive="$(realpath -- "$1")"
[[ -f "$archive" && "$archive" =~ /bloodk8s-([0-9a-f]{12})-linux-amd64\.tar\.gz$ ]] || die 'Invalid candidate'
top="$(basename "$archive" .tar.gz)"
expected_commit="${GITHUB_SHA:-}"
[[ "$expected_commit" =~ ^[0-9a-f]{40}$ ]] || die 'Missing CI source commit'
artifacts="${BLOODK8S_SYSTEMD_ARTIFACTS:?Set a new diagnostics directory}"
[[ -d "$artifacts" && ! -L "$artifacts" && -z "$(ls -A "$artifacts")" ]] || die 'Diagnostics directory must exist, be empty and not a symlink'
artifacts="$(realpath -- "$artifacts")"
units=(bloodk8s-network.service bloodk8s-containerd.service bloodk8s-dns.service bloodk8s-api.service bloodk8s.target)
immutable_profile="${BLOODK8S_SYSTEMD_IMMUTABLE_ROOT:-0}"
[[ "$immutable_profile" == 0 || "$immutable_profile" == 1 ]] || die 'Invalid explicit profile selector'
release_parent=/opt/bloodk8s
unit_subdir=packaging/systemd
trust_dir=/etc/bloodk8s-root-profile
if [[ "$immutable_profile" == 1 ]]; then
    release_parent=/var/lib/bloodk8s-root-release
    unit_subdir=packaging/systemd/root-immutable
fi
for path in /opt/bloodk8s /var/lib/bloodk8s /run/bloodk8s /usr/local/lib/bloodk8s /var/log/bloodk8s /var/lib/bloodk8s-root-release "$trust_dir"; do
    [[ ! -e "$path" && ! -L "$path" ]] || die "Refusing existing dedicated path $path"
done
for unit in "${units[@]}"; do
    [[ ! -e "/etc/systemd/system/$unit" && ! -L "/etc/systemd/system/$unit" ]] || die "Refusing existing unit $unit"
    if systemctl cat "$unit" >/dev/null 2>&1; then die "Refusing already installed unit $unit"; fi
done
if ip link show blood0 >/dev/null 2>&1; then die 'Dedicated interface already exists'; fi
python3 - <<'PY'
import ipaddress, socket, subprocess
restricted = [ipaddress.ip_network(x) for x in ("10.244.0.0/24","10.96.0.0/24")]
for line in subprocess.check_output(["ip","-4","route","show","table","all"],text=True).splitlines():
    # Reject any conflicting explicit route, including local and broadcast
    # entries. A default/0 route is expected and not an overlap conflict.
    for token in line.split()[:2]:
        try: net=ipaddress.ip_network(token,strict=False)
        except ValueError: continue
        if net.version==4 and net.prefixlen and any(net.overlaps(x) for x in restricted):
            raise SystemExit("Conflicting dedicated CIDR route: "+str(net))
for port in (8080,6443):
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        s.bind(("127.0.0.1",port))
PY

# Verify the exact archive and sidecars before root extraction. This verifier
# does not execute binaries; the upstream package job already smoke-tested
# the candidate and checked its CycloneDX schema.
python3 "$repo/scripts/verify-release.py" "$archive"
work="$(mktemp -d /tmp/bloodk8s-systemd-install.XXXXXX)"
release=''
installed=()
target_owned=0
started=0
kubeconfig="$work/kubeconfig"
endpoint=unix:///run/bloodk8s/containerd.sock
export KUBECONFIG="$kubeconfig"
export BLOODK8S_STATE_DIR=/var/lib/bloodk8s/control-plane
kubec(){ "$work/kubectl" --kubeconfig="$kubeconfig" --request-timeout=15s "$@"; }
cri(){ crictl --runtime-endpoint="$endpoint" --image-endpoint="$endpoint" "$@"; }

# Scope diagnostics and cleanup to the units and resources this run owns.
# Never upload kubeconfig, auth files, TLS keys, snapshots, raw runtime
# inspect payloads or the host's unrestricted system journal.
finish(){
    local rc=$?
    trap - EXIT
    set +e
    if ((target_owned)); then
        systemctl status "${units[@]}" --no-pager > "$artifacts/unit-status.txt" 2>&1
        journalctl --no-pager -b -n 400 \
            -u bloodk8s-network.service -u bloodk8s-containerd.service \
            -u bloodk8s-dns.service -u bloodk8s-api.service > "$artifacts/unit-journal.txt" 2>&1
    fi
    if [[ -x "$work/kubectl" && -f "$kubeconfig" ]] && ((rc && started)); then
        kubec get pods,deployments,services -n default -o wide > "$artifacts/final-api-failure.txt" 2>&1
        # Only the exact synthetic objects created below in this fresh
        # cluster. Normal success already proves runtime resources gone.
        kubec delete service systemd-nginx --ignore-not-found --wait=false >/dev/null 2>&1
        kubec delete deployment systemd-nginx --ignore-not-found --wait=false >/dev/null 2>&1
        kubec delete pod systemd-probe --ignore-not-found --wait=false >/dev/null 2>&1
    fi
    if ((rc && started)) && command -v crictl >/dev/null; then
        cri pods -o json | jq '[.items[]? | {id,state,metadata}]' > "$artifacts/runtime-pods-failure.json" 2>/dev/null
        cri ps -a -o json | jq '[.containers[]? | {id,podSandboxId,state,metadata}]' > "$artifacts/runtime-containers-failure.json" 2>/dev/null
    fi
    if ((target_owned)); then
        systemctl stop bloodk8s.target >/dev/null 2>&1
        # Explicit named fallback for partial startup/stop failures, never
        # the distro containerd or unrelated system services.
        systemctl stop bloodk8s-api.service bloodk8s-dns.service \
            bloodk8s-containerd.service bloodk8s-network.service >/dev/null 2>&1
        systemctl disable bloodk8s.target >/dev/null 2>&1
    fi
    for path in "${installed[@]}"; do rm -f -- "$path"; done
    if (( ${#installed[@]} )); then systemctl daemon-reload; fi
    rm -rf -- "$work"
    # The runner is discarded: deliberately do not rm runtime/state paths or
    # flush host networking, especially after a failed workload cleanup.
    find "$artifacts" -maxdepth 1 -type f -exec chmod 0644 {} +
    if ((rc)); then echo 'FAIL: packaged systemd acceptance; see scoped diagnostics' >&2; fi
    exit "$rc"
}
trap finish EXIT
trap 'exit 1' INT TERM

wait_for(){
    local seconds=$1 label=$2 end
    shift 2
    end=$((SECONDS+seconds))
    until "$@" >/dev/null 2>&1; do
        if ((SECONDS>=end)); then
            "$@" > "$artifacts/last-check.txt" 2>&1 || true
            die "timeout waiting for $label"
        fi
        sleep 2
    done
    echo "PASS: $label"
}

check 'Extract and install the verified candidate'
tar --no-same-owner --same-permissions -xzf "$archive" -C "$work"
stage="$work/$top"
jq -e --arg commit "$expected_commit" '.source_commit==$commit and .target=="linux/amd64"' "$stage/build-info.json" >/dev/null || die 'candidate does not match this CI commit'
(cd "$stage" && sha256sum --check --strict MANIFEST.sha256) > "$artifacts/package-digests.txt"
install -d -m 0755 "$release_parent/releases"
release="$release_parent/releases/$expected_commit"
mv -T "$stage" "$release"
[[ -z "$(find "$release" -xdev \( ! -user root -o -perm /022 \) -print -quit)" ]] || die 'release contains non-root-owned or writable files'
ln -s "$release" "$release_parent/current"
if [[ "$immutable_profile" == 1 ]]; then
    # Provision independently trusted checker and external pin from the
    # archive already verified above. No legacy /opt unit is installed.
    install -d -o root -g root -m 0755 "$trust_dir"
    install -o root -g root -m 0644 "$release/scripts/root-release-preflight.py" "$trust_dir/release-preflight.py"
    jq -n --arg commit "$expected_commit" --arg digest "$(sha256sum "$release/MANIFEST.sha256" | cut -d' ' -f1)" \
        '{commit:$commit,manifestSha256:$digest}' > "$trust_dir/release-pin.json"
    chmod 0600 "$trust_dir/release-pin.json"
    /usr/bin/python3 -I -B "$trust_dir/release-preflight.py"
    # Tamper only owned fixture files. The external trust pin cannot be
    # self-authorized by modifying the package tree or its manifest.
    cp -p "$trust_dir/release-pin.json" "$work/verified-root-pin.json"
    jq '.manifestSha256="0000000000000000000000000000000000000000000000000000000000000000"' "$work/verified-root-pin.json" > "$trust_dir/release-pin.json"
    if /usr/bin/python3 -I -B "$trust_dir/release-preflight.py" >/dev/null 2>&1; then die 'changed external manifest pin accepted'; fi
    install -o root -g root -m 0600 "$work/verified-root-pin.json" "$trust_dir/release-pin.json"
    cp -p "$release/README.md" "$work/verified-root-readme"
    printf '\nfixture-only change\n' >> "$release/README.md"
    if /usr/bin/python3 -I -B "$trust_dir/release-preflight.py" >/dev/null 2>&1; then die 'changed listed release file accepted'; fi
    rm -- "$release/README.md"
    ln -s "$work/verified-root-readme" "$release/README.md"
    if /usr/bin/python3 -I -B "$trust_dir/release-preflight.py" >/dev/null 2>&1; then die 'linked listed release file accepted'; fi
    rm -- "$release/README.md"
    install -o root -g root -m 0644 "$work/verified-root-readme" "$release/README.md"
    # Extra file is not authorized by an otherwise valid external digest.
    printf 'fixture-only\n' > "$release/.unlisted-fixture"
    if /usr/bin/python3 -I -B "$trust_dir/release-preflight.py" >/dev/null 2>&1; then die 'unlisted root release file accepted'; fi
    rm -- "$release/.unlisted-fixture"
    /usr/bin/python3 -I -B "$trust_dir/release-preflight.py"
fi
for unit in "${units[@]}"; do
    install -m 0644 "$release/$unit_subdir/$unit" "/etc/systemd/system/$unit"
    installed+=("/etc/systemd/system/$unit")
done
target_owned=1
systemd-analyze verify --man=no "${installed[@]}"
systemctl daemon-reload

if [[ "$immutable_profile" == 1 ]]; then
    check 'Root immutable profile denies a changed independently trusted checker and unsafe fixture-owned release ancestor before runtime preparation'
    verify_no_preparation(){
        if ip link show blood0 >/dev/null 2>&1; then die 'root prelaunch refusal created interface'; fi
        [[ ! -e /run/bloodk8s && ! -L /run/bloodk8s && ! -e /var/lib/bloodk8s && ! -L /var/lib/bloodk8s ]] || die 'root prelaunch refusal created runtime state'
        [[ "$(systemctl show bloodk8s-network.service --property=ExecMainPID --value)" == 0 ]] || die 'root prelaunch refusal entered payload'
    }
    printf '\n# fixture-only alteration\n' >> "$trust_dir/release-preflight.py"
    if systemctl start bloodk8s-network.service >/dev/null 2>&1; then die 'changed independent checker executed'; fi
    journalctl --no-pager -u bloodk8s-network.service -n 30 -o cat | grep -Fq 'independent root checker digest mismatch' || die 'missing exact checker digest refusal'
    verify_no_preparation
    install -o root -g root -m 0644 "$release/scripts/root-release-preflight.py" "$trust_dir/release-preflight.py"
    systemctl reset-failed bloodk8s-network.service
    # Only the NEW dedicated fixture-owned prefix, never /var/lib or /opt.
    chmod 0775 "$release_parent"
    if systemctl start bloodk8s-network.service >/dev/null 2>&1; then die 'unsafe root release ancestor accepted'; fi
    chmod 0755 "$release_parent"
    journalctl --no-pager -u bloodk8s-network.service -n 30 -o cat | grep -Fq 'ROOT RELEASE preflight refused: unsafe root release or trust ancestor' || die 'missing exact release ancestor refusal'
    verify_no_preparation
    systemctl reset-failed bloodk8s-network.service
    /usr/bin/python3 -I -B "$trust_dir/release-preflight.py"
    echo 'PASS: actual trusted unit denied checker tamper and writable fixture-owned root release ancestor without runtime resources'
fi

# Pin the tested kubectl without replacing any system kubectl. Runtime setup
# installs only missing distro tools and dedicated CNI/CoreDNS under the
# Bloodk8s path; it never starts the legacy PID-file runtime mode.
curl --proto '=https' -fLsS --retry 2 --max-time 120 https://dl.k8s.io/release/v1.30.0/bin/linux/amd64/kubectl -o "$work/kubectl"
(cd "$work" && printf '7c3807c0f5c1b30110a2ff1e55da1d112a6d0096201f1beb81b269f582b5d1c5  kubectl\n' | sha256sum --check --strict)
chmod 0755 "$work/kubectl"
"$work/kubectl" version --client
bash "$release/scripts/setup-runtime.sh" install

check 'Enable systemd boot target and start its real foreground services'
systemctl enable bloodk8s.target
[[ "$(systemctl is-enabled bloodk8s.target)" == enabled ]] || die 'boot target not enabled'
systemctl start bloodk8s.target
started=1
for unit in "${units[@]}"; do systemctl is-active --quiet "$unit" || die "$unit not active"; done
bash "$release/scripts/kubeconfig.sh" > "$kubeconfig"
chmod 600 "$kubeconfig"
kubec config view --raw -o json | jq -e '.clusters|length==1 and .[0].cluster.server=="https://127.0.0.1:6443" and (.[0].cluster."certificate-authority-data"|length>0)' >/dev/null || die 'refusing non-local kubeconfig'

ready(){ bash "$release/scripts/systemd-health.sh" ready; }
wait_for 90 'actual HTTPS API, CRI runtime and CoreDNS ready' ready
kubec get --raw /livez
kubec get nodes -o json | jq -e '.items|length==1 and any(.[0].status.conditions[];.type=="Ready" and .status=="True")' >/dev/null
cri version | tee "$artifacts/cri-version.txt"
cri info | jq -e '[.status.conditions[]|select(.type=="RuntimeReady" or .type=="NetworkReady")]|length==2 and all(.[];.status==true)' >/dev/null
cri pods -o json | jq -e '(.items // [])|length==0' >/dev/null || die 'initial dedicated runtime not empty'
cri ps -a -o json | jq -e '(.containers // [])|length==0' >/dev/null || die 'initial dedicated containers not empty'
default_uid="$(kubec get namespace default -o json | jq -er '.metadata.uid')"
node_uid="$(kubec get node bloodk8s -o json | jq -er '.metadata.uid')"

# Real identity tuples: the API reports running containers and sandbox IPs;
# CRI independently confirms each actual container and each owned sandbox.
runtime_identity(){
    local list rows name uid cid ip restarts sid actual
    list="$(kubec get pods -l app=systemd-nginx -o json)" || return 1
    jq -e '.items|length==2 and all(.[];.status.phase=="Running" and
      .spec.nodeName=="bloodk8s" and (.status.podIP|length)>0 and
      (.status.containerStatuses|length==1) and
      .status.containerStatuses[0].ready==true and
      (.status.containerStatuses[0].containerID|startswith("containerd://")))' <<< "$list" >/dev/null || return 1
    rows="$(jq -r '.items|sort_by(.metadata.name)[]|[.metadata.name,.metadata.uid,.status.containerStatuses[0].containerID,.status.podIP,.status.containerStatuses[0].restartCount]|@tsv' <<< "$list")"
    while IFS=$'\t' read -r name uid cid ip restarts; do
        [[ -n "$uid" && -n "$cid" && -n "$ip" ]] || return 1
        cid="${cid#containerd://}"
        actual="$(cri inspect "$cid")" || return 1
        jq -e --arg cid "$cid" --arg uid "$uid" '
          .status.id==$cid and .status.state=="CONTAINER_RUNNING" and .status.labels["io.kubernetes.pod.uid"]==$uid' <<< "$actual" >/dev/null || return 1
        sid="$(cri pods -o json | jq -er --arg uid "$uid" '[.items[]?|select(.metadata.uid==$uid and .state=="SANDBOX_READY")]|if length==1 then .[0].id else error("sandbox count") end')" || return 1
        cri inspectp "$sid" | jq -e --arg ip "$ip" '.status.network.ip==$ip' >/dev/null || return 1
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$uid" "$sid" "$cid" "$ip" "$restarts"
    done <<< "$rows"
}

check 'Create real nginx Deployment, wait for actual containers and expose Service'
kubec create deployment systemd-nginx --image=docker.io/library/nginx:1.28-alpine --replicas=2
wait_for 240 'two actual nginx Pods and CRI sandbox identities' runtime_identity
before="$(runtime_identity)"
printf '%s\n' "$before" > "$artifacts/identity-before.tsv"
marker="bloodk8s-systemd-$expected_commit"
while IFS=$'\t' read -r name uid sid cid ip restarts; do
    cri exec --sync --timeout 10 "$cid" sh -c 'printf "%s" "$1" >/usr/share/nginx/html/bloodk8s-systemd.txt' _ "$marker"
done <<< "$before"
kubec expose deployment systemd-nginx --port=80
cat <<'YAML' | kubec create -f -
apiVersion: v1
kind: Pod
metadata:
  name: systemd-probe
  namespace: default
spec:
  restartPolicy: Always
  containers:
    - name: probe
      image: docker.io/library/busybox:1.36.1
      command: ["sh", "-c", "sleep 1800"]
YAML
probe_running(){
    local cid
    cid="$(kubec get pod systemd-probe -o json | jq -er 'select(.status.phase=="Running" and .status.containerStatuses[0].ready==true)|.status.containerStatuses[0].containerID')" || return 1
    cid="${cid#containerd://}"
    cri inspect "$cid" | jq -e '.status.state=="CONTAINER_RUNNING"' >/dev/null || return 1
    printf '%s\n' "$cid"
}
wait_for 180 'actual DNS/HTTP probe container Running' probe_running
probe_id="$(probe_running)"
service_ip="$(kubec get service systemd-nginx -o json | jq -er '.spec.clusterIP')"
service_name=systemd-nginx.default.svc.cluster.local
service_dns(){
    local result
    result="$(cri exec --sync --timeout 10 "$probe_id" nslookup "$service_name" 10.244.0.1)" || return 1
    printf '%s\n' "$result" | grep -Fq -- "$service_ip" || return 1
    printf '%s\n' "$result"
}
service_http(){
    local result
    result="$(cri exec --sync --timeout 10 "$probe_id" sh -c 'wget -Y off -T 5 -q -O - "http://$1/bloodk8s-systemd.txt"' _ "$service_name")" || return 1
    [[ "$result" == "$marker" ]]
}
wait_for 90 'real in-Pod DNS resolves the Service IP' service_dns
service_dns > "$artifacts/service-dns-before.txt"
wait_for 90 'real Service HTTP returns the unique nginx marker' service_http

check 'Restart the packaged API unit without restarting runtime/DNS'
api_pid="$(systemctl show -p MainPID --value bloodk8s-api.service)"
cri_pid="$(systemctl show -p MainPID --value bloodk8s-containerd.service)"
dns_pid="$(systemctl show -p MainPID --value bloodk8s-dns.service)"
for p in "$api_pid" "$cri_pid" "$dns_pid"; do [[ "$p" =~ ^[1-9][0-9]*$ ]] || die 'missing service main PID'; done
systemctl restart bloodk8s-api.service
wait_for 120 'API readiness recovered after systemd restart' ready
wait_for 120 'actual nginx Pods still Running after restart' runtime_identity
[[ "$(systemctl show -p MainPID --value bloodk8s-api.service)" != "$api_pid" ]] || die 'API process did not restart'
[[ "$(systemctl show -p MainPID --value bloodk8s-containerd.service)" == "$cri_pid" &&
   "$(systemctl show -p MainPID --value bloodk8s-dns.service)" == "$dns_pid" ]] || die 'API restart restarted unrelated runtime/DNS daemons'
after="$(runtime_identity)"
printf '%s\n' "$after" > "$artifacts/identity-after.tsv"
[[ "$before" == "$after" ]] || die 'Pod UID, actual sandbox/container ID, IP or restart count changed across API restart'
[[ "$(probe_running)" == "$probe_id" ]] || die 'probe runtime changed across API restart'
wait_for 60 'Service DNS preserved after API restart' service_dns
wait_for 60 'Service HTTP reaches same actual restored Pods' service_http

check 'Delete synthetic resources and prove dedicated CRI cleanup'
kubec delete service systemd-nginx
kubec delete deployment systemd-nginx --wait=false
kubec delete pod systemd-probe --wait=false
reclaimed(){
    cri pods -o json | jq -e '(.items // [])|length==0' >/dev/null &&
    cri ps -a -o json | jq -e '(.containers // [])|length==0' >/dev/null &&
    kubec get pods -A -o json | jq -e '.items|length==0' >/dev/null &&
    kubec get deployments,replicasets,services -n default -o json | jq -e '.items|length==0' >/dev/null
}
wait_for 180 'all test API and actual runtime resources reclaimed' reclaimed
cri pods -o json | jq '[.items[]? | {id,state,metadata}]' > "$artifacts/runtime-pods-reclaimed.json"
cri ps -a -o json | jq '[.containers[]? | {id,podSandboxId,state,metadata}]' > "$artifacts/runtime-containers-reclaimed.json"

inactive_all(){
    local unit
    for unit in "${units[@]}"; do
        [[ "$(systemctl show -p ActiveState --value "$unit")" == inactive ]] || return 1
    done
    return 0
}
check 'Stop and cold-start the enabled systemd target, keeping state'
systemctl stop bloodk8s.target
wait_for 40 'all dedicated units inactive after target stop' inactive_all
systemctl start bloodk8s.target
for unit in "${units[@]}"; do systemctl is-active --quiet "$unit" || die "$unit not active after cold start"; done
wait_for 120 'actual readiness after target cold start' ready
[[ "$(kubec get namespace default -o json | jq -er '.metadata.uid')" == "$default_uid" &&
   "$(kubec get node bloodk8s -o json | jq -er '.metadata.uid')" == "$node_uid" ]] || die 'durable control-plane identity lost during target restart'
reclaimed || die 'cold start recreated deleted workload resources'
kubec get pods,deployments,services -n default -o wide > "$artifacts/final-api.txt"

check 'Stop and disable dedicated target'
systemctl stop bloodk8s.target
wait_for 40 'all dedicated units inactive after final stop' inactive_all
systemctl disable bloodk8s.target
[[ "$(systemctl is-enabled bloodk8s.target 2>/dev/null || true)" == disabled ]] || die 'target still enabled'
printf 'PASS: verified candidate installation, boot-target enable/start, real nginx/Service/CRI/DNS, API restart identity, cleanup, cold target restart and final stop\n' | tee "$artifacts/result.txt"
