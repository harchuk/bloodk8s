#!/usr/bin/env bash
# Sourced by the disposable real-runtime harness. No host security changes.
security_context_e2e() {
  check 'Actual restrictive workload security context'
  kubec create -f - <<'MANIFEST'
apiVersion: v1
kind: Pod
metadata:
  name: security-runtime
spec:
  securityContext:
    runAsUser: 10001
    runAsGroup: 10002
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: secure
    image: docker.io/library/busybox:1.36.1
    command: ["sh", "-c", "exec sleep 3600"]
    securityContext:
      allowPrivilegeEscalation: false
      privileged: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
MANIFEST
  security_ready() {
    local id
    id="$(kubec get pod security-runtime -o json | jq -er '.status.containerStatuses[] | select(.name=="secure" and .ready==true) | .containerID | ltrimstr("containerd://")')" || return 1
    runtime_running "$id"
  }
  wait_for 120 'actual nonroot hardened pod Running' security_ready
  local id pid
  id="$(kubec get pod security-runtime -o json | jq -er '.status.containerStatuses[] | select(.name=="secure") | .containerID | ltrimstr("containerd://")')"
  pid="$(cri inspect "$id" | jq -er '.info.pid | tonumber')"
  [[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 ]] || die 'invalid security runtime PID'
  grep -Fq "$id" "/proc/$pid/cgroup" || die 'security-check PID ownership not verified'
  # Kernel observations on the real container process, not desired JSON.
  awk '$1=="Uid:" {ok=($2==10001 && $3==10001 && $4==10001 && $5==10001)} END {exit !ok}' "/proc/$pid/status" || die 'UID not enforced'
  awk '$1=="Gid:" {ok=($2==10002 && $3==10002 && $4==10002 && $5==10002)} END {exit !ok}' "/proc/$pid/status" || die 'GID not enforced'
  awk '$1=="NoNewPrivs:" {ok=($2==1)} END {exit !ok}' "/proc/$pid/status" || die 'NO_NEW_PRIVS not enforced'
  awk '$1=="CapEff:" {ok=($2 ~ /^0+$/)} END {exit !ok}' "/proc/$pid/status" || die 'effective capabilities not dropped'
  awk '$1=="CapBnd:" {ok=($2 ~ /^0+$/)} END {exit !ok}' "/proc/$pid/status" || die 'bounding capabilities not dropped'
  awk '$1=="Seccomp:" {ok=($2==2)} END {exit !ok}' "/proc/$pid/status" || die 'runtime default seccomp filter not enforced'
  awk '$5=="/" {n=split($6,a,","); for(i=1;i<=n;i++) if(a[i]=="ro") ok=1} END {exit !ok}' "/proc/$pid/mountinfo" || die 'actual container root mount is not readonly'
  cri exec --sync --timeout 10 "$id" sh -c 'test "$(id -u)" = 10001 && test "$(id -g)" = 10002 && ! touch /tmp/bloodk8s-readonly-check' || die 'actual container identity or readonly write check failed'
  echo 'PASS: actual kernel UID/GID, no-new-privileges, dropped capabilities, seccomp filter and read-only root filesystem'
  kubec delete pod security-runtime --wait=false
  security_gone() {
    runtime_pods | jq -e '[.items[]? | select(.metadata.name=="security-runtime")]|length==0'
  }
  wait_for 60 'hardened runtime pod sandbox reclaimed' security_gone
}
