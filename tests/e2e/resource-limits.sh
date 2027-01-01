#!/usr/bin/env bash
# Sourced by the disposable real-runtime harness; uses its kubec/cri/wait_for.
resource_limits_e2e() {
  check 'Actual container cgroup CPU and memory limits'
  kubec create -f - <<'MANIFEST'
apiVersion: v1
kind: Pod
metadata:
  name: resource-check
spec:
  containers:
  - name: runtime-limit
    image: docker.io/library/busybox:1.36.1
    command: ["sh", "-c", "sleep 3600"]
    resources:
      requests:
        cpu: 100m
        memory: 32Mi
      limits:
        cpu: 500m
        memory: 64Mi
MANIFEST
  resource_ready() {
    local id
    id="$(kubec get pod resource-check -o json | jq -er '.status.containerStatuses[] | select(.name=="runtime-limit" and .ready==true) | .containerID | ltrimstr("containerd://")')" || return 1
    runtime_running "$id"
  }
  wait_for 120 'resource-constrained actual pod Running' resource_ready
  local id pid path
  id="$(kubec get pod resource-check -o json | jq -er '.status.containerStatuses[] | select(.name=="runtime-limit") | .containerID | ltrimstr("containerd://")')"
  pid="$(cri inspect "$id" | jq -er '.info.pid | tonumber')"
  [[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 ]] || die 'invalid resource-check PID'
  grep -Fq "$id" "/proc/$pid/cgroup" || die 'resource-check PID ownership not verified'
  # Linux amd64 CI uses unified cgroup v2; on v1 require the actual runtime
  # controller mount and per-process control group rather than simulated fields.
  if [[ -f /sys/fs/cgroup/cgroup.controllers ]]; then
    path="$(awk -F: '$1=="0" && $2=="" {print $3}' "/proc/$pid/cgroup")"
    [[ "$path" == /* && "$path" != *..* ]] || die 'invalid unified cgroup path'
    [[ "$(cat "/sys/fs/cgroup$path/cpu.max")" == '50000 100000' ]] || die 'actual cgroup CPU quota differs'
    [[ "$(cat "/sys/fs/cgroup$path/memory.max")" == 67108864 ]] || die 'actual cgroup memory limit differs'
  else
    local cpu_path mem_path cpu_mount mem_mount
    cpu_path="$(awk -F: '$2 ~ /(^|,)cpu(,|$)/ {print $3}' "/proc/$pid/cgroup")"
    mem_path="$(awk -F: '$2 ~ /(^|,)memory(,|$)/ {print $3}' "/proc/$pid/cgroup")"
    cpu_mount="$(findmnt -n -t cgroup -o TARGET,OPTIONS | awk '$2 ~ /(^|,)cpu(,|$)/ {print $1;exit}')"
    mem_mount="$(findmnt -n -t cgroup -o TARGET,OPTIONS | awk '$2 ~ /(^|,)memory(,|$)/ {print $1;exit}')"
    [[ "$cpu_path" == /* && "$mem_path" == /* && "$cpu_path" != *..* && "$mem_path" != *..* && -n "$cpu_mount" && -n "$mem_mount" ]] || die 'cgroup v1 controller missing'
    [[ "$(cat "$cpu_mount$cpu_path/cpu.cfs_quota_us")" == 50000 && "$(cat "$cpu_mount$cpu_path/cpu.cfs_period_us")" == 100000 ]] || die 'actual cgroup v1 CPU limit differs'
    [[ "$(cat "$mem_mount$mem_path/memory.limit_in_bytes")" == 67108864 ]] || die 'actual cgroup v1 memory limit differs'
  fi
  echo 'PASS: actual kernel cgroup enforces 500m CPU and 64Mi memory'
  kubec delete pod resource-check --wait=false
  resource_gone() {
    runtime_pods | jq -e '[.items[]? | select(.metadata.name=="resource-check")]|length==0'
  }
  wait_for 60 'resource-constrained pod sandbox reclaimed' resource_gone
}
