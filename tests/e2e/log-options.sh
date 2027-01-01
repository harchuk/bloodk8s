#!/usr/bin/env bash
# Sourced exclusively by the disposable rootful containerd E2E suite.
log_options_e2e() {
  check 'Real container CRI log timestamps, physical tail selection and unsupported log options'
  kubec create -f - <<'JSON'
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"log-options-probe"},"spec":{"restartPolicy":"Never","containers":[{"name":"main","image":"docker.io/library/busybox:1.36.1","command":["sh","-c","printf 'blood-log-one\\n'; sleep 1; printf 'blood-log-two\\n' >&2; sleep 1; printf 'blood-log-three\\n'"]}]}}
JSON
  log_probe_finished() {
    local pod id
    pod="$(kubec get pod log-options-probe -o json)" || return 1
    jq -e '.status.phase=="Succeeded" and .status.containerStatuses[0].state.terminated.exitCode==0' <<<"$pod" || return 1
    id="$(jq -er '.status.containerStatuses[0].containerID|ltrimstr("containerd://")' <<<"$pod")" || return 1
    cri inspect "$id" | jq -e '.status.state=="CONTAINER_EXITED" and .status.exitCode==0' || return 1
  }
  wait_for 120 'actual log probe completes via CRI with exit 0' log_probe_finished
  local id path
  id="$(kubec get pod log-options-probe -o json | jq -er '.status.containerStatuses[0].containerID|ltrimstr("containerd://")')"
  path="$(cri inspect "$id" | jq -er '.status.logPath')"
  [[ "$path" == /var/log/bloodk8s/* && -f "$path" ]] || die 'CRI log path missing or outside dedicated root'
  # Read actual CRI records as independent oracle; no synthetic log output.
  cp "$path" "$artifacts/log-options-cri.txt"
  kubec logs log-options-probe > "$artifacts/log-options-full.txt"
  kubec logs log-options-probe --tail=2 --timestamps > "$artifacts/log-options-timed.txt"
  kubec logs log-options-probe --tail=0 --timestamps > "$artifacts/log-options-empty.txt"
  kubec logs log-options-probe --tail=1 > "$artifacts/log-options-last.txt"
  python3 - "$artifacts" <<'PY'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1])
records=[]
for raw in (p/"log-options-cri.txt").read_text().splitlines():
    ts,stream,tag,msg=raw.split(" ",3)
    assert tag.split(":")[0]=="F",raw
    records.append((ts,stream,msg))
assert [r[2] for r in records]==["blood-log-one","blood-log-two","blood-log-three"],records
assert [r[1] for r in records]==["stdout","stderr","stdout"],records
def fixed(ts):
    m=re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)",ts)
    assert m,ts
    return m[1]+"."+(m[2] or "").ljust(9,"0")+("Z" if m[3] in ("+00:00","-00:00") else m[3])
assert (p/"log-options-full.txt").read_text()=="".join(r[2]+"\n" for r in records)
assert (p/"log-options-timed.txt").read_text()=="".join(fixed(r[0])+" "+r[2]+"\n" for r in records[-2:])
assert (p/"log-options-last.txt").read_text()=="blood-log-three\n"
assert not (p/"log-options-empty.txt").read_bytes()
PY
  if kubec logs log-options-probe --previous > "$artifacts/log-options-refused.txt" 2>&1; then die 'Unimplemented previous logs accepted'; fi
  grep -F 'Unsupported log option: previous' "$artifacts/log-options-refused.txt" || die 'Previous option refused for wrong reason'
  if kubec logs log-options-probe --follow > "$artifacts/log-options-refused.txt" 2>&1; then die 'Unimplemented follow logs accepted'; fi
  grep -F 'Unsupported log option: follow' "$artifacts/log-options-refused.txt" || die 'Follow option refused for wrong reason'
  kubec delete pod log-options-probe --wait=false
  log_probe_gone() { runtime_pods | jq -e '[.items[]? | select(.metadata.name=="log-options-probe")]|length==0'; }
  wait_for 60 'real log probe sandbox reclaimed' log_probe_gone
}
