#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
# The state owner (usually root) must generate the private kubeconfig.
bash "$root/scripts/api-tls.sh"
state="${BLOODK8S_STATE_DIR:-/var/lib/bloodk8s/control-plane}"
ca="$(base64 -w0 -- "$state/api.crt")"
token="$(bash "$root/scripts/auth-token.sh" read)"
cat <<YAML
apiVersion: v1
kind: Config
clusters:
- name: bloodk8s
  cluster:
    server: https://127.0.0.1:6443
    certificate-authority-data: "$ca"
contexts:
- name: bloodk8s
  context:
    cluster: bloodk8s
    user: local
    namespace: default
current-context: bloodk8s
users:
- name: local
  user:
    token: "$token"
YAML
