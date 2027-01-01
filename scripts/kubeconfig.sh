#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
# The state owner (usually root) must generate the private kubeconfig.
bash "$root/scripts/api-tls.sh"
state="${BLOODK8S_STATE_DIR:-/var/lib/bloodk8s/control-plane}"
tls_port="${BLOODK8S_TLS_PORT:-6443}"
[[ "$tls_port" =~ ^[1-9][0-9]{3,4}$ ]] && (( tls_port >= 1024 && tls_port <= 65535 )) || { echo "Invalid loopback TLS port" >&2; exit 1; }
ca="$(
    {
        flock -s 9 || exit 1
        [[ ! -e "$state/.tls-rotation" && ! -L "$state/.tls-rotation" ]] || { echo "Pending TLS rotation; resume first" >&2; exit 1; }
        base64 -w0 -- "$state/api.crt"
    } 9<"$state/tls.lock"
)"
user=local
namespace=default
case "$#" in
    0) token="$(bash "$root/scripts/auth-token.sh" read)" ;;
    1) user="$1"
       grant="$(bash "$root/scripts/auth-readers.sh" read "$user")"
       read -r namespace token <<<"$grant"
       if [[ "$namespace" == - || "$namespace" == -- || "$namespace" == --- ]]; then namespace=default; fi ;;
    *) echo "Usage: $0 [reader-name]" >&2; exit 1 ;;
esac
cat <<YAML
apiVersion: v1
kind: Config
clusters:
- name: bloodk8s
  cluster:
    server: https://127.0.0.1:$tls_port
    certificate-authority-data: "$ca"
contexts:
- name: bloodk8s
  context:
    cluster: bloodk8s
    user: "$user"
    namespace: "$namespace"
current-context: bloodk8s
users:
- name: "$user"
  user:
    token: "$token"
YAML
