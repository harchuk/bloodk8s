#!/usr/bin/env bash
# Provision a local self-signed TLS certificate pinned by the kubeconfig.
# Production PKI and rotation policy are distinct release gates.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
state="${BLOODK8S_STATE_DIR:-/var/lib/bloodk8s/control-plane}"
bash "$root/scripts/auth-token.sh" init
[[ ! -L "$state/tls.lock" ]] || { echo "Unsafe TLS lock file" >&2; exit 1; }
cert="$state/api.crt"
key="$state/api.key"
(
    flock -x 9
    [[ ! -e "$state/.tls-rotation" && ! -L "$state/.tls-rotation" ]] || { echo "Pending TLS rotation; stop control plane and run scripts/api-tls-rotate.py resume" >&2; exit 1; }
    if [[ ! -e "$cert" && ! -L "$cert" && ! -e "$key" && ! -L "$key" ]]; then
        tmp="$(mktemp -d -- "$state/.tls.XXXXXX")"
        trap 'rm -rf -- "$tmp"' EXIT
        openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 365 \
          -subj '/CN=bloodk8s-local' \
          -addext 'subjectAltName=IP:127.0.0.1' \
          -addext 'basicConstraints=critical,CA:FALSE' \
          -addext 'keyUsage=critical,digitalSignature,keyEncipherment' \
          -addext 'extendedKeyUsage=serverAuth' \
          -keyout "$tmp/api.key" -out "$tmp/api.crt" 2>"$tmp/openssl.log" || { cat "$tmp/openssl.log" >&2; exit 1; }
        chmod 600 "$tmp/api.key" "$tmp/api.crt"
        mv -- "$tmp/api.key" "$key"
        mv -- "$tmp/api.crt" "$cert"
    fi
    for f in "$cert" "$key"; do
        [[ -f "$f" && ! -L "$f" && "$(stat -c '%u:%a' -- "$f")" == "$EUID:600" ]] || { echo "Invalid TLS file ownership or mode" >&2; exit 1; }
    done
    openssl x509 -in "$cert" -noout -checkend 0 >/dev/null || { echo "API certificate has expired; rotate and regenerate kubeconfig" >&2; exit 1; }
    openssl verify -purpose sslserver -verify_ip 127.0.0.1 -CAfile "$cert" "$cert" >/dev/null
    cmp -s <(openssl x509 -in "$cert" -pubkey -noout) <(openssl pkey -in "$key" -pubout) || { echo "API certificate/private key mismatch" >&2; exit 1; }
) 9>>"$state/tls.lock"
