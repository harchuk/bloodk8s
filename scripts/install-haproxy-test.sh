#!/usr/bin/env bash
# Official HAProxy 3.2 LTS source pinned by upstream SHA256. The 3.2 init-state
# fully-down feature is required; older distro packages are not substituted.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
version=3.2.31
sha=74779f18382b71097b422342cdf336bffc31a306a8934049706ba4090a17f83d
dest="${BLOODK8S_HAPROXY_TEST_DIR:-$root/.deps/haproxy-$version}"
jobs="${BLOODK8S_HAPROXY_BUILD_JOBS:-1}"
[[ "$jobs" =~ ^[1-4]$ ]] || { echo 'HAProxy build jobs must be 1–4' >&2; exit 1; }
if [[ -x "$dest/haproxy" ]] && "$dest/haproxy" -v | grep -Fq "HAProxy version $version"; then exit 0; fi
[[ ! -e "$dest" && ! -L "$dest" ]] || { echo 'HAProxy test destination already exists but is invalid' >&2; exit 1; }
mkdir -p "$(dirname "$dest")"
work="$(mktemp -d -- "$(dirname "$dest")/.haproxy-build.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT
curl --proto '=https' --tlsv1.2 -fSL --connect-timeout 15 --max-time 180 "https://www.haproxy.org/download/3.2/src/haproxy-$version.tar.gz" -o "$work/haproxy.tar.gz"
(cd "$work"; printf '%s  haproxy.tar.gz\n' "$sha" | sha256sum -c -)
tar -xzf "$work/haproxy.tar.gz" -C "$work"
(cd "$work/haproxy-$version"; make -j"$jobs" TARGET=linux-glibc USE_OPENSSL=1 USE_PCRE2=1 USE_ZLIB=1)
mkdir -m700 "$dest"
install -m700 "$work/haproxy-$version/haproxy" "$dest/haproxy"
"$dest/haproxy" -v | grep -F "HAProxy version $version"
