#!/usr/bin/env bash
# Install the pinned official Linux amd64 etcd binaries for disposable tests.
set -euo pipefail
version=v3.6.18
archive_sha=3482439e0971c6f538b477356fc86825c3a792d2a8d5e67b15550b552e35f3cb
etcd_sha=1512036baf5eef8b27de26a7780abb82a41e44084804a0c76dc5c0cc941d34c3
ctl_sha=f390e54d51a7650819b69c1cb4a97379be8429ba2d7989ce30aa8d6b8129254e
root="$(cd "$(dirname "$0")/.." && pwd)"
dest="${BLOODK8S_ETCD_TEST_DIR:-$root/.deps/etcd}"
[[ "$(uname -s):$(uname -m)" == Linux:x86_64 ]] || { echo "Linux amd64 required" >&2; exit 1; }
verified() {
    [[ -f "$dest/etcd" && ! -L "$dest/etcd" && -x "$dest/etcd" &&
       -f "$dest/etcdctl" && ! -L "$dest/etcdctl" && -x "$dest/etcdctl" ]] &&
    printf '%s  %s\n%s  %s\n' "$etcd_sha" "$dest/etcd" "$ctl_sha" "$dest/etcdctl" | sha256sum -c --strict >/dev/null
}
if verified; then printf '%s\n' "$dest"; exit 0; fi
umask 077
stage="$(mktemp -d)"
trap 'rm -rf -- "$stage"' EXIT
base="etcd-$version-linux-amd64"
archive="$base.tar.gz"
curl --proto '=https' --tlsv1.2 -fLsS --retry 2 --connect-timeout 15 --max-time 300 \
    "https://github.com/etcd-io/etcd/releases/download/$version/$archive" -o "$stage/$archive"
printf '%s  %s\n' "$archive_sha" "$stage/$archive" | sha256sum -c --strict
tar --no-same-owner --strip-components=1 -xzf "$stage/$archive" -C "$stage" "$base/etcd" "$base/etcdctl"
mkdir -p -- "$dest"
install -m 0755 -- "$stage/etcd" "$dest/etcd"
install -m 0755 -- "$stage/etcdctl" "$dest/etcdctl"
verified
"$dest/etcd" --version
