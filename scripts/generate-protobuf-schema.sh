#!/usr/bin/env bash
# Rebuild the strict decoder descriptor set from exact official API modules.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
mode="${1:---check}"
[[ "$mode" == --check || "$mode" == --write ]] && [[ "$#" -le 1 ]] || { echo 'Usage: generate-protobuf-schema.sh [--check|--write]' >&2; exit 2; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
expected=46f17ec11a31c78aee697c1e588924b8a3c85d72ffbd10690f6b617a331e4bd8
archive="$work/protoc.zip"
if [[ -n "${PROTOC_ARCHIVE:-}" ]]; then
  cp -- "$PROTOC_ARCHIVE" "$archive"
else
  curl --proto '=https' -fLsS --retry 2 --max-time 120 https://github.com/protocolbuffers/protobuf/releases/download/v37.1/protoc-37.1-linux-x86_64.zip -o "$archive"
fi
printf '%s  %s\n' "$expected" "$archive" | sha256sum --check --strict
python3 - "$work" <<'PY'
import pathlib, sys, zipfile
root=pathlib.Path(sys.argv[1])
with zipfile.ZipFile(root/"protoc.zip") as z:
    (root/"protoc").write_bytes(z.read("bin/protoc"))
(root/"protoc").chmod(0o700)
PY
[[ "$("$work/protoc" --version)" == 'libprotoc 37.1' ]]
cd "$root/adapter/cri"
export GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=readonly
go mod download k8s.io/api k8s.io/apimachinery
go mod verify
mkdir -p "$work/protos/k8s.io"
for module in api apimachinery; do
  [[ "$(go list -m -f '{{.Version}}' "k8s.io/$module")" == v0.37.4 ]]
  source="$(go list -m -f '{{.Dir}}' "k8s.io/$module")"
  ln -s "$source" "$work/protos/k8s.io/$module"
done
"$work/protoc" -I "$work/protos" --include_imports --descriptor_set_out="$work/kubernetes-protobuf.pb" \
  k8s.io/apimachinery/pkg/runtime/generated.proto \
  k8s.io/api/core/v1/generated.proto \
  k8s.io/api/apps/v1/generated.proto \
  k8s.io/api/batch/v1/generated.proto \
  k8s.io/api/networking/v1/generated.proto \
  k8s.io/api/rbac/v1/generated.proto \
  k8s.io/api/authorization/v1/generated.proto
output="$root/adapter/cri/cmd/tls-proxy/kubernetes-protobuf.pb"
if [[ "$mode" == --check ]]; then
  cmp "$work/kubernetes-protobuf.pb" "$output"
else
  install -m 0644 "$work/kubernetes-protobuf.pb" "$output"
fi
sha256sum "$output"
echo 'PASS: strict Kubernetes protobuf descriptor source regeneration'
