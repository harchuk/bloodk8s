#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p bin
if [[ -x .deps/blood/bin/blood ]]; then export PATH="$PWD/.deps/blood/bin:$PATH"; fi
blood --version | grep -F 'blood 0.0.29'
blood pkg fetch --offline || blood pkg fetch
blood build bloodk8s.main -o "$PWD/bin/bloodk8s"
(cd adapter/cri && go build -trimpath -buildvcs=false -o "$OLDPWD/bin/blood-cri" .)

(cd adapter/cri && go build -trimpath -buildvcs=false -o "$OLDPWD/bin/blood-tls" ./cmd/tls-proxy)
