#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -x .deps/blood/bin/blood ]]; then export PATH="$PWD/.deps/blood/bin:$PATH"; fi
blood check
blood test
(cd adapter/cri && go test ./...)
python3 -m unittest discover -s network -p "test_*.py"
