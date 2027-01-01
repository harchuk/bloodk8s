#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -x .deps/blood/bin/blood ]]; then export PATH="$PWD/.deps/blood/bin:$PATH"; fi
python3 scripts/generate-openapi.py --check
blood check
blood test
(cd adapter/cri && go test ./...)
python3 -m unittest discover -s network -p "test_*.py"
bash tests/auth-files.sh
python3 -m unittest discover -s tests -p test_state_backup.py

python3 -m unittest discover -s tests -p test_tls_rotation.py
