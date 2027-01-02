#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export GOTOOLCHAIN=local
if [[ "$(go env GOVERSION)" != go1.26.12 ]]; then
  echo "Required Go toolchain: 1.26.12 (https://go.dev/dl/)" >&2
  exit 1
fi
if [[ -x .deps/blood/bin/blood ]]; then export PATH="$PWD/.deps/blood/bin:$PATH"; fi
python3 scripts/generate-openapi.py --check
python3 -m unittest discover -s tests -p test_openapi_gates.py
blood check
blood test
bash scripts/generate-protobuf-schema.sh --check
(cd adapter/cri && go test ./...)
python3 -m unittest discover -s network -p "test_*.py"
bash tests/auth-files.sh
python3 -m unittest discover -s tests -p test_state_backup.py
python3 -m unittest discover -s tests -p test_remote_backup.py

python3 -m unittest discover -s tests -p test_tls_rotation.py

python3 -m unittest discover -s tests -p test_storage_keys.py
bash tests/encryption-live.sh

python3 -m unittest discover -s tests -p test_runtime_guard.py
python3 -m unittest discover -s tests -p test_local_volume.py

python3 -m unittest discover -s tests -p test_single_node_comparison.py

python3 -m unittest discover -s tests -p test_ha_transport_gate.py

python3 -m unittest discover -s tests -p test_worker_transport.py

python3 -m unittest discover -s tests -p test_worker_network.py
python3 -m unittest discover -s tests -p test_worker_network_services.py
python3 -m unittest discover -s tests -p test_worker_retained_logs.py
python3 -m unittest discover -s tests -p test_worker_lease.py
python3 -m unittest discover -s tests -p test_worker_fixture_scope.py
python3 -m unittest discover -s tests -p test_image_durability_profile.py
python3 -m unittest discover -s tests -p test_multi_vm_fixture.py

python3 -m unittest discover -s tests -p test_ha_auth_provision.py

python3 -m unittest discover -s tests -p test_ha_auth_rotate.py
