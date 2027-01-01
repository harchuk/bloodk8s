#!/usr/bin/env bash
# Real native filesystem/crypto test, each fixture invocation is a new process.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
mkdir -m700 "$work/source" "$work/state"
cp "$root/src/encryption.blood" "$work/source/encryption.blood"
cp "$root/tests/encryption-fixture.blood" "$work/source/encryption_fixture.blood"
cat >"$work/source/package.blood" <<'EOF'
Package { name:"bloodk8s", src:".", entry:"bloodk8s.encryption_fixture.main", toolchain:"0.0.29", deps:[] }
EOF
if [[ -x "$root/.deps/blood/bin/blood" ]]; then export PATH="$root/.deps/blood/bin:$PATH"; fi
(cd "$work/source"; git init -q; blood build bloodk8s.encryption_fixture.main -o "$work/fixture")
state="$work/state"
keys() { python3 "$root/scripts/storage-keys.py" --state-dir "$state" "$@"; }
fixture() { (cd "$state"; "$work/fixture" "$@"); }
reject() { if "$@" >"$work/rejected.out" 2>&1; then echo "Encrypted fixture unexpectedly accepted invalid input" >&2; exit 1; fi; }
keys init
fixture write
fixture read
[[ "$(stat -c '%a:%h' "$state/fixture.encrypted")" == 600:1 ]]
if grep -q 'synthetic-' "$state/fixture.encrypted"; then echo 'Plaintext in durable file' >&2; exit 1; fi
cp "$state/fixture.encrypted" "$work/first"
fixture write
cmp -s "$state/fixture.encrypted" "$work/first" && { echo 'Repeated envelope' >&2; exit 1; }
fixture read
reject fixture wrong-context
# Tamper only an authenticated ciphertext byte, preserving canonical structure.
cp "$state/fixture.encrypted" "$work/valid"
python3 - "$state/fixture.encrypted" <<'PY'
import base64,json,sys
from pathlib import Path
p=Path(sys.argv[1]); d=json.loads(p.read_text()); c=bytearray(base64.b64decode(d['ciphertext'])); c[-1] ^= 1
d['ciphertext']=base64.b64encode(c).decode(); p.write_text(json.dumps(d,separators=(',',':')))
PY
reject fixture read
cp "$work/valid" "$state/fixture.encrypted"
fixture read
keys rotate
fixture read  # old ciphertext still decrypts after rotation
fixture write
fixture read
# Create an incorrect key for the known active ID without printing it.
cp "$state/storage.keys" "$work/valid-keys"
python3 - "$state/storage.keys" <<'PY'
import base64,sys
from pathlib import Path
p=Path(sys.argv[1]); rows=p.read_bytes().splitlines(); ident=rows[0].split()[1]
for n,row in enumerate(rows[1:],1):
    i,key=row.split(); raw=bytearray(base64.b64decode(key)); raw[0]^=1
    if i==ident: rows[n]=i+b' '+base64.b64encode(raw)
p.write_bytes(b'\n'.join(rows)+b'\n')
PY
reject fixture read
cp "$work/valid-keys" "$state/storage.keys"
fixture read
mv "$state/storage.keys" "$work/absent-keys"
reject fixture read
mv "$work/absent-keys" "$state/storage.keys"
fixture read
chmod 644 "$state/storage.keys"
reject fixture read
chmod 600 "$state/storage.keys"
fixture read
printf 'PASS: native AES-GCM durable record/journal, restart, nonce diversity, corruption, context, wrong/missing/insecure key, rotation\n'
