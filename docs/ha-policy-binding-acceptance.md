# Durable HA client-policy binding acceptance

The API-only HA writer's exact shared private authentication policy is
bound to an unleased durable etcd key, `control-plane-auth-sha256`, separate
from the leased writer epoch and the durable HA mode key. Equal local
credential policies are necessary but not sufficient: an internally valid
yet different policy must not become a writer even if the actual epoch has
expired or been released. The digest and all credentials remain private;
no raw digest or token is published in evidence.

`tests/ha-policy-binding-live.py` uses actual two-replica API instances,
three real authenticated encrypted etcd members and an independent scoped
etcd witness. There are two independent scenarios per storage layout:

1. **Fresh:** verify actual initial storage key create revision and HA
   mode/digest modification revisions are the same etcd transaction;
   validate correct nonleased digest against exact private local policy in
   memory. After graceful lease release, exact-policy standby must acquire
   actual owner and perform a real API write/read while the durable digest
   revision remains unchanged.
2. **Migration + mismatch:** use a separately preserved, verified actual old
   HA executable and scripts (before durable policy binding) to create
   real encrypted state, acknowledged namespaced resources and journal.
   Stop all owners. The new executable must keep an exact-policy candidate
   live but fenced while the old prefix is unbound, and actual remote
   key/value/mod-revision vector must remain byte-identical across polling.
   Bind offline through `ha-auth-provision.py bind`, which invokes the new
   native verifier and one exact-data/mode/absent-owner CAS, not a direct
   manual modification of etcd. Verify only one nonleased digest key is
   added, all old encrypted key/value/mod revisions unchanged, and a retry
   does not rewrite it. Prepare a separate, legitimately valid local but
   intentionally different administrator/leader policy + matching local
   digest through the real offline helper, same encrypted storage keyring
   and different scoped etcd account. Before any new writer exists it
   remains live503 for repeated actual polling intervals, with no local
   owner/pending files and no change to the full actual remote vector.
   Exact-policy candidate then acquires owner, preserves acknowledged old
   resource UID/resourceVersion and journal replay, and writes a new
   resource. Wrong policy remains denied read/watch/write and cannot revoke
   correct owner. Wrong administrator and leader credentials are also
   independently refused when used directly against the actual correct
   active TLS API. Digest must survive final real lease release.

Both snapshot-v2 and records-v1 cases are exercised independently. The
fixture requires a disposable API-only host without the dedicated runtime
socket, verified pinned old and new native builds, and pinned etcd/kubectl.
Use the old artifact with its matching old launcher, auth and fixture
scripts; the new artifact must have matching native/transport binaries and
new offline binding helper. Do not use a previously initialized local
production state directory.

```sh
BLOODK8S_HA_TEST_DISPOSABLE=1 \
  BLOODK8S_ETCD_TEST_DIR="$PWD/.deps/etcd" \
  BLOODK8S_ETCD_TEST_TMPDIR="$PWD/.deps/ha-test-tmp" \
  KUBECTL=/path/to/verified/kubectl \
  python3 tests/ha-policy-binding-live.py \
    --old-root /path/to/verified/old-HA-artifact-checkout \
    --layout both --scenario both
```

`--scenario fresh` does not require the old checkout. A successful result
contains no path, credential or digest values. Failure is nonzero, no
successful placeholder. This is durable policy binding/migration evidence
only: no online credential rotation, actual runtime failover or multi-host
load-balancer claim. Coordinated offline policy rotation and repeated
old-policy rejection are independent future acceptance gates.


## Actual measured acceptance (2027-01-01)

| Storage | Fresh same initial transaction + exact takeover | Old prefix bind and wrong-policy refusal |
|---|---|---|
| records-v1 | PASS | PASS |
| snapshot-v2 | PASS | PASS |

All four scenarios ran with real encrypted/authenticated three-member etcd
and native TLS API instances. Both initial storage creation revisions were
exactly the real nonleased mode and policy marker transaction revision.
Both old-prefix migrations verified one added unleased digest key only;
all old encrypted key/value/mod-revision entries remained exactly equal
(including previous history), and retry did not rewrite the digest.
In both layouts the unbound prefix refused activation, locally valid wrong
policy refused takeover while the actual leased epoch was absent and left
all remote values unchanged, correct shared policy took ownership and
preserved old anchor/acknowledged UID/RV plus both verified journal events
with zero loss/duplicates. Wrong-policy admin/leader credentials were
refused by the real active TLS API and its contender still could not read,
watch, write or revoke the active lease. Both correct policy digests
survived graceful lease release. The real exact authenticated leader
response body `ok` and Content-Length=2 with no-store were verified on
both migrated active instances.

[Raw evidence and old/new binary SHA-256](benchmarks/ha-policy-binding-20270101.json).
No policy digest, credential, private key or exact state path is published.
These four successful API-only tests do not measure production LB latency,
physical-host/runtime HA, or coordinated credential rotation.
