# Private active-only TLS endpoint (HAProxy)

The control-plane HA role gate and fenced etcd writer remain authoritative. This optional standard HAProxy 3.2 LTS transport gives clients one stable **private** TLS endpoint without copying candidate private keys, terminating normal API TLS, forwarding node identity headers, or sharing an administrator token with the load balancer. It does not replace native owner fencing. A TLS connection goes to a candidate only when exactly one candidate is currently marked healthy by authenticated leader probes; otherwise a distinct, local TLS responder returns Kubernetes-style HTTP 503 with `Cache-Control: no-store` and `Retry-After: 1`.

The health observation is asynchronous. A 3-second cadence and 5-second response deadline deliberately bound probe load. The native leader check uses an [explicit linearizable authority proof](ha-owner-proof-design.md) with one bounded nonserializable keys-only root range, not a cached success or full state decode. The HA controller also skips unnecessary work on a validated snapshot. The previous full-store/serial-work implementation demonstrably timed out under API load; the combined acceptance below measures the improved API-only path, not general loaded runtime availability. At the instant of an ownership loss or concurrent health change, an already selected connection or a newly connecting client can experience a reset or reach the former active candidate before the next health result. **The native standby/fenced API must independently refuse all resource access and mutation.** HAProxy requires the exact proxy-owned `X-Blood-HA-Connection-Mode: single-request-v1` health marker in addition to the authenticated 200/`ok` leader proof. HA TLS listeners allow exactly one HTTP/1 request per connection. A transient down observation stops selection for new TCP sessions without unconditionally terminating an already selected in-flight request or watch; actual native ownership, state/version and lease checks still apply. A still-current owner may finish its admitted request; a former owner must deny resource access or terminate the watch. No second HTTP request can reuse the old selected TLS connection. A TCP connection selected just before health goes down may deliver its first HTTP request afterward; actual native authority checks still fence that request. Clients reconnect/resume/relist as required. When two positive observations overlap, new connections use the 503 fallback rather than arbitrarily choose one. A TCP routing race after the health decision can also yield a connection error instead of a synthesized 503. There is no promise of instantaneous failover, zero resets, or a production availability SLA.

## Certificate and credential requirements

- Use an explicit loopback or RFC1918 IPv4 address (not wildcard, public, link-local, Pod or Service network); the built-in HA API currently listens on loopback. Same-host loopback acceptance requires no host changes. A separate authorized private network transport between hosts is required before a multi-host deployment; do not expose native API backends or this LB on the public Internet.
- Each candidate owns a distinct, self-signed non-CA TLS server leaf **and private key**. It must contain the same stable client endpoint DNS/IP SAN, a distinct exact DNS SAN for its health identity, and the loopback IP SAN required by the native API TLS preflight. No wildcard certificates or candidate-key reuse. The LB health check verifies that candidate's exact pinned leaf trust and its dedicated hostname; the client verifies the common endpoint identity using a bundle of all candidate **public leaf** certificates and the separate fallback leaf. Candidate private keys stay on their own hosts.
- The fallback has its own distinct non-CA TLS server certificate/private key with the common client SAN and no candidate-specific health names. It serves only the local, static HTTPS 503 response; it has no path to the API/database and neither processes nor relays user credentials. Protect its private key like any other endpoint credential. The fallback port binds to loopback only.
- Create a named `/leaderz`-only probe credential in the shared auth policy before freezing/provisioning the HA replicas. Export just its scope-tagged grant with the existing `read` command; the generator accepts an owner-only line `--- <64-hex-token>` and refuses raw tokens or other scopes. This is an operator-provisioned credential, not cryptographic offline proof of a token's privileges; the native live HA acceptance must confirm the same credential cannot read/mutate resources or access discovery/metrics. Never use an administrator token as health credentials or copy `auth.token`/the complete policy to the LB host.

Example for **fresh, offline** candidate TLS provisioning (separate key generation on each candidate, use the corresponding node state directory, not the LB directory):

```sh
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 365 \
  -subj /CN=candidate-a \
  -addext basicConstraints=critical,CA:FALSE \
  -addext keyUsage=critical,digitalSignature,keyEncipherment \
  -addext extendedKeyUsage=serverAuth \
  -addext subjectAltName=DNS:api.bloodk8s.internal,DNS:a.bloodk8s.internal,IP:127.0.0.1 \
  -keyout "$CANDIDATE_A_STATE/api.key" -out "$CANDIDATE_A_STATE/api.crt"
chmod 600 "$CANDIDATE_A_STATE/api.key" "$CANDIDATE_A_STATE/api.crt"
```

Repeat independently for `candidate-b`, using `DNS:b.bloodk8s.internal` and its own key. Generate fallback with `DNS:api.bloodk8s.internal` only and its own key. These examples are **not** a live certificate rotation command: never overwrite an existing live TLS pair. For an existing installation, use the coordinated one-endpoint rotation procedure below; an ordinary local rotation refuses additional HA SANs. Confirm expiry before deployment.

```sh
# On the operator's protected primary-state host, before shared HA auth freeze:
export BLOODK8S_STATE_DIR="$PRIMARY_STATE"
bash scripts/auth-readers.sh add-leader ha-lb
umask 077
bash scripts/auth-readers.sh read ha-lb > /secure/operator/ha-lb.grant
# Provision identical shared API policy separately according to the HA runbook.
# Transfer only the scope-tagged ha-lb.grant and public candidate certs to LB.
```

## Generate and launch

The generator validates independent self-signed server leaves/public keys, exact stable+candidate SANs and key match for fallback, checks the scope marker and owner/mode of private grant/key inputs, and refuses writable/foreign-owned or hardlinked inputs, symlinked/untrusted output parents and a preexisting output directory. It writes owner-only files in a fresh mode-0700 directory. The generated `haproxy.cfg` contains the leader probe token, so do not print/log/commit/share this directory. Only `client-ca.pem` is public trust material.

Create a mode-0600 JSON configuration using absolute protected file paths. A loopback bind with a common DNS name is usable via `tls-server-name`; a private DNS endpoint needs correctly configured private DNS. Two native candidates use distinct TLS ports in the same-host acceptance:

```json
{
  "bind": "127.0.0.1:6443",
  "serverName": "api.bloodk8s.internal",
  "fallbackPort": 17443,
  "leaderGrantFile": "/secure/lb/ha-lb.grant",
  "fallbackCert": "/secure/lb/fallback.crt",
  "fallbackKey": "/secure/lb/fallback.key",
  "candidates": [
    {"name":"candidate-a","address":"127.0.0.1:16443","healthName":"a.bloodk8s.internal","certificate":"/secure/lb/candidate-a.crt"},
    {"name":"candidate-b","address":"127.0.0.1:16444","healthName":"b.bloodk8s.internal","certificate":"/secure/lb/candidate-b.crt"}
  ]
}
```

```sh
python3 scripts/ha-lb-config.py --config /secure/lb/input.json --output-dir /secure/lb/generated
# HAProxy >= 3.2 LTS with OpenSSL, require the documented init-state option.
# Use the checksum-pinned test build for validation/acceptance; install a
# security-maintained 3.2 LTS package or pinned upstream build operationally.
haproxy -c -q -f /secure/lb/generated/haproxy.cfg
haproxy -db -f /secure/lb/generated/haproxy.cfg
```

Run as a dedicated unprivileged owner of the private generated files using the normal service supervisor. Bind ports 1024–65535, no root privileges required. Do not publish a stats/admin socket or expose the fallback endpoint remotely. Avoid copying the private generated config into diagnostics; validate with the exact supported HAProxy version and treat config errors as non-public.

The backend explicitly uses TLS **for health checks only** (`check-ssl`, strict per-candidate verification and dedicated SNI). No backend `ssl` data setting or TLS termination on the shared frontend: regular API HTTPS and node client certificates pass end-to-end. TLS 1.3, exact authenticated `GET /leaderz`, HTTP status 200, body length 2 and exact `ok` are required; a generic 200/redirect/liveness response is insufficient. `init-state fully-down` requires positive initial check before routing; an ACL on `nbsrv(leader_pool) == 1` gates new connections, excluding the always-available fallback backend from the count. Connection limits, bounded 3-second health-check cadence and 5-second health response deadline, no automatic data retry/redispatch and an explicit marked-down connection shutdown are configured.

## Client trust (operator host only)

Create the user's normal shared-policy kubeconfig from one candidate using the supported helper, never on the LB host. Copy the **public** `client-ca.pem` bundle there and update only the cluster endpoint/trust entry; retain the existing user/namespace/token. For loopback testing with the shared DNS SAN:

```sh
umask 077
BLOODK8S_STATE_DIR="$PRIMARY_STATE" bash scripts/kubeconfig.sh > /secure/operator/ha-kubeconfig
kubectl --kubeconfig /secure/operator/ha-kubeconfig config set-cluster bloodk8s \
  --server=https://127.0.0.1:6443 --tls-server-name=api.bloodk8s.internal \
  --certificate-authority=/secure/operator/client-ca.pem --embed-certs=true
kubectl --kubeconfig /secure/operator/ha-kubeconfig get nodes
```

For an actual private DNS endpoint, use its canonical HTTPS hostname, not insecure certificate verification. Node clients use the same public bundle and common TLS server name, their own enrolled client cert/key, and no administrator bearer. A healthy candidate serves the client's original request and identity; the no-leader fallback returns only 503. Check failover clients with bounded retries and idempotent mutation handling; do not automatically replay uncertain non-idempotent requests.

## Coordinated TLS leaf and trust rotation

Rotate **one endpoint at a time**, beginning with a confirmed standby. The
native role/etcd proof remains the only write authority; this is not a command
to force a lease takeover. Do not rotate shared API authentication at the same
time. The candidate tool holds the existing cluster/TLS locks and refuses any
HA shared-auth recovery marker; the reciprocal HA auth tool refuses a staged
TLS rotation. Schedule before any current leaf expires. A compromised key
requires a different emergency revocation plan (an overlap bundle would retain
its trust).

Each generated LB directory now includes a private generation manifest of
candidate inventory, stable endpoint, public-leaf/key fingerprints and exact
SANs, and configuration/leader grant digests. Existing installations without
this manifest must first generate and verify an equivalent current directory
using the original current leaves and grant. Never infer a previous trust
generation from an arbitrary CA file or edited config. Do not edit generated
files in place.

1. Stop only candidate B, after independently verifying A holds the live
   authenticated leader lease. Confirm B's supervisor has exited. On B:
   `python3 scripts/api-tls-rotate.py --state "$B_STATE" prepare-ha`.
   This generates a new private key while retaining the exact supported old
   DNS/IPv4 SAN set and validates the pair for at least 30 days. It publishes
   an owner-only `.tls-rotation` intent; startup refuses until resume.
   Transfer **only** `$B_STATE/.tls-rotation/api.crt` to the LB host.
2. Make a new private config input identical to the current input except B's
   certificate path, pointing to that staged public leaf. Generate a separate
   directory:

   ```sh
   python3 scripts/ha-lb-config.py --config /secure/lb/input-next.json \
     --previous-dir /secure/lb/generated --output-dir /secure/lb/generated-next
   haproxy -c -q -f /secure/lb/generated-next/haproxy.cfg
   ```

   The generator checks the previous manifest and actual pins, refuses changes
   to endpoint/inventory/grant, more than one changed leaf, key reuse or any
   rotated SAN change, and requires the new cert to remain valid for 30 days.
   `client-ca-overlap.pem` is the previous changed **public** leaf plus the
   complete next public trust set. `client-ca.pem` is next-only. Both omit
   private keys; the next config pins each candidate to its exact next leaf.
3. **Before** replacing any server leaf or switching LB configuration, deploy
   the public overlap bundle to every stock kubeconfig, worker mTLS client
   and other API client. Keep URL/TLS server name, node client key and bearer
   identity unchanged. Verify successful stock API and enrolled-node mTLS
   through the old active candidate using this bundle. Do not proceed until
   every required client has the overlap trust. Client certificate authority
   and enrollment are not being rotated here.
4. On B: `python3 scripts/api-tls-rotate.py --state "$B_STATE" resume`.
   This installs the staged pair atomically per file with durable pending
   intent, verifies key/cert match, and removes the staged key copy. If
   interrupted, repeat resume offline; never invent a replacement key or
   remove the pending directory manually. After restart verify B remains
   genuinely standby/fenced and A still owns the lease. B is not eligible
   under the old LB health pin until the next exact pin is activated.
5. Switch the LB supervisor to the validated next config. Stop the old
   supervised LB process before starting the new one on the same listener
   unless the operator has independently validated HAProxy's reload and
   listener handoff. This tested path has a short listener outage/reset;
   overlapping client trust prevents **TLS trust gaps**, not transport gaps.
   Confirm A still serves real API and the new pin is configured. During a
   planned controlled failover confirm B becomes the sole native owner,
   the same endpoint validates B's new certificate, normal resource UID/RV
   and enrolled mTLS session survive, and the old former writer is fenced.
6. Distribute **next-only** `client-ca.pem` to all clients after verifying
   the old leaf is no longer served and the next config is stable. Old-only
   clients must fail certificate verification on B; never set insecure
   flags. Verify ordinary stock and mTLS clients again. After all clients
   have retired the overlap bundle and the prior LB process is confirmed
   stopped, remove the superseded private LB generation and any separately
   retained obsolete fallback private key according to the site's key
   destruction policy. Do not keep old private configs or keys as ad hoc
   rollback copies. Filesystem unlink alone does not guarantee forensic
   erasure; encrypted-disk/backup key policy is separate. The generator
   deliberately never deletes files from a previous live generation.
7. Only then repeat for the other candidate (after ensuring it is the
   standby), and separately the fallback leaf. For fallback rotation create
   an independent fresh TLS key/cert with the exact same fallback SAN set
   and replace just `fallbackCert` and `fallbackKey` in the next input;
   follow the same overlap/switch/retire sequence. No candidate key or
   administrator credential belongs on the LB; its only private endpoint
   key is the fallback's. Verify the new fallback leaf returns actual HTTPS
   503 when no unique healthy leader is observed, and old-only trust refuses it.

This process intentionally uses only **one prior changed leaf** in each
overlap bundle; do not pipeline rotations or skip client trust retirement.
The staged public leaf can be inspected by the operator without revealing a
key. The old generation is not silently overwritten; rollback, before its
private material has been retired, requires restoring a compatible verified
pin/server pair and retaining overlap trust. If a leaf is already expired,
or the identity/role cannot be verified, stop and use an explicit offline
reprovisioning/recovery plan rather than bypassing TLS. Multi-host certificate
distribution, LB service-level redundancy and uninterrupted connection
handoff remain independent acceptance gates.

### Rotation acceptance (2027-01-01)

Real independent HAProxy TLS fixtures passed standby-leaf and fallback-key
rotation, old/new public trust overlap, exact updated health pin, rejection of
old-only client trust and same-SAN untrusted/reused keys, node mTLS passthrough
and negative private-state/HA-auth recovery guards. Native TLS stage/cleanup
unit tests passed 7/7 with real OpenSSL.

The actual combined `records-v1` native HA fixture also passed with a running
standby stopped, fresh HA SAN-preserving pair staged, stock and node-client
overlap trust deployed, standby securely restarted and remaining fenced,
standard LB switched while the same primary still owned the store, and then
actual primary SIGKILL and standby promotion. The newly rotated candidate
served exact acknowledged state, the unchanged node identity/session, and
old-only trust failed TLS verification. Seven acknowledged UID/RV objects,
zero lost writes and zero duplicate journal events; 58 actual fallback503 and
15 transport errors during the subsequent writer transition. This is a
same-host API-only test, **not** an availability/rotation SLA. The initial
attempt reached ordinary client/role preflight but offline staging returned a
nonzero exit; its exact reason was not captured. The later diagnosed rerun
passed. CI repeats both native layouts. See [sanitized measured result and
artifact hashes](benchmarks/ha-lb-tls-rotation-20270101.json).

## Acceptance and further gates

`tests/ha-lb-live.py` drives the real checksum-pinned standard HAProxy 3.2.31 binary with independently generated TLS role fixtures. It exercises zero/two leader 503, exact body/status, distinct PKI and untrusted imposter rejection, stable hostname validation, actual TLS client certificate passthrough, least-privilege probe credential isolation, and old-session shutdown. These fixtures are not actual native control-plane replicas; the existing authentic etcd/native API failover suite measures direct replica failover separately. The actual combined same-host native HAProxy failover case is below; independently hosted control-plane and network fault acceptance remains required before claiming externally load-balanced production HA.

```sh
bash scripts/install-haproxy-test.sh
python3 tests/ha-lb-live.py
python3 tests/ha-lb-rotation-live.py
```

The test installer builds the pinned upstream 3.2.31 source after checking SHA-256, with OpenSSL/PCRE2/zlib; no root install. CI uses Ubuntu 24.04 build dependencies. Relevant standard HAProxy references: [3.2 configuration manual](https://docs.haproxy.org/3.2/configuration.html) (`init-state`, `http-check`, `verifyhost`, `nbsrv`, `on-marked-down`), [health-check guide](https://www.haproxy.com/documentation/haproxy-configuration-tutorials/reliability/health-checks/), [official 3.2 source releases](https://www.haproxy.org/download/3.2/src/).

### Combined native control-plane acceptance

`tests/ha-lb-native-live.py` exercises the generated HAProxy listener with **two actual native HA API processes and three real authenticated, encrypted etcd members**. It uses the stable kubeconfig with independent candidate/fallback TLS leaves, exact native leader endpoint status/body/length, real owner epoch, and native node client certificate registration/session through the same LB. The active process is actually SIGKILLed (or its datastore connection cut), no-leader HTTPS 503 observed, and the promoted replica must preserve pre-fault acknowledged object UID/RV and logical watch journal, authenticate the same node session, and deny the restarted former writer. Fixture node reports are honestly NotReady/zero capacity (API-only); this proves no remote runtime HA or physical multi-host networking. The CI job uses exact native build artifacts and tests both etcd layouts with SIGKILL. The optional transport-partition path exercises a real connectivity cut to the datastore, not a physical host/quorum partition.

```sh
bash scripts/install-etcd-test.sh
bash scripts/install-haproxy-test.sh
BLOODK8S_HA_TEST_DISPOSABLE=1 python3 tests/ha-lb-native-live.py --layout records-v1 --mode sigkill
```

The runner reports actual LB fallback503 samples, first replacement read and acknowledged mutation latency, transport errors/native fenced responses, UID/RV and journal continuity, distinct TLS leaves and node mTLS session recovery. A result is not published as a successful HAProxy+native test unless every real assertion passed. No raw credentials, private keys, writer epochs, or fixture paths appear in the sanitized result.

#### Actual combined result (2027-01-01)

The native integrated `e722568` artifact (identical verified native/TLS hashes) and pinned standard HAProxy passed the real encrypted `records-v1` SIGKILL acceptance on one disposable Linux amd64 host. [Sanitized result and exact artifact hashes](benchmarks/ha-lb-native-20270101.json). The earlier full-store probe implementation had a real 5-second primary health timeout under API load; the bounded proof and HA no-work optimization eliminated the observed pre-fault outage in this case.

| Actual observation | Result |
|---|---:|
| Stock kubectl raw request / normal discovery before fault | 298 ms / 203 ms |
| Pre-fault fallback samples / transport errors | 0 / 0 |
| From actual primary SIGKILL to first HTTPS fallback 503 | 1.519 s |
| First exact replacement-writer read via unchanged LB | 13.124 s |
| First acknowledged replacement-writer mutation | 14.257 s |
| Actual fallback503 samples / transition transport errors | 73 / 10 |
| Exact acknowledged UID/RV objects recovered | 7 |
| Lost acknowledged writes / duplicate logical watch events | 0 / 0 |

The unchanged stock kubeconfig, independent candidate leaf verification, native mTLS node session/sequence recovery and actual restarted former-writer fencing all passed. `snapshot-v2` combined acceptance is included in CI but this local measurement covers `records-v1` only. These timings include the 10-second writer lease and LB observation cadence; they do not establish a production RTO/SLA. There were 10 real transient connection errors in the transition, so failover is not connection-transparent. No runtime HA was tested or claimed.

## Upgrade the TLS connection contract before the LB

The single-request marker is a compatibility gate, not an alternative
leader proof. Upgrade each HA TLS adapter through the HA supervisor
(`--ha-one-request`, HTTP/1 only, keepalive disabled) while retaining
the previous LB configuration. Confirm that each currently eligible
active listener emits the exact marker on its authenticated leader
probe; then regenerate and validate the new LB configuration and reload
it during the normal controlled LB procedure. Old listeners without the
marker are deliberately ineligible, even if they return the old
200/`ok` body. Do not remove the marker check or alter the unique-active
rule to bridge a mixed-version rollout. A standalone TLS listener retains
its existing separate connection behavior.

This change addresses transport interruption on a transient health-check
failure. It does not make the native serial API or authenticated etcd
gateway faster and does not lengthen any owner, worker or kernel lease.

## Actual bound-policy in-flight preservation

[Raw measured results](benchmarks/ha-lb-single-request-20270102.json).
The exact candidate TLS proxy (SHA-256 `8825d79c34b74b342b516bf2f915110bcfe002280e92e16605be3d4a556817ef`)
was paired with the unchanged bound native API `041a22eacf0548e2526bb0706aa48a2676fdc1fd1b07ba6fa0574d30974ff9f2`.
Go TLS transport tests and the actual HAProxy independent-role TLS
fixture passed, including refusal of an old candidate without the
single-request marker.

Both real encrypted bound-policy layouts qualified against actual
HAProxy and three etcd members. An independent transparent **health-only**
TLS relay stalled the actual probe, while the native owner and the
ordinary data transport remained intact. The observed fixture timeout
is Layer6 (about 2 s), not the QEMU Layer7 5 s API response timeout.
An authenticated ordinary request sent partial headers/body bytes on
the selected TLS connection while new connections still proved the
active leaf; after the real health transition, fresh TLS used actual
fallback HTTPS503. Completing the admitted request returned an actual
201 with exact UID/RV, the same TLS socket refused a second request,
and an existing actual watch received its matching new event.
The active owner remained unchanged and fresh TLS returned to its leaf
after the health relay healed.

A subsequent real etcd transport partition changed the actual owner;
the former-owner watch explicitly terminated with native ERROR503,
old direct read/write were denied, stale creation was absent, and all
acknowledged object UID/RV and watch events replayed without loss
or duplicate.

| Actual measure | records-v1 | snapshot-v2 |
|---|---:|---:|
| Exact acknowledged UID/RV verified | 9 | 9 |
| Acknowledged lost / duplicate events | 0 / 0 | 0 / 0 |
| Real fallback HTTPS503 samples | 50 | 57 |
| Transport errors during owner transition | 0 | 0 |
| First fallback, ms | 1157.210 | 1143.718 |
| First new leader read, ms | 9427.423 | 10315.621 |
| First replacement acknowledged write, ms | 11765.351 | 12636.064 |

The test uses an actual 10 s writer lease for bounded qualification, not
a production timing promise. No native worker/VM runtime traffic or
serial API throughput improvement was qualified. The purpose is to avoid
an unconditional LB TCP kill on a false-negative probe while retaining
actual ownership fencing and single-request routing boundaries.

For compatibility, the existing legacy records-v1 native SIGKILL case
also passed (7 exact acknowledged UID/RV, zero lost/duplicate events,
62 real fallback503 and 20 transport errors on actual process death).
The independent real HAProxy TLS rotation fixture passed. The full
published CI matrix continues to run each layout's legacy SIGKILL and
standby TLS rotation, and now includes the additional bound in-flight
transport-partition test for each layout.
