# Private active-only TLS endpoint (HAProxy)

The control-plane HA role gate and fenced etcd writer remain authoritative. This optional standard HAProxy 3.2 LTS transport gives clients one stable **private** TLS endpoint without copying candidate private keys, terminating normal API TLS, forwarding node identity headers, or sharing an administrator token with the load balancer. It does not replace native owner fencing. A TLS connection goes to a candidate only when exactly one candidate is currently marked healthy by authenticated leader probes; otherwise a distinct, local TLS responder returns Kubernetes-style HTTP 503 with `Cache-Control: no-store` and `Retry-After: 1`.

The health observation is asynchronous. At the instant of an ownership loss or concurrent health change, an already selected connection or a newly connecting client can experience a reset or reach the former active candidate before the next health result. **The native standby/fenced API must independently refuse all resource access and mutation.** HAProxy closes existing connections to a candidate when its health transitions to down (`on-marked-down shutdown-sessions`); clients, including watches, reconnect and resume/relist according to Kubernetes semantics. When two positive observations overlap, new connections use the 503 fallback rather than arbitrarily choose one. A TCP routing race after the health decision can also yield a connection error instead of a synthesized 503. There is no promise of instantaneous failover, zero resets, or a production availability SLA.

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

Repeat independently for `candidate-b`, using `DNS:b.bloodk8s.internal` and its own key. Generate fallback with `DNS:api.bloodk8s.internal` only and its own key. These examples are **not** a live certificate rotation command: never overwrite an existing live TLS pair. For an existing installation, schedule coordinated offline trust/key rotation and update both the client bundle and LB pins, preserving distinct health identities; automatic multi-candidate certificate rotation with these SANs is a separate operational gate. Confirm expiry before deployment.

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

The generator validates independent self-signed server leaves/public keys, exact stable+candidate SANs and key match for fallback, checks the scope marker and owner/mode of private grant/key inputs, and refuses a preexisting output directory. It writes owner-only files in a fresh mode-0700 directory. The generated `haproxy.cfg` contains the leader probe token, so do not print/log/commit/share this directory. Only `client-ca.pem` is public trust material.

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

The backend explicitly uses TLS **for health checks only** (`check-ssl`, strict per-candidate verification and dedicated SNI). No backend `ssl` data setting or TLS termination on the shared frontend: regular API HTTPS and node client certificates pass end-to-end. TLS 1.3, exact authenticated `GET /leaderz`, HTTP status 200, body length 2 and exact `ok` are required; a generic 200/redirect/liveness response is insufficient. `init-state fully-down` requires positive initial check before routing; an ACL on `nbsrv(leader_pool) == 1` gates new connections, excluding the always-available fallback backend from the count. Connection limits, bounded health-check deadlines, no automatic data retry/redispatch and an explicit marked-down connection shutdown are configured.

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

## Acceptance and further gates

`tests/ha-lb-live.py` drives the real checksum-pinned standard HAProxy 3.2.31 binary with independently generated TLS role fixtures. It exercises zero/two leader 503, exact body/status, distinct PKI and untrusted imposter rejection, stable hostname validation, actual TLS client certificate passthrough, least-privilege probe credential isolation, and old-session shutdown. These fixtures are not actual native control-plane replicas; the existing authentic etcd/native API failover suite measures direct replica failover separately. A combined native HAProxy failover/RTO/RPO acceptance across actual control-plane replicas and independent hosts is still required before claiming externally load-balanced production HA.

```sh
bash scripts/install-haproxy-test.sh
python3 tests/ha-lb-live.py
```

The test installer builds the pinned upstream 3.2.31 source after checking SHA-256, with OpenSSL/PCRE2/zlib; no root install. CI uses Ubuntu 24.04 build dependencies. Relevant standard HAProxy references: [3.2 configuration manual](https://docs.haproxy.org/3.2/configuration.html) (`init-state`, `http-check`, `verifyhost`, `nbsrv`, `on-marked-down`), [health-check guide](https://www.haproxy.com/documentation/haproxy-configuration-tutorials/reliability/health-checks/), [official 3.2 source releases](https://www.haproxy.org/download/3.2/src/).
