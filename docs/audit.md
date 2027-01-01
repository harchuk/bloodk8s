# Control-plane audit journal

The native Blood HTTP Exchange records authenticated API mutations and rejected
authentication/authorization requests. Audit events are JSON lines in
`audit.jsonl` inside the private state directory (mode 0700, files 0600).
Nothing is exposed on a public audit endpoint.

Each event includes:

- UTC wall-clock timestamp and server-local request ID (IDs may repeat after
  process restart);
- stage: `request` (authorized mutation attempt), `response` (actual HTTP
  status returned by its handler), or `denied` (401/403);
- verified principal name and identity mode (admin, reader, rbac or metrics);
  invalid or missing credentials are represented as anonymous;
- fixed HTTP method, API-group category (core, apps, rbac, nonresource) and
  known resource category, or unknown;
- bounded canonical namespace and name for an authorized mutation target
  where available from its route; a create request targets a collection and
  does not inspect the body for its name. Denied events omit all target names.

No request or response body, labels, annotations, environment variables,
authorization header, token, user agent, remote address, raw path, query
string or arbitrary error text is captured. Avoid embedding credentials in
resource or principal names: these are intentional audit metadata.
Authentication failures cannot supply an actor name through headers.

The journal covers POST/PUT/PATCH/DELETE requests reaching the native API,
including validation errors and missing resources, and all 401/403 decisions
at the guard. It does not log successful reads or stream contents, internal
reconciliation operations, connections rejected by the TLS proxy before
reaching the API, malformed HTTP rejected before dispatch, or local operator
scripts such as credential provisioning, token rotation and certificate rotation.

## Failure behavior

The request event is durably written **before** executing an authorized
mutation. If the journal cannot be written (disk failure, invalid file,
unsafe permissions or symlink), the server returns 503 and does not attempt
the mutation. Denied requests remain 401/403 even when audit persistence
fails. Legitimate reads and static health/liveness remain available for
diagnosis. A fixed stderr warning reports journal write failure without
including request data.

The separate response event records the actual handler status. If its
write fails after a mutation completed, the API returns its real result
rather than pretend the already-applied mutation failed or roll it back.
A fixed warning is logged; the prior request event remains. Events are not
transactionally atomic with cluster state, and a crash can leave a request
without a corresponding response. The synchronous reactor is the sole
journal writer, and the supported launcher holds the single-writer cluster
lock. Do not run multiple API processes against one state directory.

## Retention and rotation

The native writer uses bounded durable atomic replacement, not unbounded
read/append. Each segment is at most 256 KiB. At the boundary it durably
copies the complete outgoing segment to `audit.previous.jsonl` and starts
a new current segment. The previous segment is replaced at the next rotation;
the newest two segments occupy at most 512 KiB total. An interruption
between segment writes can leave duplicate events across segments; it does
not silently truncate the outgoing segment. A malformed/incomplete, oversized,
symlinked, hard-linked or overly permissive journal is refused.

This bounded local retention prevents unbounded disk growth but is **not**
tamper-proof, compliance-grade retention or an external audit service. A
burst of denied requests can roll old entries out and consume disk I/O. The
operator should export and protect audit evidence before rotation; do not
rely on it as permanent evidence. Production gates include a separately
trusted durable collector, retention policy, rate limiting and health
metrics for audit persistence. Audit segments are deliberately not restored
from cluster-state backups: preserve them independently to avoid rewinding
security history.

Example local inspection as the state owner:

```sh
sudo tail -n 50 /var/lib/bloodk8s/control-plane/audit.jsonl
```

The integration suite drives actual HTTPS kubectl and raw API operations,
verifies denied and successful/failed mutation events, omission of synthetic
secret values/token material, permissions, unsafe-file refusal with no
mutation, and physical segment rotation. Native unit tests cover bounded
rotation, canonical target classification and incomplete segment refusal.
