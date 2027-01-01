# API collection consistency

LIST supports `limit` and an opaque, URL-safe `metadata.continue` cursor in
both Kubernetes object lists and server-side Tables. Subsequent requests
must keep the same collection, namespace, label and field selectors,
response format, and positive limit; do not supply an explicit nonzero
resourceVersion or resourceVersionMatch with a continuation.

The cursor is signed using a domain-separated HMAC and contains the durable
global revision, matched-item offset, and selected collection checksum. Each
page is independently authenticated/authorized. Tokens never grant access.
The collection and object resourceVersions are not fabricated. The database
currently serves only its latest durable snapshot: if a commit occurs after
a page was issued, the next matching continuation returns HTTP 410 Expired.
The client must discard previous pages and restart LIST. The server never
mixes objects from different snapshots or emits a replacement cursor that
would silently change the meaning of the requested collection. An invalid
token or changed list query returns 400.

For initial LIST, omitted resourceVersion and resourceVersion=0 select the
latest durable snapshot. Explicit Exact (or a nonzero resourceVersion with
positive limit and no resourceVersionMatch) requires the exact current
revision; old exact requests receive 410. NotOlderThan silently returns the
latest snapshot only if it is at least as new as requested. Future versions
receive HTTP 504 rather than stale data. This narrow implementation does not
yet retrieve historical LIST snapshots from the watch log.

PUT requires a resourceVersion. A merge PATCH may omit it for an
unconditional change; if explicitly supplied, it must be a valid version.
Stale preconditions are checked before merge/validation and receive 409
Conflict. The single-writer request/tick reactor prevents another write
between precondition check and durable commit. The same rules apply to
Scale writes. This does not implement multi-writer distributed CAS.

References: [Kubernetes API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/).
