# Watch API

The Blood HTTP Exchange layer streams live Kubernetes watch events using
HTTP/1.1 chunked transfer. It reads the same durable, revisioned journal
as CRUD and LIST. The event loop is not blocked waiting for events:
`PullStep.Wait` yields until the next HTTP reactor turn. Slow readers
are bounded by the HTTP package's backpressure and at most 32 concurrent
watch subscriptions; each application-side batch is bounded to 32 events
or about 64 KiB (a single large object can exceed this threshold).

The semantics follow the
[Kubernetes watch resourceVersion contract](https://kubernetes.io/docs/reference/using-api/api-concepts/#semantics-for-watch):

- Missing or zero resourceVersion starts with the current matching
  snapshot as ADDED events followed by changes after that revision.
- An explicit nonzero resourceVersion starts with subsequent journal events.
- If history is no longer retained, an initial request fails with HTTP 410;
  an already-open stream receives an ERROR event carrying Status code 410
  and closes. A future revision waits for it until the watch timeout.
- Changes that enter a selector appear as ADDED; changes that leave appear
  as DELETED with the old matching representation and the new revision.
  This requires the store journal's previous object field on updates.
- Default timeout 300 seconds, capped at 600 seconds. The API currently
  supports the same equality/inequality label and supported field selectors
  as LIST. Bookmark hints are optional and no BOOKMARK is promised.
  Explicit sendInitialEvents, resourceVersionMatch, and continue options
  are rejected, not silently accepted.

The watch stream uses the same bearer-authenticated Blood Exchange as REST endpoints, through the local TLS adapter. Multi-principal authorization is a separate release gate.

## Evidence

Blood compiler 0.0.29 typechecked the Exchange integration and passed all
four native Watch unit tests. On January 1, 2027 UTC, the compiled
`bloodk8s` binary served a real TCP HTTP stream from isolated
state: LIST resourceVersion 5, then concurrent Namespace POST, GET, PATCH,
and DELETE produced ADDED revision 6, MODIFIED revision 7, DELETED revision
8 before the 8-second watch timeout, which closed cleanly. The script
`tests/watch-live.sh` reproduces this test. No container runtime or
network configuration is used by this API test; it is not evidence for
containerd/CNI end-to-end operation.
