# Local API transport limits

The supported API endpoint remains loopback-only `https://127.0.0.1:6443`,
TLS 1.3 with pinned trust. The Go adapter performs transport protection before
forwarding to the native Blood loopback HTTP API. It makes no authorization,
admission or orchestration decisions. It deliberately negotiates HTTP/1.1
only so the existing per-connection and per-request bounds remain auditable.
Standard kubectl supports this fallback and live watches.

| Limit | Policy |
| --- | --- |
| Accepted TCP/TLS connections | 64; extra connections wait in bounded OS listen backlog |
| Active forwarded requests (including body validation and responses) | 48 |
| Active watch-like GET requests | 24, a subset of 48; capacity remains for ordinary requests |
| Request target | 4096 bytes, 414 on excess |
| HTTP parser head | 8 KiB; oversized headers/target rejected by Go |
| Parsed request head | 6 KiB including request line/Host; at most 24 header field values, 431 on excess |
| Decoded request body | 1 MiB, 413 on excess (Content-Length or chunked); buffered before forwarding |
| Request header/body read | 5 seconds for header, 15 seconds total request read |
| Idle keep-alive connection | 30 seconds |
| Ordinary request deadline | 60 seconds; upstream first response header deadline 30 seconds |
| Watch-like request deadline | 610 seconds (native watch maximum 600 seconds) |
| Downstream write deadline | request deadline plus 5-second grace, per request |
| Upstream connections | at most 48 total / 16 idle, dial timeout 5 seconds, idle 20 seconds |
| Upstream response headers | 64 KiB |

The adapter rejects malformed queries, request trailers, compressed request
bodies, CONNECT and protocol upgrades. Reading an oversized known or chunked
body cannot submit a partial mutation to the native API; data is forwarded only
after complete bounded body validation. Identity and request routing still
remain native Blood decisions. Incoming disconnects cancel the upstream
request and release active/watch capacity. Capacity exhaustion at an HTTP
handler returns 429 with Retry-After: 1; extra unaccepted TCP connections may
wait or fail without an HTTP status. No global response write timeout cuts off
ordinary watches; request-scoped deadlines bound both upstream lifetime and
slow response consumers. Proxy errors are sanitized without raw URLs or
credentials.

The internal listener remains `127.0.0.1:8080`, not a public endpoint.
It still enforces native bearer admission and authorization; explicit native
limits are independent of the TLS proxy: 64 connections, 8 KiB head, 32
header fields, 1 MiB decoded body, bounded chunked framing, 30-second
idle/read request deadline, 5-second read progress timeout, 30-second
write turn, bounded linger drain and 1000 requests per connection.
Native watches remain capped at 32 and 600 seconds.

These are defensive bounds for a trusted isolated host, not public exposure
or DDoS protection. Local users can still open direct backend connections;
do not run on untrusted shared hosts. Native synchronous reconciliation may
delay requests. Transport-level rejections before native dispatch are not
native API audit entries. Production networking, admission rate limits,
connection flood protection, resource quotas and operational load testing
remain separate requirements.

The Go tests use actual TLS servers to exercise body/header/target limits,
malformed framing, request/watch saturation, cancellation, request deadlines,
watch survival beyond read timeouts, partial-header timeout and connection
cap release. The integration suite exercises actual native TLS 413/414/415/
431 responses, native body caps and 24 concurrent watches alongside ordinary
kubectl operations and disconnect recovery.

For registered built-in collection POST requests, the TLS transport also
accepts the official Kubernetes protobuf envelope and applies the same
body cap to both wire bytes and translated JSON. Unknown wire fields,
unsupported routes, ambiguous repeated fields and malformed envelopes are
rejected before forwarding. See [protobuf request transport](protobuf-transport.md).

Reconciliation now runs one serial stage per deadline (Node → Controller → Kubelet → Services), with at least a 200 ms monotonic gap after completion/reporting before another stage. This avoids overdue full cycles starving the HTTP accept/read/write reactor, especially with authenticated etcd subprocess round trips. It is not concurrent mutation or asynchronous CRI: an individual blocking stage can still delay a request, and existing request deadlines are unchanged.

Observed in the disposable three-member **authenticated** etcd fixture with simultaneous kubectl readers and label writes: 53 requests, median 2.538 s, p95 13.522 s, maximum 14.609 s, no timeout under the unchanged 25 s kubectl request/32 s process deadlines. This is one executor measurement under shared load, **not** a production SLA or proof that individual stage stalls are bounded below those limits.
