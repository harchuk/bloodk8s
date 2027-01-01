# Conditional OpenAPI resources

The server passes two independently verified capability flags into the
generated OpenAPI response functions:

- `secrets_enabled`: authenticated encryption-at-rest is active for the
  selected state backend.
- `network_enabled`: guarded runtime NetworkPolicy enforcement is active.

Disabled resources do not appear in v2 JSON/protobuf paths or definitions.
The v3 core document includes Secret only when enabled, and its content
hash changes accordingly. The networking group exists in the v3 index
only when guarded enforcement is enabled; a disabled networking schema
request returns 404. Other groups retain their original documents and
hashes. Stale hashes redirect to the currently enabled variant, not
an older capability state.

Native generation shares the common document/protobuf body and adds
bounded capability-specific fragments; it does not store four duplicate
documents. OpenAPI reflects resource schema and operations, not an
authorization grant. Admission, backend gating and authentication remain
authoritative; this does not itself enable Secret storage or NetworkPolicy
enforcement. The gate test suite validates all four combinations and
exact protobuf message boundaries.
