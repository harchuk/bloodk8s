# Guarded Pull transport feasibility

The exact [22955d7 isolated fixture](https://github.com/harchuk/bloodk8s/actions/runs/53299849662)
passed pinned Blood 0.0.29 type checking, 258 actual native tests, and the
actual loopback socket harness on Linux. The worker outcome held no
protected body. A bounded request-id/generational-connection ticket
allowed one reactor-gated, one-use Pull publication.

Actual sockets verified success, fenced and revoked fixture generation
denials, owner-generation ABA rejection, abort without protected bytes
after invalidation between approved head and body, one-active/one-queued
saturation with immediate refusal while the reactor remained responsive,
and RST disconnection/same-slot new generation without old completion
bytes in the replacement. The native executable required the disposable
flag and the harness verified its actual owned loopback listener. All
tickets were empty at the end.

[Sanitized exact CI summary and artifact hashes](guarded-pull-transport-20270102.json).
These were deterministic synthetic fixture authority/credential changes,
not actual Kubernetes authorization, storage ownership, runtime HA or a
production security claim. The one-use consume is a pre-send publication
linearization point, not revocation protection after consume/kernel
publication. No standard API route was changed. Independent split-pool
composition and actual authenticated etcd Node observation feasibility
remain separate gates.
