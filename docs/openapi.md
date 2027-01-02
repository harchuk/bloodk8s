# OpenAPI discovery

bloodk8s publishes the supported API contract from the same deterministic
schema/operation generator used during build-time validation.

* `/openapi/v2`: OpenAPI v2 JSON and Kubernetes v2 protobuf, including the
  actual admitted resource schemas and API operations.
* `/openapi/v3`: JSON discovery index for the served core/v1, apps/v1,
  discovery.k8s.io/v1, batch/v1, storage.k8s.io/v1, rbac.authorization.k8s.io/v1
  and authorization.k8s.io/v1 groups; guarded networking remains independently gated.
* Each discovered `serverRelativeURL` serves a real OpenAPI 3.0 JSON document
  containing only that group's resource routes and all referenced schema
  dependencies. The authorization group advertises only the create-only
  SelfSubjectAccessReview route and schema, not persistent review resources. The SHA256 query hash matches the exact response bytes;
  matching hashed URLs have private immutable caching, stale hashes redirect
  to the current URL, and unhashed discovery is not cached.

OpenAPI v3 currently supports JSON only. A protobuf-only v3 Accept request
gets 406; the existing v2 protobuf route remains available. Unknown groups
are not advertised. Every schema request passes normal API authorization.

The schemas intentionally cover only implemented workloads, fields, and
operations. In particular, the generator does not advertise
`fieldValidation` as a general server-side capability. The ConfigMap, Deployment and Service item
patches advertise the bounded server-side apply media type and fieldManager/force
options; other resources do not advertise Apply. Only those three resource
POST/PUT/PATCH routes describe `dryRun=All`, explicitly limited to [local
storage preview](local-dry-run.md); remote backends return 400. Unsupported
resource APIs are not advertised. Ordinary
kubectl client-side manifest validation continues to use the supported
schema, and real server-side admission independently rejects unsupported
fields.

The integration test uses real kubectl v1.30.0 explain against all served
groups, checks that the request trace uses v3 with no v2 fallback,
compares discovery hashes to returned bytes, verifies all transitive refs
and group routes, tests stale redirects, and confirms content negotiation.

Regenerate both artifacts by running `python3 scripts/generate-openapi.py`;
`--check` detects drift in either generated Blood source file.

Reference: [Kubernetes API OpenAPI interface](https://kubernetes.io/docs/concepts/overview/kubernetes-api/).
