# Native API benchmark and bounded soak

This runner measures the **real native Blood API**, durable store, TLS proxy,
audit and watch path under bounded disposable namespace traffic. It does not
launch any containers, does not measure scheduling or CNI/CRI throughput,
and does not establish a production SLA or Kubernetes conformance. Runtime,
storage, multi-node and failure acceptance remain separate gates.

## Run

Use an unprivileged Linux amd64 account on an isolated development/CI host,
with the pinned Blood toolchain, compiler prerequisites, Go and Python 3.12+
available as in the [compiler guide](compiler.md). The runner builds the
exact committed source tree in a freshly staged directory; uncommitted
source edits and existing binaries are excluded. Only the literal loopback
listen ports (and associated TLS backend/log address) are changed for this
run. The report records source commit, runner hash, build versions and
native/Go binary digests.

```sh
python3 scripts/benchmark-api.py --output build/api-benchmark.json
# Example bounded heavier profile (still API-only, not a stress/SLA test):
python3 scripts/benchmark-api.py --objects 100 --rounds 3 --workers 8 \
  --reads-per-worker 80 --serial-reads 30 --watchers 4 --soak-seconds 60 \
  --deadline-seconds 300 --output build/api-benchmark-long.json
```

The default ports are 18085 (native HTTP, loopback only) and 16445
(authenticated TLS). Neither of the normal cluster ports 8080 or 6443 is
used. Use `--api-port` and `--tls-port` for two other available loopback
ports. The runner checks for conflicts both before compilation and before
startup, refuses root execution and a dedicated runtime socket, generates
a new private TLS certificate/token, and runs the actual CRI transport
against a unique, deliberately absent Unix socket. No network helper is
configured. The API must actually report HTTP 503 for `/readyz` while
authenticated HTTPS and namespace operations work. No mocks or fabricated
runtime status are used.

The runner starts only its own temporary API and proxy processes and
terminates their process groups in cleanup. It removes the entire private
build/state directory, including credentials, snapshots, and logs. Only a
new JSON report (mode 0600) remains. It refuses to overwrite an existing
report. All work dimensions and deadlines are capped; individual network
calls have bounded timeouts. An interruption/failure terminates the run
and fails the command rather than declaring partial results successful.

## Workload and metrics

Each round uses distinct namespace names and resets back to the initial
namespace set:

1. Sequential authenticated namespace CREATEs, while multiple watch streams
   request events from the current resourceVersion.
2. Serial full namespace LISTs (including built-in namespaces). The
   response is validated for exactly the expected object set and no
   duplicates.
3. Concurrent persistent HTTPS connections with equal alternating LIST and
   individual GET requests; every response is validated.
4. In the final round, a mixed GET/LIST read soak for 10 seconds by default.
   Workers keep their HTTPS connection and validate every response. The
   target duration is configurable (0–60 seconds), with an independent
   10,000-operation cap per worker. The report indicates whether the target
   duration was reached.
5. Sequential namespace DELETEs with another set of watch streams, and
   exact baseline-state verification after cleanup.

For each mutation batch every watcher must receive exactly one expected
event per operation, the correct order and strictly increasing
resourceVersions, and all watchers must agree on the event revisions.
The report distinguishes the number of watch streams whose response
headers arrived before writes; a delayed stream can legitimately catch up
from its requested revision. Watch latency is measured from the start of
each client mutation to the arrival of its newline-delimited watch event
at the client, including the actual TLS proxy transport and any catch-up.
It is not a server-only service time.

The JSON records each round's:

- CREATE/DELETE and serial LIST count, min/p50/p95/p99/max response
  latency (nearest-rank, milliseconds), wall time and operations per second.
- Concurrent LIST and GET per-operation latencies and combined aggregate
  throughput. HTTPS connections are reused within each worker; the first
  request includes connection/TLS setup. Latency ends when the complete
  response body has been read. Phase throughput includes the benchmark's
  response checking and worker coordination.
- Watch delivery latency and expected/actual event counts, across all
  streams. Mutation throughput and watch fan-out are distinct measures.
- Durable snapshot bytes, revision, record count, retained watch journal
  length and audit segment bytes at round boundaries. The final record
  count must equal the starting record count; the committed revision must
  advance for the mutations and the journal obey its retention bound.
- Actual sampled Linux process RSS (bytes, every 200 ms) and kernel
  VmHWM for the native API and TLS proxy separately. The sampled peak is
  not a continuous maximum; kernel VmHWM also includes process startup.
  The maximum sampled state-file size and maximum observed size including
  phase boundaries are recorded independently. This is
  not per-container or total host memory accounting and omits transient
  helper processes/kernel memory.

Compilation and server startup are excluded from operation latencies.
Read/write timings include current durable JSON snapshot I/O, local auth,
and current audit behavior; build, CPU scheduling, filesystem and host
load affect results. Host metadata includes logical/affinity CPU counts,
kernel, Python and visible cgroup limits where available, not host
identity or credentials.

Use matching workload configuration and builder image, multiple repeated
runs, and the same host/resource limits to compare commits. Percentile
measurements with very small sample counts are coarse. Never read a single
shared-host microbenchmark as an external production throughput guarantee.
The present workload deliberately fits inside the bounded watch journal;
journal compaction, large-object payloads, prolonged saturation and
multi-node/runtime scale are separate future benchmarks.

## CI

The `API benchmark` workflow can be dispatched on a selected ref; it also
runs a small correctness/measurement profile when the benchmark harness
itself changes. It publishes a JSON report, not credentials or runtime
state, and enforces only the benchmark's functional assertions. There are
no arbitrary latency/throughput thresholds until a controlled performance
baseline and agreed SLOs exist.

## Initial measured baseline

One actual run of the default profile on source
`b01b7d5bc51c33119bfb8f075f57c54aad1fca95` completed successfully on a shared
Linux amd64 environment with nine visible/affinity CPUs. See the
[raw JSON measurements](https://github.com/harchuk/bloodk8s/blob/main/docs/benchmarks/b01b7d5-api-only.json), including the
runner/binary hashes and all parameters.

| Measurement | Observed |
| --- | ---: |
| Namespace creates + deletes | 100, all successful |
| Watch events across two streams | 200/200, matching expected revisions |
| Sustained mixed GET/LIST phase | 10,288 requests in 10.007 s (~1,028/s) |
| Sustained read p50 / p95 / p99 | 3.09 / 7.17 / 12.67 ms |
| CREATE p95, rounds 1 / 2 | 2.43 / 4.87 ms |
| DELETE p95, rounds 1 / 2 | 6.03 / 16.60 ms |
| Watch delivery p95, CREATE / DELETE, round 2 | 8.41 / 20.77 ms |
| Peak native API RSS / TLS proxy RSS | 3.42 / 13.83 MiB |
| Durable revision and retained journal | 5 → 105 |
| Live records after cleanup | 5 → 5 |
| Snapshot bytes | 3,814 → 60,083 |
| Audit segment bytes | 0 → 38,913 |

Both watch streams established response headers before every mutation batch.
The second round shows higher mutation latency alongside the growing
durable snapshot and audit journal. This observation motivates larger
controlled journal/storage benchmarks; it does not isolate the cause or
establish a throughput ceiling. The brief single-host read soak does not
show long-duration memory behavior or multi-node/runtime capacity.
