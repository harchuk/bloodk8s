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

### Concurrency and latency attribution

Run the matched four-second mixed-read profile (bounded by each worker's
operation cap) at 1, 2, 4 and 8 concurrent readers
after the normal benchmark phases:

```sh
python3 scripts/benchmark-api.py --objects 25 --rounds 1 --reads-per-worker 80 \
  --concurrency-sweep --metrics-output build/api-metrics.txt --output build/api-sweep.json
promtool check metrics < build/api-metrics.txt
```

For each profile the runner validates every read and verifies that the actual
native and TLS histograms observed **exactly** the same count of successful
GET operations. It reports both measured means, client throughput and
p50/p95/p99 latency, and real completed reconciliation-stage attempt counts
and durations during the interval. A stage with no completed attempt has
a null mean rather than an invented zero. The TLS-minus-native mean
difference includes transport, response writing and possible reactor wait;
it is **not** a measured queue depth or queue latency. Use independent
reconciliation histograms to investigate synchronous cycle bottlenecks.
The optional raw output is the actual authenticated final scrape and
contains only the documented bounded labels; the runner verifies its
histogram invariants with the real metrics checker.

### Measured saturation (2027-01-01)

The [isolated sweep evidence](benchmarks/ffdf66c-latency-sweep.json)
uses source fixture `ffdf66cb5b4f041a1338cd3d0ba401e085b65300`,
Blood 0.0.29, Go 1.26.12 and native/TLS loopback ports 18093/16493.
The 16.84-second benchmark verified 50 durable namespace mutations,
100 exact watch deliveries, 19,866 mixed-read sweep operations and the
same exact observation counts in both actual latency histograms.

| Concurrent readers | Verified reads/s | Client p95 (ms) | Native mean (ms) | TLS mean (ms) | Mean difference (ms) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 686.79 | 2.85 | 0.573 | 1.035 | 0.462 |
| 2 | 1348.41 | 2.82 | 0.553 | 1.084 | 0.531 |
| 4 | 1503.19 | 5.35 | 0.539 | 1.924 | 1.385 |
| 8 | 1421.85 | 10.35 | 0.618 | 4.640 | 4.022 |

Throughput saturates around four readers in this particular environment;
eight readers add latency without improving throughput. The native mean
remains near 0.55–0.62 ms while the measured time outside native handler
execution increases. This is consistent with a serialized reactor
capacity limit plus transport/scheduling overhead, not a proof of a
specific queue or CPU hotspot. The real failed reconciliation cycle
mean was 26.8–35.2 ms (four cycles observed in each profile), with Node
observation contributing 15.5–19.8 ms. CRI was deliberately absent, so
this is not a healthy-runtime workload result. Occasional synchronous
cycles can contribute to request tail latency.

Next profile native durable-snapshot read/decode and audit filesystem
work under matched load, followed by an isolated read-cache experiment
with revision consistency and watch/persistence regression checks.
Measure again before changing the synchronous reconciliation model;
storage serialization and ownership correctness must not regress.

Peak native RSS was 3.71 MiB and TLS proxy 21.38 MiB; the snapshot grew
from 3,814 to 31,935 bytes and the revision from 5 to 55 while stored
objects returned from 5 to 5. The real exposition passed histogram
conservation/format assertions. Promtool's rules, fixture tests,
dashboard-expression checks and configuration checks passed; its raw
metric naming lint found the existing historical
`bloodk8s_reconcile_last_duration_milliseconds` base-unit warning only.

After replacing that historical milliseconds gauge with the standard
seconds gauge (see [migration](metrics.md#pre-stable-duration-gauge-migration)),
the [fresh real TLS smoke](benchmarks/cb40ae8-seconds-gauge-smoke.json) from isolated source
`cb40ae8fdcb932892cf5f4c23ba33978ab035de8` passed 10 durable mutations, actual histogram
checks and **full unfiltered** `promtool check metrics` with exit 0.
The updated native suite passed 118/118. This exact smoke used native
binary `a29dfab047f23d71d87750ab740a2509c0fef6d693ddacdedee6f021b45b1e2f` and TLS proxy
`7fbd325e74f22fb1008ddc926a330c62bace5d618c343e0fa5f7aa4fc7f27272`.

## HA API scale qualification

- [Exact 0437230 measured 100-object qualification and bounded 292-object partial](benchmarks/ha-scale-0437230.md).

## ConfigMap admission matched HA trial

- [Exact 3916b1d paired 100-object qualification and actual gateway phase profile](benchmarks/configmap-admission-3916b1d.md).

The held [bound HA exact-commit proof-fusion trial](benchmarks/ha-exact-commit-proof-fusion-20270102.md)
verified actual safety cases and a lower per-commit gateway call count,
but both startup layouts remained unqualified and snapshot latency
regressed. It is not enabled on main.
