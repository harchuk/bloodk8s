# Contributing

Contributions that advance real, reproducible Kubernetes compatibility and production reliability are welcome. Check the prioritized [production release gates](ROADMAP.md) before opening a change. Open an issue for design changes or substantial new functionality.

## Development

Use a disposable Linux amd64 machine. Read
[ARCHITECTURE.md](ARCHITECTURE.md), [docs/compiler.md](docs/compiler.md), and
[docs/kubectl-contract.md](docs/kubectl-contract.md).

```sh
bash scripts/install-blood.sh
export PATH="$PWD/.deps/blood/bin:$PATH"
export BLOOD_TOOLCHAIN=local
bash scripts/build.sh
bash scripts/test.sh
```

The required compiler is intentionally pinned to Blood 0.0.29. Do not
upgrade the compiler or locked dependencies accidentally. The compiler's
installed skill and its upstream reference docs explain current syntax.
Use Blood for control-plane logic; narrowly scoped FFI, CRI transport or
OS adapters must justify why the feature needs them.

## Pull requests

- Keep changes focused. Update architecture, documented API semantics or
  the release gate when changing behavior.
- Write small unit tests and integration tests for new behavior and error
  paths. For lifecycle or network changes, run the real E2E suite on an
  isolated VM using [this guide](tests/e2e/README.md).
- Never represent mocks as execution results. Record compiler version,
  commands, actual outcomes and blockers in your PR.
- Treat API inputs and image metadata as untrusted. Avoid shell
  interpolation, unbounded reads, guessed statuses and broad cleanup.
- Preserve state identity and compatibility within a supported schema.
- Never commit secrets, kubeconfigs, runtime state, download caches or
  binaries.

CI is a required source of evidence for release readiness. If it fails,
investigate and fix the actual failure instead of skipping the gate.
Contributions are provided under the project's Apache-2.0 license; do not
submit third-party code without preserving appropriate licensing.
