# Developer Guide

bloodk8s uses Blood for native control-plane logic and narrow mechanism adapters for standard Linux and Kubernetes/OCI protocols. Keep changes within module boundaries and document the exact supported semantics.

## Development workflow

1. Review the [architecture](architecture.md), [roadmap](roadmap.md), and [compiler evidence](compiler.md).
2. Implement behavior with strict admission and native typed tests.
3. Use the pinned toolchain; run `bash scripts/build.sh` and `bash scripts/test.sh`.
4. Regenerate OpenAPI with `python3 scripts/generate-openapi.py` when changing API schemas.
5. Run real TLS kubectl integration and privileged E2E on a dedicated Linux amd64 VM for runtime changes.
6. Update the relevant manual page and release evidence. CI builds exact binaries and tests independent acceptance suites.

## Documentation locally

```bash
python3 -m venv .venv-docs
. .venv-docs/bin/activate
pip install -r docs/requirements.txt
python scripts/prepare-docs.py
mkdocs build --strict
mkdocs serve
```

The rendered manual uses source Markdown and synchronized root architecture/roadmap documents. Read the [contribution rules](https://github.com/harchuk/bloodk8s/blob/main/CONTRIBUTING.md) and [security policy](https://github.com/harchuk/bloodk8s/blob/main/SECURITY.md). Do not publish credentials or production state alongside a report.
