#!/usr/bin/env bash
set -euo pipefail
cat <<'YAML'
apiVersion: v1
kind: Config
clusters:
- name: bloodk8s
  cluster:
    server: http://127.0.0.1:8080
contexts:
- name: bloodk8s
  context:
    cluster: bloodk8s
    user: local
    namespace: default
current-context: bloodk8s
users:
- name: local
  user: {}
YAML
