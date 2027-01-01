#!/usr/bin/env python3
"""Offline administrator token rotation using the same locks and durable
private file publication as state backup. Never prints either credential."""
import argparse
import importlib.util
import os
from pathlib import Path
import re
import secrets
import sys

# Reuse the exact private-state, reader-policy and atomic-publication guards
# used by offline backup/restore rather than diverging on identity handling.
SPEC = importlib.util.spec_from_file_location(
    "state_backup", Path(__file__).with_name("state-backup.py"))
state = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(state)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default=os.environ.get(
        "BLOODK8S_STATE_DIR", "/var/lib/bloodk8s/control-plane"))
    args = parser.parse_args()
    os.umask(0o077)
    try:
        path = state.normalize(args.state_dir)
        # cluster -> TLS -> reader policy; same order and nonblocking refusal
        # as backup. Reader additions cannot race administrator uniqueness.
        with state.directory(path, private=True) as fd, state.locks(fd):
            state.require(not state.exists(fd, ".tls-rotation"),
                          "Pending TLS rotation; resume it first")
            state.require(not any(state.exists(fd, marker) for marker in
                                  ("ha-auth.shared", "ha-auth.pending", "ha.role")),
                          "Frozen HA API policy; unilateral mutation refused")
            old = state.read_file(fd, "auth.token", 65)
            state.require(re.fullmatch(rb"[0-9a-f]{64}\n", old) is not None,
                          "Invalid administrator credential")
            used = {old.rstrip(b"\n")}
            if state.exists(fd, state.READERS):
                raw = state.read_file(fd, state.READERS, state.MAX_READER_POLICY)
                state.validate_readers(raw, old)
                used.update(row.split()[2] for row in raw.splitlines())
            new = secrets.token_hex(32).encode("ascii")
            state.require(new not in used, "Cannot generate unique administrator credential")
            state.publish_file(fd, "auth.token", new + b"\n", replace=True)
        print("Administrator token rotated. Restart control plane and regenerate administrator kubeconfig.")
        return 0
    except (state.BackupError, OSError, ValueError):
        # No token, policy content, or raw OS paths on failure.
        print("Administrator rotation refused or publication failed; verify authoritative credential state and offline prerequisites.", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
