#!/usr/bin/env python3
"""Narrow mTLS transport for the official etcd v3 JSON gateway.

No Kubernetes resource policy, key allocation, revision generation, retries,
leadership election or local fallback. Caller owns transaction comparisons.
"""
import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import ssl
import stat
import sys
import time
from urllib.parse import urlsplit

MAX_REQUEST = 2 * 1024 * 1024
MAX_RESPONSE = 8 * 1024 * 1024
MAX_AUTH_FILE = 4096
MAX_AUTH_RESPONSE = 16384
METHODS = {"range": "/v3/kv/range", "txn": "/v3/kv/txn", "watch": "/v3/watch",
           "lease-grant": "/v3/lease/grant", "lease-keepalive": "/v3/lease/keepalive",
           "lease-revoke": "/v3/lease/revoke", "lease-ttl": "/v3/lease/timetolive"}


class TransportError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise TransportError(message)


def distinct_pairs(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, "Duplicate JSON field")
        result[name] = value
    return result


def nonfinite(_):
    raise TransportError("Non-finite JSON number")


def parse_json(raw):
    value = json.loads(raw, object_pairs_hook=distinct_pairs, parse_constant=nonfinite)
    require(isinstance(value, dict), "Expected JSON object")
    return value


@contextlib.contextmanager
def credential(path, private, limit=128 * 1024):
    path = Path(path).absolute()
    require(path == path.resolve(strict=True), "Symlink credential paths are forbidden")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        allowed = (0o400, 0o600) if private else (0o400, 0o444, 0o600, 0o644)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) in allowed and
                0 < info.st_size <= limit, "Invalid TLS credential ownership, mode or size")
        yield f"/proc/self/fd/{fd}"
    finally:
        os.close(fd)


def tls_context(ca, cert, key):
    require(len({Path(p).absolute() for p in (ca, cert, key)}) == 3,
            "TLS credential paths must be distinct")
    with contextlib.ExitStack() as stack:
        ca_fd = stack.enter_context(credential(ca, False))
        cert_fd = stack.enter_context(credential(cert, False))
        key_fd = stack.enter_context(credential(key, True))
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_fd)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert_fd, key_fd, password="")
        require(ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED,
                "TLS server validation required")
    return ctx


def endpoint(value):
    url = urlsplit(value)
    require(url.scheme == "https" and url.hostname and url.port and
            url.username is None and url.password is None and
            url.path in ("", "/") and not url.query and not url.fragment,
            "Expected explicit https://host:port etcd endpoint")
    return url.hostname, url.port


def request_bytes(path):
    if path == "-":
        data = sys.stdin.buffer.read(MAX_REQUEST + 1)
    else:
        with credential(path, True, MAX_REQUEST) as fd_path:
            with open(fd_path, "rb") as source:
                data = source.read(MAX_REQUEST + 1)
    require(0 < len(data) <= MAX_REQUEST, "Request exceeds transport limit or is empty")
    parse_json(data)
    return data


def auth_request(path):
    with credential(path, True, MAX_AUTH_FILE) as fd_path:
        with open(fd_path, "rb") as source:
            raw = source.read(MAX_AUTH_FILE + 1)
    require(0 < len(raw) <= MAX_AUTH_FILE, "Invalid etcd authentication file size")
    data = parse_json(raw)
    require(set(data) == {"username", "password"} and
            isinstance(data["username"], str) and isinstance(data["password"], str) and
            0 < len(data["username"].encode("utf-8")) <= 256 and
            0 < len(data["password"].encode("utf-8")) <= 1024 and
            "\x00" not in data["username"] and "\x00" not in data["password"],
            "Invalid etcd authentication file")
    return json.dumps({"name": data["username"], "password": data["password"]},
                      separators=(",", ":")).encode("utf-8")


def authenticate(conn, data):
    # Real etcd v3 password authentication, over the same verified mTLS
    # endpoint. The token is used only in the following request header; it is
    # never returned to Blood, printed, cached to disk or passed as argv.
    conn.request("POST", "/v3/auth/authenticate", body=data,
                 headers={"Content-Type": "application/json", "Accept": "application/json"})
    response = conn.getresponse()
    require(response.status == 200, "etcd authentication rejected")
    raw = response.read(MAX_AUTH_RESPONSE + 1)
    require(len(raw) <= MAX_AUTH_RESPONSE, "etcd authentication response too large")
    result = parse_json(raw)
    token = result.get("token")
    require("error" not in result and isinstance(token, str) and 0 < len(token) <= 8192
            and all(33 <= ord(char) <= 126 for char in token),
            "etcd authentication response invalid")
    return token


def execute(operation, target, data, ctx, timeout, auth=None):
    host, port = endpoint(target)
    if operation == "watch":
        # One finite create stream, no multi-watch or fragmented revision support.
        request = parse_json(data)
        require(set(request) == {"create_request"} and isinstance(request["create_request"], dict)
                and request["create_request"].get("fragment", False) is False,
                "Watch transport supports one unfragmented create request")
    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
    deadline = time.monotonic() + timeout
    try:
        # Direct connection: do not follow redirects or honor proxy environment.
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if auth is not None:
            headers["Authorization"] = authenticate(conn, auth)
            remaining = deadline - time.monotonic()
            require(remaining > 0, "etcd authentication deadline exceeded")
            conn.timeout = remaining
            if conn.sock is not None:
                conn.sock.settimeout(remaining)
        conn.request("POST", METHODS[operation], body=data, headers=headers)
        response = conn.getresponse()
        require(response.status == 200, f"etcd transport HTTP status {response.status}")
        if operation == "lease-keepalive":
            # The official gateway exposes LeaseKeepAlive as a stream. Close it
            # after exactly one actual response; native ownership policy checks
            # the returned ID and TTL. Never synthesize a renewal.
            raw = response.readline(MAX_RESPONSE + 1)
            require(0 < len(raw) <= MAX_RESPONSE, "Lease keepalive response exceeds limit or ended")
            message = parse_json(raw)
            require("error" not in message and isinstance(message.get("result"), dict),
                    "etcd lease keepalive transport/API error")
            return message["result"]
        if operation != "watch":
            body = response.read(MAX_RESPONSE + 1)
            require(len(body) <= MAX_RESPONSE, "etcd response exceeds transport limit")
            result = parse_json(body)
            require("error" not in result, "etcd returned a transport/API error")
            return result
        results = []
        total = 0
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "Watch deadline exceeded")
            if conn.sock is not None:
                conn.sock.settimeout(remaining)
            line = response.readline(MAX_RESPONSE - total + 1)
            require(line != b"", "Watch ended before event/cancellation")
            total += len(line)
            require(total <= MAX_RESPONSE and len(results) < 1024, "Watch response exceeds transport limit")
            if not line.strip():
                continue
            message = parse_json(line)
            require("error" not in message and isinstance(message.get("result"), dict),
                    "etcd watch transport/API error")
            result = message["result"]
            require(not result.get("fragment", False), "Fragmented watch revision is unsupported")
            results.append(result)
            # Preserve actual create acknowledgement, event batch, or cancellation
            # (including compact_revision). No synthesized logical RV or event.
            if result.get("events") or result.get("canceled"):
                return {"responses": results}
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--ca", required=True)
    parser.add_argument("--certificate", required=True)
    parser.add_argument("--private-key", required=True)
    parser.add_argument("--auth-file", help="Private 0400/0600 JSON file with etcd username and password")
    parser.add_argument("--timeout", type=float, default=5)
    parser.add_argument("operation", choices=METHODS)
    parser.add_argument("request", help="Private 0600 JSON request file, or - for stdin")
    args = parser.parse_args()
    try:
        require(0 < args.timeout <= 60, "Timeout must be between 0 and 60 seconds")
        data = request_bytes(args.request)
        ctx = tls_context(args.ca, args.certificate, args.private_key)
        auth = auth_request(args.auth_file) if args.auth_file else None
        result = execute(args.operation, args.endpoint, data, ctx, args.timeout, auth)
        print(json.dumps(result, separators=(",", ":")))
        return 0
    except TransportError as exc:
        print(f"etcd transport refused: {exc}", file=sys.stderr)
    except (OSError, ssl.SSLError, ValueError, OverflowError, RecursionError, http.client.HTTPException):
        # Never emit gateway error payloads, request values, TLS key contents or
        # Python traceback. Caller treats uncertain transport failure as unknown.
        print("etcd transport failed (TLS, deadline, invalid response, or I/O)", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
