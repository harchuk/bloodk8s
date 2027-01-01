# Blood compiler baseline

The first Linux amd64 toolchain is pinned to the published **Blood v0.0.29**
([release](https://github.com/anomalyco/blood/releases/tag/v0.0.29)). The
source tag resolves to `e81cbcb1b714fe58b5f7105029795fb684385674`;
the newer upstream development head `19b5664860996442578fadc53f7d9a1cf58743ac`
was inspected but is not used as a floating toolchain dependency.

The Linux amd64 release archive SHA-256 is
`9b79537d6096747979ea1d63d92a14aacd4a041ab8e1b4c6e8e74329ab421083`.
The installer is separately pinned and verified by
`scripts/install-blood.sh`. Install into a repository-local directory:

```sh
# Debian/Ubuntu, from a clean Linux machine
sudo apt-get install -y clang lld curl ca-certificates
bash scripts/install-blood.sh
export PATH="$PWD/.deps/blood/bin:$PATH"
export BLOOD_TOOLCHAIN=local
blood --version
```

The version identifier observed on Linux amd64 is
`blood 0.0.29 (#60aab0c7, store vintage #0a10e4f8)`.
The upstream release needs glibc 2.27+, Clang 16+ and a CPU supported by
its compiler. See [upstream docs](https://github.com/anomalyco/blood/tree/v0.0.29/docs).
The release is pre-alpha; do not treat its ownership checker or native crypto
as production-grade security. We do not claim formal verification by
merely using Blood.

## Tests performed on the development Linux amd64 machine

The official compiler release was downloaded and its checksums verified.
A fresh installation using the project's installer also succeeded.
Clang was not preinstalled in the restricted environment, so Debian's
Clang 19.1.7 user-space packages were unpacked into a writable temporary
toolchain; no machine-wide installation was necessary.

* Generated hello project: `blood check`, `blood build`, and `blood run`
  succeeded; `blood test` executed and passed its single test.
* Native Blood host-capability proof: a small C function used through an
  `extern service` returned 42. Blood encoded a record to JSON using
  `@derive(std.Json)`, persisted it via `std.sys.write_text`, re-read it
  using `std.sys.Fs.read_text`, decoded it and executed `/bin/echo` using
  structured argv through `std.sys.Process.run`. Its stdout was `blood=42`.
* Native network proof: `std.sys.Net` opened a real localhost TCP listener,
  connected a client, accepted a connection, received an HTTP request and
  sent a valid HTTP/1.1 200 response. A byte dump verified literal CRLF
  (0d 0a) and the body `ok`. Use `std.bytes.of_str("...\r\n")` for escaped
  HTTP strings: the `b"...\r\n"` syntax retained literal backslashes in
  this compiler release.

These are compiler/integration feasibility tests only. They do **not**
prove that Kubernetes CRUD, scheduling, containerd, CNI or DNS work.
A real privileged Linux E2E run is a separate prerequisite.

## Relevant upstream capabilities

* Typed services `needs { ... }` and typed failures `fails { ... }` cover
  file, socket, process operations and JSON decoding.
* `std.json.encode`/`decode` and JSON cursor provide native serialization.
* `std.sys.Process.run` captures child stdout/stderr without using a shell
  when an executable and argv are supplied explicitly.
* `std.sys.Net` and `std.sys.Unix` allow real TCP and Unix-domain sockets.
* `extern service` and package `ffi: Ffi` permit narrowly scoped native
  integration, when the native library needs a C ABI.
* Upstream provides HTTP packages, structured task scopes and a finite-model
  checking package, but none should be claimed as tested in this project
  until their actual use here is tested.
