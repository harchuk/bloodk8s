#!/usr/bin/env bash
# Install the exact upstream Linux amd64 compiler without system-wide changes.
set -euo pipefail
version=0.0.29
installer_rev=e81cbcb1b714fe58b5f7105029795fb684385674
installer_sha=aa370ee4ec5204e7c76273840e27af55ca55a72f8171f29de323aae0ad6a2a6e
archive_sha=9b79537d6096747979ea1d63d92a14aacd4a041ab8e1b4c6e8e74329ab421083
project=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
root=${BLOOD_HOME:-"$project/.deps/blood"}
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || {
  echo "bloodk8s currently targets Linux amd64 only" >&2; exit 1;
}
for cmd in curl sha256sum tar; do
  command -v "$cmd" >/dev/null || { echo "Missing dependency: $cmd" >&2; exit 1; }
done
if [[ -x "$root/bin/blood" ]] &&
   [[ $(cat "$root/toolchains/v$version/.archive-sha256" 2>/dev/null || true) == "$archive_sha" ]] &&
   [[ $(BLOOD_TOOLCHAIN=local "$root/bin/blood" --version) == "blood $version (#60aab0c7, store vintage #0a10e4f8)" ]]; then
  echo "$root/bin/blood"
  exit 0
fi
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
archive="blood-$version-linux-x86_64.tar.gz"
dl=(curl --proto '=https' --tlsv1.2 -fLsS --retry 2 --connect-timeout 15 --max-time 300)
"${dl[@]}" "https://raw.githubusercontent.com/anomalyco/blood/$installer_rev/tools/install/install.sh" -o "$stage/install.sh"
printf '%s  %s\n' "$installer_sha" "$stage/install.sh" | sha256sum -c -
"${dl[@]}" "https://github.com/anomalyco/blood/releases/download/v$version/$archive" -o "$stage/$archive"
printf '%s  %s\n' "$archive_sha" "$stage/$archive" | sha256sum -c -
printf '%s  %s\n' "$archive_sha" "$archive" > "$stage/SHA256SUMS.txt"
sh "$stage/install.sh" --root "$root" --version "$version" --archive "$stage/$archive" --checksums "$stage/SHA256SUMS.txt"
BLOOD_TOOLCHAIN=local "$root/bin/blood" --version
