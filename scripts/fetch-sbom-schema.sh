#!/usr/bin/env bash
# Download only the official JSON schema files for offline CycloneDX validation.
set -euo pipefail
[[ $# == 1 ]] || { echo "Usage: $0 OUTPUT_DIRECTORY" >&2; exit 2; }
mkdir -p "$1"
cd "$1"
commit=55343ba19dee1785acf1ce9191540d5fd7b590db
fetch() {
    local file=$1 digest=$2
    curl --proto '=https' --tlsv1.2 -fLsS --retry 2 --max-time 60 \
        "https://raw.githubusercontent.com/CycloneDX/specification/$commit/schema/$file" -o "$file"
    printf '%s  %s\n' "$digest" "$file" | sha256sum --check --strict
}
fetch bom-1.6.schema.json 3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93
fetch jsf-0.82.schema.json 8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae
fetch spdx.schema.json baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e
