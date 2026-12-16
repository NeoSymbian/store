#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Fetches the packages in tests/sis.lock into .sis-cache/ (or $SIS_CACHE) and checks their SHA-256.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cache=${SIS_CACHE:-$here/.sis-cache}
mkdir -p "$cache"
grep -v '^#' "$here/tests/sis.lock" | while read -r name url sha; do
    [ -n "$name" ] || continue
    out="$cache/$name.sis"
    [ -f "$out" ] || { curl -fsSL --retry 3 -o "$out.part" "$url" && mv "$out.part" "$out"; }
    echo "$sha  $out" | shasum -a 256 -c -
done
