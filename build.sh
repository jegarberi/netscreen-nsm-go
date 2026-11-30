#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-${OUT_DIR:-$ROOT_DIR}}"
CGO_ENABLED="${CGO_ENABLED:-0}"
LDFLAGS="${LDFLAGS:--s -w}"

TARGET_OS="${GOOS:-$(go env GOOS)}"
EXT=""
if [[ "$TARGET_OS" == "windows" ]]; then
  EXT=".exe"
fi

mkdir -p "$OUT_DIR"

BINS=(nsm nsmd fwtool)
BUILT=()

cd "$ROOT_DIR"
for bin in "${BINS[@]}"; do
  out="${OUT_DIR}/${bin}${EXT}"
  echo "Building ${bin} -> ${out}"
  CGO_ENABLED="$CGO_ENABLED" go build -trimpath -ldflags="$LDFLAGS" -o "$out" "./cmd/${bin}"
  BUILT+=("$out")
done

echo "Done:"
ls -lh "${BUILT[@]}"
