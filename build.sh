#!/usr/bin/env bash

set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <target.exe> [--key <xor-key>] [--out <dir>]" >&2
  exit 2
fi

TARGET="$1"; shift
if [[ ! -f "$TARGET" ]]; then
  echo "[!] target binary not found: $TARGET" >&2
  exit 1
fi

for tool in python3 nim clang x86_64-w64-mingw32-gcc; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "[!] missing dependency: $tool" >&2
    echo "    see the header of build.sh for install hints" >&2
    exit 1
  fi
done

if ! nimble list -i 2>/dev/null | grep -qi '^winim'; then
  echo "[!] nim package 'winim' is not installed" >&2
  echo "    run: nimble install winim" >&2
  exit 1
fi

python3 "$HERE/serap.py" --bin "$TARGET" "$@"
