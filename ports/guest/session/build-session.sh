#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds cider-session for x86_64 macOS without any Apple SDK:
#   clang --target=x86_64-apple-macos11.0 -ffreestanding -nostdinc -fblocks
#   ld64.lld -arch x86_64 -platform_version macos 11.0 11.0 -adhoc_codesign
#   sign_entitlements.py adds the com.apple.private.SkyLight.loginwindow
#   entitlement (ld64.lld cannot write entitlements).
#
# Usage: ports/guest/session/build-session.sh [output-dir]
# Default output directory: ${TMPDIR:-/tmp}/cider-session-build (outside the repo).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-${TMPDIR:-/tmp}/cider-session-build}
mkdir -p "$OUT"
CLANG=${CLANG:-}
if [ -z "$CLANG" ]; then
  for c in clang-21 clang-20 clang; do
    command -v "$c" >/dev/null 2>&1 && { CLANG=$c; break; }
  done
fi
LD=${LD64:-}
if [ -z "$LD" ]; then
  for l in ld64.lld ld64.lld-21; do
    command -v "$l" >/dev/null 2>&1 && { LD=$l; break; }
  done
fi
[ -n "$CLANG" ] || { echo "build-session.sh: no clang found" >&2; exit 1; }
[ -n "$LD" ] || { echo "build-session.sh: no ld64.lld found" >&2; exit 1; }

"$CLANG" --target=x86_64-apple-macos11.0 -O2 -Wall -Wextra -ffreestanding -fno-builtin \
  -nostdinc -fblocks -fno-stack-protector -c "$HERE/session.c" -o "$OUT/session.o"
"$LD" -arch x86_64 -platform_version macos 11.0 11.0 -adhoc_codesign \
  -o "$OUT/cider-session" "$OUT/session.o" "$HERE/libSystem.tbd" "$HERE/SkyLight.tbd"
python3 "$HERE/sign_entitlements.py" "$OUT/cider-session" "$HERE/entitlements.plist"
echo "build-session.sh: $OUT/cider-session"
