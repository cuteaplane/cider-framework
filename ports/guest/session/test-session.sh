#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# End-to-end check of cider-session: build without an Apple SDK, verify the
# Mach-O shape, the __CGPreLoginApp section and the SkyLight entitlement, and
# validate the binary through Cider's B2 dynamic Mach-O parser.
#
# Usage: ports/guest/session/test-session.sh [build-dir]
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
OUT=${1:-${TMPDIR:-/tmp}/cider-session-build}

"$HERE/build-session.sh" "$OUT"

python3 "$HERE/check_session.py" "$OUT/cider-session"

# Build the B2 validator against the same image sources the loader uses.
CXX=${CXX:-}
if [ -z "$CXX" ]; then
  for c in g++-15 g++ clang++-21 clang++; do
    command -v "$c" >/dev/null 2>&1 && { CXX=$c; break; }
  done
fi
[ -n "$CXX" ] || { echo "test-session.sh: no C++ compiler" >&2; exit 1; }
"$CXX" -std=c++20 -O1 -I "$REPO/ports" \
  "$HERE/validate_b2.cpp" \
  "$REPO/ports/arch/x86_64/image/dyld_load.cpp" \
  "$REPO/ports/arch/x86_64/image/fat.cpp" \
  "$REPO/ports/arch/x86_64/image/macho.cpp" \
  "$REPO/ports/arch/x86_64/image/plan.cpp" \
  "$REPO/ports/arch/x86_64/image/stack.cpp" \
  -o "$OUT/validate_b2"
"$OUT/validate_b2" "$OUT/cider-session"
echo "test-session.sh: ALL PASS"
