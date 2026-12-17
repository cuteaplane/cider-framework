#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# P2-1 Task C: build and run the Mach bootstrap-port tests with GCC 15 and Clang 21.
#
# Usage:
#   ports/upstream/tests/services/run_mach_test.sh [gcc|clang|both] [--build-root DIR]
#
# Builds outside the repository (default /tmp/cider-p2c-build), links the real
# cider_upstream_kernel_objs object library (zero old bridge), and runs ctest.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
MODE="${1:-both}"
BUILD_ROOT="${CIDER_P2C_BUILD:-/tmp/cider-p2c-build}"
for ((i = 1; i <= $#; i++)); do
  if [ "${!i}" = "--build-root" ]; then
    j=$((i + 1))
    BUILD_ROOT="${!j}"
  fi
done

overall=0
run_one() {
  local name="$1" cxx="$2" cc="$3"
  local bdir="$BUILD_ROOT/mach-$name"
  rm -rf "$bdir"
  mkdir -p "$bdir"
  echo "=== mach $name ($cxx) -> $bdir ==="
  if ! cmake -S "$REPO/ports/upstream/tests/services" -B "$bdir" -G Ninja \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_CXX_COMPILER="$cxx" -DCMAKE_C_COMPILER="$cc" \
      >"$bdir/configure.log" 2>&1; then
    echo "[FAIL] configure ($name)"; tail -25 "$bdir/configure.log"; return 1
  fi
  if ! cmake --build "$bdir" --target mach_bootstrap_test >"$bdir/build.log" 2>&1; then
    echo "[FAIL] build ($name)"; tail -40 "$bdir/build.log"; return 1
  fi
  if ! ctest --test-dir "$bdir" --output-on-failure >"$bdir/ctest.log" 2>&1; then
    echo "[FAIL] ctest ($name)"; tail -50 "$bdir/ctest.log"; return 1
  fi
  echo "[PASS] $name: $(grep -E 'checks passed|tests passed' "$bdir/ctest.log" | tail -1)"
  return 0
}

if [ "$MODE" = "gcc" ] || [ "$MODE" = "both" ]; then
  run_one gcc g++ gcc || overall=1
fi
if [ "$MODE" = "clang" ] || [ "$MODE" = "both" ]; then
  run_one clang clang++ clang || overall=1
fi
exit $overall
