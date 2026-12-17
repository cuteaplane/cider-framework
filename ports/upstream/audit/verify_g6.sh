#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Independent G6 audit: default build (`cider` links upstream kernel objects),
# GCC 15 + Clang 21 full build/ctest, G2 audit, G3 service tests, and the
# 100-round original macOS program regression.
#
# Usage:
#   ports/upstream/audit/verify_g6.sh [gcc|clang|both] [--rounds N]
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
AUDIT="$REPO/ports/upstream/audit/audit_g1.py"
WORK_ROOT="${CIDER_K8_AUDIT_WORK:-/home/cuteaplane/.gemini/antigravity/scratch/cider-k8-audit}"
ROOT="${CIDER_MACOS_ROOT:-/home/cuteaplane/.gemini/antigravity/scratch/macos-rootfs}"
MODE="${1:-both}"
ROUNDS=100
for arg in "$@"; do
  case "$arg" in
    --rounds=*) ROUNDS="${arg#--rounds=}" ;;
  esac
done

overall=0
run_toolchain() {
  local name="$1" cxx="$2" cc="$3"
  local bdir="$WORK_ROOT/g6-$name"
  echo "================================================================"
  echo "=== G6 $name ($cxx) -> $bdir"
  echo "================================================================"
  rm -rf "$bdir"; mkdir -p "$bdir"
  local rc=0
  if ! cmake -S "$REPO/ports" -B "$bdir" -G Ninja \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_CXX_COMPILER="$cxx" -DCMAKE_C_COMPILER="$cc" \
      -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCIDER_BUILD_TESTS=ON \
      >"$bdir/configure.log" 2>&1; then
    echo "[FAIL] configure ($name)"; tail -20 "$bdir/configure.log"; return 1
  fi
  echo "[PASS] configure ($name) [default options]"
  if ! cmake --build "$bdir" >"$bdir/build.log" 2>&1; then
    echo "[FAIL] build ($name)"; grep -E 'error:|FAILED|undefined reference' "$bdir/build.log" | head -20
    return 1
  fi
  echo "[PASS] default build ($name)"
  if ! ctest --test-dir "$bdir" --output-on-failure >"$bdir/ctest.log" 2>&1; then
    echo "[FAIL] ctest ($name)"; tail -40 "$bdir/ctest.log"; rc=1
  else
    echo "[PASS] ctest ($name): $(grep -E 'tests passed' "$bdir/ctest.log" | tail -1)"
  fi

  local cider_bin
  cider_bin="$(find "$bdir" -type f -name cider -perm -u+x ! -path '*CMakeFiles*' | head -1)"
  if [ -z "$cider_bin" ]; then
    echo "[FAIL] default cider executable not found ($name)"; return 1
  fi
  echo "[PASS] default cider binary: $cider_bin"

  if ! python3 "$AUDIT" --repo "$REPO" --build-dir "$bdir" --exe "$cider_bin" \
      --stage g2 --require-artifacts --json "$bdir/audit-g6.json" \
      >"$bdir/audit-g6.log" 2>&1; then
    echo "[FAIL] G2/G6 audit ($name)"; tail -30 "$bdir/audit-g6.log"; rc=1
  else
    echo "[PASS] G2/G6 audit ($name): $(grep -- '--- summary' "$bdir/audit-g6.log")"
  fi

  if ! "$REPO/ports/upstream/tests/run_g3.sh" "$name" >"$bdir/g3.log" 2>&1; then
    echo "[FAIL] G3 service tests ($name)"; tail -20 "$bdir/g3.log"; rc=1
  else
    echo "[PASS] G3 service tests ($name): $(grep '\[PASS\]' "$bdir/g3.log" | tail -1)"
  fi

  if ! "$REPO/ports/upstream/tests/run_g5_regression.sh" \
      "$cider_bin" "$ROOT" "$bdir/regression" "$ROUNDS" >"$bdir/regression.log" 2>&1; then
    echo "[FAIL] ${ROUNDS}-round regression ($name)"; tail -25 "$bdir/regression.log"; rc=1
  else
    echo "[PASS] ${ROUNDS}-round regression ($name): $(tail -1 "$bdir/regression.log")"
  fi
  return $rc
}

if [ "$MODE" = "gcc" ] || [ "$MODE" = "both" ]; then
  run_toolchain gcc g++ gcc || overall=1
fi
if [ "$MODE" = "clang" ] || [ "$MODE" = "both" ]; then
  run_toolchain clang clang++ clang || overall=1
fi
echo "================================================================"
if [ "$overall" -eq 0 ]; then echo "G6 audit ($MODE): ALL PASS"; else echo "G6 audit ($MODE): FAILURES PRESENT"; fi
exit $overall
